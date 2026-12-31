//! `circuit_breaker`: give an app that fails a rest.
//!
//! ```text
//! circuit_breaker 50% {
//!     window 10s
//!     rest 10s
//!     min 20
//! }
//! ```
//!
//! When half of the answers of the last ten seconds are errors (5xx), clients get a 503 at
//! once for ten seconds, and the app gets nothing. Then a few requests may try, one after the
//! other. If they work everything goes on, and if one fails the rest starts again.

use crate::config::parser::Node;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, error_response};
use http::{HeaderValue, StatusCode, header};
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How many have to work before all may come back.
const TRIES: u32 = 3;
/// The window moves in steps of a tenth.
const SLOTS: usize = 10;

#[derive(Default, Clone, Copy)]
struct Slot {
    at: u64,
    all: u32,
    bad: u32,
}

enum State {
    Closed,
    Open(Instant),
    /// So many have worked, and whether one is on its way.
    Trying(u32, bool),
}

struct Inner {
    state: State,
    slots: [Slot; SLOTS],
    /// How often there was a rest.
    rests: u64,
}

struct Breaker {
    share: f64,
    min: u32,
    step: Duration,
    rest: Duration,
    start: Instant,
    inner: Mutex<Inner>,
}

pub struct Circuit(Arc<Breaker>);

#[derive(PartialEq, Debug)]
enum Go {
    /// With the number of rests so far.
    Yes(u64),
    /// It decides how things go on.
    Try,
    No(Duration),
}

impl Breaker {
    fn enter(&self, now: Instant) -> Go {
        let mut s = self.inner.lock();
        match s.state {
            State::Closed => Go::Yes(s.rests),
            State::Open(until) if now < until => Go::No(until - now),
            State::Open(_) => {
                s.state = State::Trying(0, true);
                Go::Try
            }
            State::Trying(_, true) => Go::No(Duration::from_secs(1)),
            State::Trying(n, false) => {
                s.state = State::Trying(n, true);
                Go::Try
            }
        }
    }

    /// None: the client went away, which says nothing about the app.
    /// `since`: the rests when it came, None for one that decides.
    fn leave(&self, since: Option<u64>, ok: Option<bool>, now: Instant) {
        let mut s = self.inner.lock();
        let Some(since) = since else {
            let State::Trying(n, _) = s.state else { return };
            s.state = match ok {
                None => State::Trying(n, false),
                Some(true) if n + 1 < TRIES => State::Trying(n + 1, false),
                Some(true) => {
                    tracing::info!("circuit_breaker: the app is back");
                    s.slots = Default::default();
                    State::Closed
                }
                Some(false) => State::Open(now + self.rest),
            };
            return;
        };
        // one from before the rest does not count any more, not even after it
        let (State::Closed, Some(ok), true) = (&s.state, ok, since == s.rests) else {
            return;
        };
        let at = (now.duration_since(self.start).as_nanos() / self.step.as_nanos()) as u64 + 1;
        let slot = &mut s.slots[at as usize % SLOTS];
        if slot.at != at {
            *slot = Slot { at, all: 0, bad: 0 };
        }
        slot.all += 1;
        slot.bad += !ok as u32;
        if ok {
            return;
        }
        let new = s.slots.iter().filter(|x| x.at + SLOTS as u64 > at);
        let (all, bad) = new.fold((0, 0), |(a, b), x| (a + x.all, b + x.bad));
        if all >= self.min && bad as f64 >= self.share * all as f64 {
            tracing::warn!(
                "circuit_breaker: {bad} of {all} answers are errors, the app gets a rest of {:?}",
                self.rest
            );
            s.state = State::Open(now + self.rest);
            s.rests += 1;
        }
    }
}

impl Circuit {
    pub fn build(n: &Node) -> Result<Circuit, String> {
        let share = n.args.first().map_or("50%", String::as_str);
        let share = share
            .strip_suffix('%')
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|s| *s > 0.0 && *s <= 100.0 && n.args.len() < 2)
            .ok_or_else(|| {
                format!(
                    "{}: circuit_breaker takes a share of errors such as 50%",
                    n.loc()
                )
            })?;
        let (mut window, mut rest, mut min) =
            (Duration::from_secs(10), Duration::from_secs(10), 20);
        for c in n.children() {
            match c.name.as_str() {
                "window" => window = c.duration()?,
                "rest" => rest = c.duration()?,
                "min" => min = c.number()?,
                o => {
                    return Err(format!(
                        "{}: unknown circuit_breaker option '{o}'. It has window, rest and min",
                        c.loc()
                    ));
                }
            }
        }
        if window < Duration::from_millis(100) || rest.is_zero() {
            return Err(format!("{}: window and rest can not be 0", n.loc()));
        }
        Ok(Circuit(Arc::new(Breaker {
            share: share / 100.0,
            min,
            step: window / SLOTS as u32,
            rest,
            start: Instant::now(),
            inner: Mutex::new(Inner {
                state: State::Closed,
                slots: Default::default(),
                rests: 0,
            }),
        })))
    }
}

/// Also tells of a client that went away in the middle.
struct Turn {
    of: Arc<Breaker>,
    since: Option<u64>,
    ok: Option<bool>,
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.of.leave(self.since, self.ok, Instant::now());
    }
}

impl Handler for Circuit {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            let since = match self.0.enter(Instant::now()) {
                Go::Yes(n) => Some(n),
                Go::Try => None,
                Go::No(left) => {
                    let s = StatusCode::SERVICE_UNAVAILABLE;
                    ctx.error_status = Some(s);
                    let mut r = error_response(s);
                    let left = HeaderValue::from(left.as_secs() + 1);
                    r.headers_mut().insert(header::RETRY_AFTER, left);
                    return Ok(r);
                }
            };
            let mut turn = Turn {
                of: self.0.clone(),
                since,
                ok: None,
            };
            let r = next.run(req, ctx).await;
            turn.ok = r.as_ref().ok().map(|r| !r.status().is_server_error());
            r
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rest_and_back() {
        let conf = "x {\ncircuit_breaker 50% {\nmin 4\n}\n}";
        let doc = crate::config::parser::parse_str(conf, "t", std::path::Path::new(".")).unwrap();
        let b = Circuit::build(&doc.sites[0].directives[0]).unwrap().0;
        let t = b.start;
        let at = |s: u64| t + Duration::from_secs(s);
        for ok in [true, true, false] {
            assert_eq!(b.enter(t), Go::Yes(0));
            b.leave(Some(0), Some(ok), t);
        }
        // the old ones are forgotten by then
        b.leave(Some(0), Some(false), at(30));
        assert_eq!(b.enter(at(30)), Go::Yes(0));
        for _ in 0..3 {
            b.leave(Some(0), Some(false), at(30));
        }
        assert!(matches!(b.enter(at(31)), Go::No(_)));
        assert_eq!(b.enter(at(41)), Go::Try);
        assert!(matches!(b.enter(at(41)), Go::No(_)));
        // somebody who left is no answer
        b.leave(None, None, at(41));
        assert_eq!(b.enter(at(41)), Go::Try);
        b.leave(None, Some(false), at(41));
        assert!(matches!(b.enter(at(42)), Go::No(_)));
        for _ in 0..TRIES {
            assert_eq!(b.enter(at(60)), Go::Try);
            b.leave(None, Some(true), at(60));
        }
        assert_eq!(b.enter(at(60)), Go::Yes(1));
        // those that came before the rest say nothing about the app of now
        for _ in 0..4 {
            b.leave(Some(0), Some(false), at(60));
        }
        assert_eq!(b.enter(at(60)), Go::Yes(1));
    }
}
