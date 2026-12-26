//! The keys clients come with, what each may use and how much of it.
//!
//! Only the SHA-256 of a key is kept. That is enough because the keys are made by
//! `nginr ai key` from 32 random bytes: there is nothing to guess, unlike with a password.

use crate::config::parser::Node;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::Duration;

const PREFIX: &str = "nginr-";

fn hash(key: &str) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key.as_bytes());
    d.as_ref().try_into().expect("SHA-256 has 32 bytes")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// A new key, and what stands for it in the config.
pub fn create() -> Result<(String, String), String> {
    use base64::Engine;
    let mut b = [0u8; 32];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| "no random numbers".to_string())?;
    let key = PREFIX.to_string() + &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let hashed = format!("sha256:{}", hex(&hash(&key)));
    Ok((key, hashed))
}

pub fn now() -> u64 {
    std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs())
}

/// What was used in one window of time. The windows are the same for everybody: a day
/// starts at midnight UTC.
#[derive(Default)]
struct State {
    window: u64,
    used: u64,
    /// The window before, and what was used in it. A clock that is set wrong and right again
    /// must not hand out a second budget.
    past: (u64, u64),
    /// Set aside for requests that are not answered yet.
    open: u64,
}

struct Count {
    secs: u64,
    state: Mutex<State>,
}

impl Count {
    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        let mut s = self.state.lock();
        let w = now() / self.secs;
        if s.window != w {
            let used = match s.past {
                (p, used) if p == w => used,
                _ if w < s.window => s.used,
                _ => 0,
            };
            s.past = (s.window, s.used);
            (s.window, s.used) = (w, used);
        }
        f(&mut s)
    }
}

/// By key, kind and window. They outlive a configuration, so a reload does not reset them.
static COUNTS: LazyLock<Mutex<HashMap<String, Arc<Count>>>> = LazyLock::new(Default::default);
static FILE: OnceLock<PathBuf> = OnceLock::new();

type Saved = HashMap<String, (u64, u64)>;

/// Before the id of a count from later than now, next to the one of today.
const LATER: &str = "later ";

fn read(file: &Path) -> Saved {
    let b = std::fs::read(file).unwrap_or_default();
    serde_json::from_slice(&b).unwrap_or_default()
}

/// Count on from what an earlier process saved.
pub fn restore(storage: &Path) {
    let file = storage.join("ai-usage.json");
    if FILE.set(file.clone()).is_ok() {
        merge(&read(&file));
    }
}

fn seconds(id: &str) -> Option<u64> {
    let s = id.rsplit(' ').next()?.parse().ok()?;
    (s > 0).then_some(s)
}

fn this_window(id: &str) -> Option<u64> {
    seconds(id).map(|s| now() / s)
}

fn merge(saved: &Saved) {
    for (id, (window, used)) in saved {
        let id = id.strip_prefix(LATER).unwrap_or(id);
        let Some(secs) = seconds(id) else {
            continue;
        };
        count(id.to_string(), secs).with(|s| {
            if s.window == *window {
                s.used = s.used.max(*used);
            }
        });
    }
}

fn count(id: String, secs: u64) -> Arc<Count> {
    let new = || {
        Arc::new(Count {
            secs,
            state: Default::default(),
        })
    };
    COUNTS.lock().entry(id).or_insert_with(new).clone()
}

/// Keep the counts for the next process. Another one that is about to take over may have
/// written the file too, so the higher count wins.
pub fn save() {
    let Some(file) = FILE.get() else { return };
    let old = read(file);
    merge(&old);
    let all: Vec<_> = COUNTS
        .lock()
        .iter()
        .map(|(k, c)| (k.clone(), c.clone()))
        .collect();
    let mut new: Saved = all
        .into_iter()
        .map(|(k, c)| (k, c.with(|s| (s.window, s.used))))
        .filter(|(_, (_, used))| *used > 0)
        .collect();
    // counts from later than now are from before the clock went wrong
    for (id, (window, used)) in &old {
        let id = id.strip_prefix(LATER).unwrap_or(id);
        let now = new.get(id).map_or_else(|| this_window(id), |n| Some(n.0));
        if now.is_some_and(|w| w < *window) {
            let l = new.entry(format!("{LATER}{id}")).or_default();
            *l = (*l).max((*window, *used));
        }
    }
    if new == old {
        return;
    }
    let text = serde_json::to_string(&new).unwrap_or_default();
    if let Some(d) = file.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    if let Err(e) = crate::tls::internal::write_private(file, &text) {
        tracing::warn!("ai: what the keys used will not survive a restart: {e}");
    }
}

struct Limit {
    max: u64,
    /// Counts requests instead of tokens.
    requests: bool,
    count: Arc<Count>,
    text: String,
}

/// `1M/day` or `60r/m`.
fn parse_limit(s: &str, id: &str) -> Option<Limit> {
    let (n, per) = s.split_once('/')?;
    let (n, requests) = match n.strip_suffix('r') {
        Some(n) => (n, true),
        None => (n, false),
    };
    let (n, times) = match n.char_indices().last()? {
        (i, 'k' | 'K') => (&n[..i], 1e3),
        (i, 'm' | 'M') => (&n[..i], 1e6),
        (i, 'b' | 'B') => (&n[..i], 1e9),
        _ => (n, 1.0),
    };
    let max = n.parse::<f64>().ok()? * times;
    let secs = match per {
        "week" => 7 * 86400,
        _ => crate::http::handlers::limits::parse_rate(&format!("1/{per}"))?
            .1
            .as_secs(),
    };
    if !(1.0..1e15).contains(&max) || secs == 0 {
        return None;
    }
    let kind = if requests { "requests" } else { "tokens" };
    Some(Limit {
        max: max as u64,
        text: s.into(),
        requests,
        count: count(format!("{id} {kind} {secs}"), secs),
    })
}

pub struct Key {
    pub name: Arc<str>,
    /// Which models it may use. Empty: all.
    models: Vec<String>,
    limits: Vec<Limit>,
    pub hint: String,
    pub created: u64,
    /// Made by a command and not in the config.
    pub saved: bool,
}

impl Key {
    /// `asked` is what the client calls it, `model` the entry that fits.
    pub fn may_use(&self, model: &str, asked: &str) -> bool {
        self.models.is_empty()
            || (self.models.iter()).any(|m| m == model || super::matched(m, asked).is_some())
    }

    /// Not all models are for it.
    pub fn is_limited(&self) -> bool {
        !self.models.is_empty()
    }

    pub fn show(&self) -> serde_json::Value {
        let limits: Vec<_> = self
            .limits
            .iter()
            .map(|l| {
                serde_json::json!({
                    "limit": l.text, "max": l.max, "used": l.count.with(|s| s.used),
                    "seconds_left": l.count.secs - now() % l.count.secs,
                })
            })
            .collect();
        serde_json::json!({
            "name": *self.name, "hint": self.hint, "models": self.models, "limits": limits,
            "created": self.created, "from": super::from(self.saved),
        })
    }

    /// Set tokens aside for a request. Or how long to wait until there are some again.
    ///
    /// What a request costs is only known afterwards, so it may go over the limit by itself.
    /// Those that run at the same time count with what they may need.
    pub fn enter(&self, tokens: u64) -> Result<(), Duration> {
        for (i, l) in self.limits.iter().enumerate() {
            let mut spent = true;
            let ok = l.count.with(|s| {
                if s.used + s.open >= l.max {
                    spent = s.used >= l.max;
                    return false;
                }
                match l.requests {
                    true => s.used += 1,
                    false => s.open += tokens,
                }
                true
            });
            if !ok {
                for l in &self.limits[..i] {
                    l.count.with(|s| match l.requests {
                        true => s.used = s.used.saturating_sub(1),
                        false => s.open = s.open.saturating_sub(tokens),
                    });
                }
                let left = l.count.secs - now() % l.count.secs;
                // those that run now have it, and may give most of it back
                let left = if spent { left } else { left.min(RUNNING) };
                return Err(Duration::from_secs(left));
            }
        }
        Ok(())
    }

    /// The request is over: what it really took instead of what was set aside.
    pub fn leave(&self, tokens: u64, used: u64) {
        for l in self.limits.iter().filter(|l| !l.requests) {
            l.count.with(|s| {
                s.open = s.open.saturating_sub(tokens);
                s.used = s.used.saturating_add(used);
            });
        }
    }
}

/// When to ask again if only requests that still run are in the way, in seconds.
const RUNNING: u64 = 5;

/// Of a key, a provider or a model.
pub fn good_name(name: &str) -> Result<(), String> {
    let fits = |c: char| c.is_ascii_alphanumeric() || "._-@".contains(c);
    match (1..=60).contains(&name.len()) && name.chars().all(fits) {
        true => Ok(()),
        false => Err(format!(
            "'{}' can not be a name. Use letters, digits and . _ - @",
            name.chars().take(60).collect::<String>().escape_debug()
        )),
    }
}

#[derive(Default)]
pub struct Keys(HashMap<[u8; 32], Arc<Key>>);

impl Keys {
    /// `key <name> <hash> [<limit>…] { limit … ; models … }`
    pub fn add(&mut self, n: &Node) -> Result<(), String> {
        let [name, hashed, limits @ ..] = n.args.as_slice() else {
            return Err(format!(
                "{}: usage: key <name> <hash>. `nginr ai key <name>` makes one without the config",
                n.loc()
            ));
        };
        let e = |m: String| format!("{}: {m}", n.loc());
        let mut words = limits.to_vec();
        let mut models = vec![];
        for c in n.children() {
            match c.name.as_str() {
                "limit" if !c.args.is_empty() => words.extend_from_slice(&c.args),
                "models" if !c.args.is_empty() => models.extend_from_slice(&c.args),
                "limit" | "models" => return Err(format!("{}: {} is empty", c.loc(), c.name)),
                o => return Err(format!("{}: unknown key option '{o}'", c.loc())),
            }
        }
        self.insert(name, hashed, models, &words).map_err(e)?;
        Ok(())
    }

    /// One that a command made. The config comes first where both have the name.
    pub fn add_saved(&mut self, k: &crate::saved::Key) -> Result<(), String> {
        let key = self.insert(&k.name, &k.hash, k.models.clone(), &k.limits)?;
        (key.hint, key.created, key.saved) = (k.hint.clone(), k.created, true);
        Ok(())
    }

    fn insert(
        &mut self,
        name: &str,
        hashed: &str,
        models: Vec<String>,
        limits: &[String],
    ) -> Result<&mut Key, String> {
        good_name(name)?;
        // never repeats what is there, it may be the key itself
        let digest = hashed.strip_prefix("sha256:").and_then(unhex);
        let digest = digest.ok_or_else(|| {
            format!(
                "key '{name}' needs its hash and not the key itself. `nginr ai key {name} --offline` makes both"
            )
        })?;
        let id = hex(&digest[..8]);
        let limits = limits
            .iter()
            .map(|w| {
                parse_limit(w, &id).ok_or_else(|| {
                    format!("'{w}' is not a limit such as 1M/day for tokens or 60r/m for requests")
                })
            })
            .collect::<Result<_, _>>()?;
        if self.0.values().any(|k| *k.name == *name) || self.0.contains_key(&digest) {
            return Err(format!("key '{name}' is there twice"));
        }
        let key = Arc::new(Key {
            name: name.into(),
            models,
            limits,
            hint: String::new(),
            created: 0,
            saved: false,
        });
        let key = self.0.entry(digest).insert_entry(key).into_mut();
        Ok(Arc::get_mut(key).expect("nobody else has it yet"))
    }

    pub fn all(&self) -> impl Iterator<Item = &Key> {
        self.0.values().map(|k| &**k)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn find(&self, headers: &http::HeaderMap) -> Option<Arc<Key>> {
        let bearer = headers.get_all(http::header::AUTHORIZATION).iter();
        let bearer = bearer.filter_map(|v| {
            let (scheme, key) = v.to_str().ok()?.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then_some(key.trim())
        });
        let plain = headers.get_all("x-api-key").iter();
        let plain = plain.filter_map(|v| v.to_str().ok());
        // looked up by the whole hash, whose timing says nothing about the key
        bearer
            .chain(plain)
            .find_map(|k| self.0.get(&hash(k)))
            .cloned()
    }
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The clock jumps a day ahead and back again.
    #[test]
    fn a_wrong_clock_gives_no_second_budget() {
        let c = Count {
            secs: 86400,
            state: Default::default(),
        };
        let today = now() / 86400;
        c.with(|s| s.used = 900);
        // as if it had been tomorrow in between
        *c.state.lock() = State {
            window: today + 1,
            used: 5,
            past: (today, 900),
            open: 0,
        };
        assert_eq!(c.with(|s| (s.window, s.used)), (today, 900));
        // a day that has not been seen before starts with what was used last
        *c.state.lock() = State {
            window: today + 1,
            used: 5,
            ..State::default()
        };
        assert_eq!(c.with(|s| s.used), 5);
        *c.state.lock() = State {
            window: today - 1,
            used: 5,
            ..State::default()
        };
        assert_eq!(c.with(|s| s.used), 0);
    }

    fn keys(src: &str) -> Result<Keys, String> {
        let doc =
            crate::config::parser::parse_str(&format!("a.test {{\n{src}\n}}"), "t", ".".as_ref());
        let mut k = Keys::default();
        for n in &doc.unwrap().sites[0].directives {
            k.add(n)?;
        }
        Ok(k)
    }

    fn with(name: &str, value: &str) -> http::HeaderMap {
        let mut h = http::HeaderMap::new();
        h.insert(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
        h
    }

    #[test]
    fn a_key_opens_only_as_itself() {
        let (key, hashed) = create().unwrap();
        let k = keys(&format!("key web {hashed}")).unwrap();
        for (h, v) in [
            ("authorization", format!("Bearer {key}")),
            ("authorization", format!("bearer  {key}")),
            ("x-api-key", key.clone()),
        ] {
            assert_eq!(&*k.find(&with(h, &v)).unwrap().name, "web");
        }
        for v in [
            &key[..key.len() - 1],
            &key.to_uppercase(),
            &hashed,
            "",
            "Bearer",
        ] {
            assert!(k.find(&with("x-api-key", v)).is_none(), "{v}");
            assert!(
                k.find(&with("authorization", &format!("Bearer {v}")))
                    .is_none()
            );
        }
        assert!(k.find(&with("authorization", &key)).is_none());
        // the key itself in the config is a mistake, and not repeated in the message
        let e = keys(&format!("key web {key}")).err().unwrap();
        assert!(!e.contains(&key) && e.contains("ai key"), "{e}");
        assert!(keys(&format!("key a {hashed}\nkey b {hashed}")).is_err());
        assert!(keys(&format!("key a {hashed} 5/never")).is_err());
        assert!(keys(&format!("key a {hashed} 0/day")).is_err());
    }

    #[test]
    fn limits_count_what_is_on_its_way() {
        let (key, hashed) = create().unwrap();
        let src = format!("key web {hashed} {{\nlimit 1k/week 3r/week\n}}");
        let k = keys(&src).unwrap().find(&with("x-api-key", &key)).unwrap();
        k.enter(600).unwrap();
        k.enter(600).unwrap();
        // 1200 of 1000 are set aside
        assert!(k.enter(1).unwrap_err() <= Duration::from_secs(7 * 86400));
        k.leave(600, 10);
        k.leave(600, 20);
        k.enter(5).unwrap();
        k.leave(5, 5);
        // the refused one did not count as a request, the three others did
        assert!(k.enter(1).is_err());
        // a reload finds the same counts
        let k = keys(&src).unwrap().find(&with("x-api-key", &key)).unwrap();
        assert!(k.enter(1).is_err());
        let used = k.limits[0].count.with(|s| (s.used, s.open));
        assert_eq!(used, (35, 0));
    }
}
