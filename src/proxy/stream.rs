//! Layer-4 TCP proxy (nginx `stream` module) — built in, no plugin build needed.
//!
//! ```text
//! tcp/:5432 {
//!     proxy 10.0.0.1:5432 10.0.0.2:5432 {
//!         lb_policy least_conn
//!         dial_timeout 3s
//!     }
//!     allow 10.0.0.0/8
//!     deny all
//! }
//! ```

use super::upstream::{Policy, Upstream};
use crate::config::parser::Node;
use crate::http::Ctx;
use crate::util::Cidr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::net::TcpStream;

pub struct StreamProxy {
    ups: Vec<Upstream>,
    policy: Policy,
    dial_timeout: Duration,
    max_fails: u32,
    fail_duration: Duration,
    rules: Vec<(bool, Vec<Cidr>, bool)>, // (allow, nets, all)
    idle_timeout: Option<Duration>,
}

impl StreamProxy {
    pub fn build(directives: &[Node]) -> Result<StreamProxy, String> {
        let mut proxy: Option<&Node> = None;
        let mut rules = Vec::new();
        for d in directives {
            match d.name.as_str() {
                "proxy" | "reverse_proxy" => proxy = Some(d),
                "allow" | "deny" => {
                    let mut nets = Vec::new();
                    let mut all = false;
                    for a in &d.args {
                        if a == "all" {
                            all = true;
                        } else {
                            nets.push(
                                Cidr::parse(a)
                                    .ok_or_else(|| format!("{}: bad address {a}", d.loc()))?,
                            );
                        }
                    }
                    rules.push((d.name == "allow", nets, all));
                }
                other => {
                    return Err(format!(
                        "{}: unknown tcp directive '{other}' (expected proxy/allow/deny)",
                        d.loc()
                    ));
                }
            }
        }
        let n = proxy.ok_or("tcp server needs a 'proxy' directive")?;
        let mut specs = n.args.clone();
        let mut policy_args = vec![];
        let mut dial_timeout = Duration::from_secs(5);
        let mut max_fails = 1;
        let mut fail_duration = Duration::from_secs(10);
        let mut idle_timeout = None;
        for c in n.children() {
            let dur = || {
                c.args
                    .first()
                    .and_then(|v| crate::util::parse_duration(v))
                    .ok_or_else(|| format!("{}: needs a duration", c.loc()))
            };
            match c.name.as_str() {
                "to" => specs.extend(c.args.iter().cloned()),
                "lb_policy" => policy_args = c.args.clone(),
                "dial_timeout" => dial_timeout = dur()?,
                "max_duration" => idle_timeout = Some(dur()?),
                "max_fails" => max_fails = c.args.first().and_then(|v| v.parse().ok()).unwrap_or(1),
                "fail_duration" | "fail_timeout" => fail_duration = dur()?,
                other => return Err(format!("{}: unknown proxy option '{other}'", c.loc())),
            }
        }
        let mut ups = Vec::new();
        for s in &specs {
            if let Some(w) = s.strip_prefix("weight=") {
                if let Some(last) = ups.last_mut() {
                    let last: &mut Upstream = last;
                    last.weight = w.parse().unwrap_or(1);
                }
                continue;
            }
            let mut u = Upstream::parse(s, false).map_err(|e| format!("{}: {e}", n.loc()))?;
            u.state = super::upstream::UpstreamState::get(&format!("tcp://{}", u.hostport));
            ups.push(u);
        }
        if ups.is_empty() {
            return Err(format!("{}: proxy needs at least one upstream", n.loc()));
        }
        let policy = Policy::parse(&policy_args, &ups).map_err(|e| format!("{}: {e}", n.loc()))?;
        Ok(StreamProxy {
            ups,
            policy,
            dial_timeout,
            max_fails,
            fail_duration,
            rules,
            idle_timeout,
        })
    }

    fn permitted(&self, ip: std::net::IpAddr) -> bool {
        for (allow, nets, all) in &self.rules {
            if *all || nets.iter().any(|c| c.contains(ip)) {
                return *allow;
            }
        }
        true
    }

    pub async fn serve(
        self: Arc<Self>,
        mut inbound: TcpStream,
        remote: SocketAddr,
        local: SocketAddr,
    ) {
        if !self.permitted(remote.ip()) {
            return;
        }
        // Hash policies key on the client address.
        let req = http::Request::new(crate::http::empty_body());
        let ctx = Ctx::new(remote, local, false, "/".parse().unwrap());
        let mut tried = Vec::new();
        loop {
            let Some(i) = self.policy.select(&self.ups, &req, &ctx, &tried) else {
                tracing::warn!(%remote, "tcp: no upstream available");
                return;
            };
            tried.push(i);
            let up = &self.ups[i];
            match tokio::time::timeout(self.dial_timeout, TcpStream::connect(&*up.hostport)).await {
                Ok(Ok(mut out)) => {
                    let _ = out.set_nodelay(true);
                    up.state.inflight.fetch_add(1, Ordering::Relaxed);
                    up.state.requests.fetch_add(1, Ordering::Relaxed);
                    let copy = tokio::io::copy_bidirectional(&mut inbound, &mut out);
                    let _ = match self.idle_timeout {
                        Some(t) => tokio::time::timeout(t, copy).await.unwrap_or(Ok((0, 0))),
                        None => copy.await,
                    };
                    up.state.inflight.fetch_sub(1, Ordering::Relaxed);
                    return;
                }
                _ => {
                    up.state.record_failure(self.max_fails, self.fail_duration);
                    tracing::warn!(upstream = %up.hostport, "tcp: dial failed");
                    if tried.len() >= self.ups.len() {
                        return;
                    }
                }
            }
        }
    }
}
