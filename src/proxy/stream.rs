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
use crate::http::handlers::limits::Access;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;

pub struct StreamProxy {
    ups: Vec<Upstream>,
    policy: Policy,
    dial_timeout: Duration,
    max_fails: u32,
    fail_duration: Duration,
    rules: Access,
    geo: Option<Arc<crate::geoip::Geo>>,
    idle_timeout: Option<Duration>,
    /// Tell the upstream who the client is: Some(true) with version 2 of the protocol.
    send_proxy: Option<bool>,
}

impl StreamProxy {
    pub fn build(
        directives: &[Node],
        geo: Option<Arc<crate::geoip::Geo>>,
    ) -> Result<StreamProxy, String> {
        let mut proxy: Option<&Node> = None;
        let mut rules = Vec::new();
        for d in directives {
            match d.name.as_str() {
                "proxy" | "reverse_proxy" => proxy = Some(d),
                "allow" | "deny" => rules.push((None, d.clone())),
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
        let mut send_proxy = None;
        for c in n.children() {
            match c.name.as_str() {
                "to" => specs.extend(c.args.iter().cloned()),
                "lb_policy" => policy_args = c.args.clone(),
                "dial_timeout" => dial_timeout = c.duration()?,
                "max_duration" => idle_timeout = Some(c.duration()?),
                "max_fails" => max_fails = c.number()?,
                "fail_duration" | "fail_timeout" => fail_duration = c.duration()?,
                "proxy_protocol" => {
                    send_proxy = match c.args.first().map(String::as_str) {
                        Some("v1") => Some(false),
                        None | Some("v2") => Some(true),
                        _ => return Err(format!("{}: proxy_protocol is v1 or v2", c.loc())),
                    }
                }
                other => return Err(format!("{}: unknown proxy option '{other}'", c.loc())),
            }
        }
        let mut ups = Vec::new();
        for s in &specs {
            if let Some(w) = s.strip_prefix("weight=") {
                if let Some(last) = ups.last_mut() {
                    let last: &mut Upstream = last;
                    last.weight = w
                        .parse()
                        .map_err(|_| format!("{}: bad value in '{s}'", n.loc()))?;
                }
                continue;
            }
            let mut u = Upstream::parse(s, false).map_err(|e| format!("{}: {e}", n.loc()))?;
            if u.is_unix() {
                return Err(format!(
                    "{}: a tcp proxy can not use a unix socket",
                    n.loc()
                ));
            }
            u.state = super::upstream::UpstreamState::get(&format!("tcp://{}", u.hostport));
            ups.push(u);
        }
        if ups.is_empty() {
            return Err(format!("{}: proxy needs at least one upstream", n.loc()));
        }
        let policy = Policy::parse(&policy_args, &ups).map_err(|e| format!("{}: {e}", n.loc()))?;
        if matches!(policy, Policy::Sticky(_)) {
            return Err(format!(
                "{}: there are no cookies in tcp, use lb_policy ip_hash",
                n.loc()
            ));
        }
        Ok(StreamProxy {
            ups,
            policy,
            dial_timeout,
            max_fails,
            fail_duration,
            rules: Access::build(&rules, !rules.iter().any(|(_, n)| n.name == "deny"))?,
            geo,
            idle_timeout,
            send_proxy,
        })
    }

    pub async fn serve(
        self: Arc<Self>,
        mut inbound: TcpStream,
        remote: SocketAddr,
        local: SocketAddr,
    ) {
        let ip = remote.ip();
        if !self.rules.admits(ip, self.geo.as_deref(), |_| true) {
            return;
        }
        if crate::crowdsec::blocks(remote.ip()) {
            crate::metrics::CROWDSEC_BLOCKED.inc();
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
            match super::dial::tcp(&up.hostport, self.dial_timeout).await {
                Ok(mut out) => {
                    let _busy = up.state.begin();
                    up.state.requests.inc();
                    // finds peers that vanished without a word
                    // the client's side has it from the listener
                    crate::server::listener::keep_alive(&out);
                    if let Some(v2) = self.send_proxy {
                        use tokio::io::AsyncWriteExt;
                        let h = crate::server::proxy_protocol::header(v2, remote, local);
                        if out.write_all(&h).await.is_err() {
                            return;
                        }
                    }
                    let copy = super::tunnel::run(&mut inbound, &mut out, 16 * 1024, None);
                    let _ = match self.idle_timeout {
                        Some(t) => tokio::time::timeout(t, copy).await.unwrap_or(Ok(())),
                        None => copy.await,
                    };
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
