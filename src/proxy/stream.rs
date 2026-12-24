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
use std::sync::atomic::{AtomicBool, Ordering};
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
    /// Tell the upstream who the client is: Some(true) with version 2 of the protocol.
    send_proxy: Option<bool>,
}

/// How long one side may stay silent after the other has finished sending.
const HALF_CLOSED: Duration = Duration::from_secs(60);

/// Copy both ways. Once one side is done the other gets to finish, but not to hold the
/// connection without sending anything.
async fn relay(a: &mut TcpStream, b: &mut TcpStream) -> std::io::Result<(u64, u64)> {
    async fn pump(
        r: &mut tokio::net::tcp::ReadHalf<'_>,
        w: &mut tokio::net::tcp::WriteHalf<'_>,
        other_done: &AtomicBool,
        done: &AtomicBool,
        wake: &tokio::sync::Notify,
    ) -> std::io::Result<u64> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = vec![0; 16 * 1024];
        let mut total = 0;
        loop {
            let n = tokio::select! {
                biased;
                n = r.read(&mut buf) => n?,
                _ = wake.notified(), if !other_done.load(Ordering::Relaxed) => continue,
                _ = tokio::time::sleep(HALF_CLOSED), if other_done.load(Ordering::Relaxed) => {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
            };
            if n == 0 {
                break;
            }
            w.write_all(&buf[..n]).await?;
            total += n as u64;
        }
        w.shutdown().await?;
        done.store(true, Ordering::Relaxed);
        Ok(total)
    }
    let (a_done, b_done) = (AtomicBool::new(false), AtomicBool::new(false));
    let (a_wake, b_wake) = (tokio::sync::Notify::new(), tokio::sync::Notify::new());
    let (mut ar, mut aw) = a.split();
    let (mut br, mut bw) = b.split();
    tokio::try_join!(
        async {
            let r = pump(&mut ar, &mut bw, &b_done, &a_done, &a_wake).await;
            b_wake.notify_one();
            r
        },
        async {
            let r = pump(&mut br, &mut aw, &a_done, &b_done, &b_wake).await;
            a_wake.notify_one();
            r
        }
    )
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
        Ok(StreamProxy {
            ups,
            policy,
            dial_timeout,
            max_fails,
            fail_duration,
            rules,
            idle_timeout,
            send_proxy,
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
            match tokio::time::timeout(self.dial_timeout, TcpStream::connect(&*up.hostport)).await {
                Ok(Ok(mut out)) => {
                    let _ = out.set_nodelay(true);
                    let _busy = up.state.begin();
                    up.state.requests.inc();
                    // finds peers that vanished without a word
                    let ka = socket2::TcpKeepalive::new().with_time(Duration::from_secs(60));
                    let _ = socket2::SockRef::from(&inbound).set_tcp_keepalive(&ka);
                    let _ = socket2::SockRef::from(&out).set_tcp_keepalive(&ka);
                    if let Some(v2) = self.send_proxy {
                        use tokio::io::AsyncWriteExt;
                        let h = crate::server::proxy_protocol::header(v2, remote, local);
                        if out.write_all(&h).await.is_err() {
                            return;
                        }
                    }
                    let copy = relay(&mut inbound, &mut out);
                    let _ = match self.idle_timeout {
                        Some(t) => tokio::time::timeout(t, copy).await.unwrap_or(Ok((0, 0))),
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
