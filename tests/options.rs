//! Every option does what it says. The last test here fails when one is added without a test.

use nginr::server::Server;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

mod common;
use common::{alone, free_port};

/// Sends a request down the full pipeline.
const FULL: &str = "\theader X-Uri {http.request.uri}\n";
const LANES: [&str; 2] = ["", FULL];

fn load(global: &str, src: &str) -> Result<nginr::config::build::Runtime, String> {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap().keep();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n{global}\n}}\n{src}",
        dir.display()
    );
    nginr::config::build::load_str(&src, "test")
}

/// Ends with the test.
struct Up(Arc<Server>);

impl Drop for Up {
    fn drop(&mut self) {
        self.0.trigger_shutdown();
    }
}

async fn start(global: &str, src: &str) -> Up {
    let rt = load(global, src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let s = Server::new(rt, None);
    s.start().await.unwrap();
    Up(s)
}

/// An app that answers with its name, or with what was set for a path.
struct App {
    port: u16,
    /// By path: the status, more header lines and the body.
    says: parking_lot::Mutex<HashMap<String, (u16, String, String)>>,
    seen: parking_lot::Mutex<Vec<String>>,
    connections: AtomicUsize,
    name: String,
}

impl App {
    async fn new(name: &str) -> Arc<App> {
        // one that no other test had, since nginr remembers how an address did
        loop {
            // and somebody else can be faster
            if let Ok(l) = TcpListener::bind(("127.0.0.1", free_port())).await {
                return App::with(name, l);
            }
        }
    }

    async fn on(name: &str, port: u16) -> Arc<App> {
        App::with(name, TcpListener::bind(("127.0.0.1", port)).await.unwrap())
    }

    fn with(name: &str, l: TcpListener) -> Arc<App> {
        let app = Arc::new(App {
            port: l.local_addr().unwrap().port(),
            says: Default::default(),
            seen: Default::default(),
            connections: AtomicUsize::new(0),
            name: name.into(),
        });
        let me = app.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                me.connections.fetch_add(1, SeqCst);
                tokio::spawn(me.clone().serve(s));
            }
        });
        app
    }

    async fn serve(self: Arc<App>, mut s: TcpStream) {
        loop {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                match s.read_u8().await {
                    Ok(b) => head.push(b),
                    Err(_) => return,
                }
            }
            let head = String::from_utf8(head).unwrap();
            let path = head.split(' ').nth(1).unwrap().to_string();
            let said = self.says.lock().get(&path).cloned();
            let (status, more, body) = said.unwrap_or((200, String::new(), self.name.clone()));
            self.seen.lock().push(head);
            if status == 0 {
                // says nothing
                sleep(Duration::from_secs(60)).await;
            }
            let r = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n{more}\r\n{body}",
                body.len()
            );
            if s.write_all(r.as_bytes()).await.is_err() {
                return;
            }
        }
    }

    fn say(&self, path: &str, status: u16, more: &str, body: &str) {
        let what = (status, more.to_string(), body.to_string());
        self.says.lock().insert(path.into(), what);
    }

    fn asked(&self, path: &str) -> usize {
        let start = format!("GET {path} ");
        let seen = self.seen.lock();
        seen.iter().filter(|h| h.starts_with(&start)).count()
    }
}

async fn raw(port: u16, ask: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(ask.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let read = s.read_to_end(&mut out);
    let _ = tokio::time::timeout(Duration::from_secs(20), read)
        .await
        .expect("an answer in time");
    String::from_utf8_lossy(&out).into_owned()
}

async fn ask(port: u16, path: &str, more: &str) -> String {
    raw(
        port,
        &format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n{more}\r\n"),
    )
    .await
}

fn body(r: &str) -> &str {
    r.split_once("\r\n\r\n").map_or("", |(_, b)| b)
}

fn status(r: &str) -> u16 {
    r.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0)
}

async fn until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    let t = Instant::now();
    while !f().await {
        assert!(t.elapsed() < Duration::from_secs(10), "waited for {what}");
        sleep(Duration::from_millis(25)).await;
    }
}

fn client() -> reqwest::Client {
    nginr::init_crypto();
    reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

// ---- reverse_proxy ----

#[tokio::test(flavor = "multi_thread")]
async fn health_checks() {
    for lane in LANES {
        let (a, b, side) = (
            App::new("a").await,
            App::new("b").await,
            App::new("side").await,
        );
        let port = free_port();
        let up = |port: u16, more: &str| {
            format!(
                ":{port} {{\n{lane}\treverse_proxy 127.0.0.1:{} 127.0.0.1:{} {{\n\t\tlb_policy first\n\t\thealth_interval 50ms\n\t\thealth_timeout 200ms\n{more}\t}}\n}}\n",
                a.port, b.port
            )
        };
        a.say("/health", 200, "", "all fine");
        b.say("/health", 200, "", "all fine");
        let _s = start(
            "",
            &up(
                port,
                "\t\thealth_uri /health\n\t\thealth_status 204 2xx\n\t\thealth_body fine\n",
            ),
        )
        .await;
        let says = async |n: &str| body(&ask(port, "/", "").await) == n;
        until("a", async || says("a").await).await;
        for (status, text) in [(500, "all fine"), (200, "broken"), (0, "")] {
            a.say("/health", status, "", text);
            until("a to be left out", async || says("b").await).await;
            a.say("/health", 200, "", "all fine");
            until("a to come back", async || says("a").await).await;
        }
        // on another port, by the other name of the option, and without the first slash
        for uri in ["health_path /side", "health_uri side"] {
            side.say("/side", 204, "", "");
            let port = free_port();
            let more = format!(
                "\t\t{uri}\n\t\thealth_port {}\n\t\thealth_status 204\n",
                side.port
            );
            let _s = start("", &up(port, &more)).await;
            until("a check on the side", async || side.asked("/side") > 0).await;
            assert_eq!(body(&ask(port, "/", "").await), "a");
            side.seen.lock().clear();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn failures_that_are_counted() {
    for lane in LANES {
        for name in ["fail_duration", "fail_timeout"] {
            let (a, b) = (App::new("a").await, App::new("b").await);
            a.say("/", 503, "", "busy");
            let port = free_port();
            let _s = start(
                "",
                &format!(
                    ":{port} {{\n{lane}\treverse_proxy 127.0.0.1:{} 127.0.0.1:{} {{\n\t\tlb_policy first\n\t\tunhealthy_status 5xx\n\t\tmax_fails 2\n\t\t{name} 1s\n\t}}\n}}\n",
                    a.port, b.port
                ),
            )
            .await;
            for want in ["busy", "busy", "b", "b"] {
                assert_eq!(body(&ask(port, "/", "").await), want);
            }
            a.say("/", 200, "", "a");
            until("its time to pass", async || {
                body(&ask(port, "/", "").await) == "a"
            })
            .await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_for_an_app_that_starts() {
    for lane in LANES {
        // with a long interval the next try comes later than the app
        for (interval, least, most) in [("50ms", 250, 1000), ("1500ms", 1400, 2900)] {
            let (port, app) = (free_port(), free_port());
            let _s = start(
                "",
                &format!(
                    ":{port} {{\n{lane}\treverse_proxy 127.0.0.1:{app} {{\n\t\tlb_try_duration 5s\n\t\tlb_try_interval {interval}\n\t\tmax_fails 0\n\t}}\n}}\n"
                ),
            )
            .await;
            tokio::spawn(async move {
                sleep(Duration::from_millis(300)).await;
                App::on("late", app).await;
            });
            let t = Instant::now();
            assert_eq!(body(&ask(port, "/", "").await), "late");
            let took = t.elapsed().as_millis();
            assert!((least..most).contains(&took), "{interval}: {took} ms");
        }
    }
}

/// Every worker has its own, so all of it comes from one client.
#[tokio::test(flavor = "multi_thread")]
async fn connections_that_are_kept() {
    for lane in LANES {
        for (option, fresh) in [
            ("keepalive off", true),
            ("keepalive_idle_conns 0", true),
            ("keepalive_idle_conns_per_host 0", true),
            ("keepalive 30s", false),
            ("keepalive_idle_conns 4", false),
        ] {
            let app = App::new("a").await;
            let port = free_port();
            let _s = start(
                "",
                &format!(
                    ":{port} {{\n{lane}\treverse_proxy 127.0.0.1:{} {{\n\t\ttransport http {{\n\t\t\t{option}\n\t\t}}\n\t}}\n}}\n",
                    app.port
                ),
            )
            .await;
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            for _ in 0..4 {
                s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
                    .await
                    .unwrap();
                let mut got = Vec::new();
                while !got.ends_with(b"\r\n\r\na") {
                    got.push(s.read_u8().await.unwrap());
                }
            }
            let n = app.connections.load(SeqCst);
            assert_eq!(n, if fresh { 4 } else { 1 }, "{option}{lane}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http_versions_for_an_app() {
    let (tls, clear) = (free_port(), free_port());
    let _app = start(
        &format!(
            "\thttp_port {}\n\thttps_port {tls}\n\tservers {{\n\t\tprotocols h1 h2 h2c\n\t}}",
            free_port()
        ),
        &format!("https://localhost:{tls} {{\n\ttls internal\n\trespond {{proto}}\n}}\nhttp://localhost:{clear} {{\n\trespond {{proto}}\n}}\n"),
    )
    .await;
    for (versions, tls_says, clear_says) in [
        ("", "HTTP/2.0", "HTTP/1.1"),
        ("versions 1.1", "HTTP/1.1", "HTTP/1.1"),
        ("versions 1.1 2", "HTTP/2.0", "HTTP/1.1"),
        ("versions h2c 2", "", "HTTP/2.0"),
    ] {
        for (to, says) in [
            (format!("https://localhost:{tls}"), tls_says),
            (format!("localhost:{clear}"), clear_says),
        ] {
            if says.is_empty() {
                continue;
            }
            let port = free_port();
            let skip = match to.starts_with("https") {
                true => "tls_insecure_skip_verify",
                false => "",
            };
            let _s = start(
                "",
                &format!(":{port} {{\n\treverse_proxy {to} {{\n\t\theader_up Host localhost\n\t\ttransport http {{\n\t\t\t{versions}\n\t\t\t{skip}\n\t\t}}\n\t}}\n}}\n"),
            )
            .await;
            let r = ask(port, "/", "").await;
            assert!(body(&r).contains(says), "{versions} {to}: {r}");
        }
    }
    let bad = "http://a.test {\n\treverse_proxy a:1 {\n\t\ttransport http {\n\t\t\tversions 7\n\t\t}\n\t}\n}\n";
    assert!(load("", bad).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn weights() {
    for lane in LANES {
        for policy in [
            "round_robin",
            "weighted_round_robin",
            "least_conn",
            "random",
            "smart",
        ] {
            let (a, b) = (App::new("a").await, App::new("b").await);
            let port = free_port();
            let _s = start(
                "",
                &format!(
                    ":{port} {{\n{lane}\treverse_proxy 127.0.0.1:{} weight=3 127.0.0.1:{} {{\n\t\tlb_policy {policy}\n\t}}\n}}\n",
                    a.port, b.port
                ),
            )
            .await;
            for _ in 0..80 {
                ask(port, "/", "").await;
            }
            let (a, b) = (a.asked("/"), b.asked("/"));
            assert_eq!(a + b, 80);
            match policy {
                "round_robin" | "weighted_round_robin" => {
                    assert!((55..=65).contains(&a), "{a} {b}")
                }
                // it goes by the time, and one slow answer on a busy machine decides here. That
                // the weights count is looked at where the times are known
                "smart" => assert!(a > 0 && b > 0, "{a} {b}"),
                _ => assert!(a > b && b > 5, "{policy}: {a} {b}"),
            }
        }
    }
}

/// One that has a lot to do gets nothing more.
#[tokio::test(flavor = "multi_thread")]
async fn the_less_busy_of_two() {
    for policy in ["p2c", "random_choose 2", "least_conn", "smart"] {
        let (a, b) = (App::new("a").await, App::new("b").await);
        a.say("/slow", 0, "", "");
        b.say("/slow", 0, "", "");
        let port = free_port();
        let _s = start(
            "",
            &format!(
                ":{port} {{\n\treverse_proxy 127.0.0.1:{} 127.0.0.1:{} {{\n\t\tlb_policy {policy}\n\t}}\n}}\n",
                a.port, b.port
            ),
        )
        .await;
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(b"GET /slow HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        let slow = || a.asked("/slow") + b.asked("/slow") == 1;
        until("it to be busy", async || slow()).await;
        let other = if a.asked("/slow") == 1 { "b" } else { "a" };
        for _ in 0..20 {
            assert_eq!(body(&ask(port, "/", "").await), other, "{policy}");
        }
    }
}

/// The same key leads to the same app, also when another app is gone.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_app_for_the_same_key() {
    let apps = [
        App::new("a").await,
        App::new("b").await,
        App::new("c").await,
    ];
    let to: String = apps
        .iter()
        .map(|a| format!(" 127.0.0.1:{}", a.port))
        .collect();
    let less: String = apps[..2]
        .iter()
        .map(|a| format!(" 127.0.0.1:{}", a.port))
        .collect();
    for (policy, varies) in [
        ("ip_hash", false),
        ("client_ip_hash", false),
        ("uri_hash", true),
        ("header X-Key", true),
        ("cookie key", true),
        ("ketama {query.key}", true),
        ("hash {query.key}", true),
    ] {
        let (port, small) = (free_port(), free_port());
        let _s = start(
            "",
            &format!(
                ":{port} {{\n\treverse_proxy{to} {{\n\t\tlb_policy {policy}\n\t}}\n}}\n:{small} {{\n\treverse_proxy{less} {{\n\t\tlb_policy {policy}\n\t}}\n}}\n"
            ),
        )
        .await;
        let mut all = std::collections::HashSet::new();
        for i in 0..30 {
            let one = async |port| {
                let more = format!("X-Key: k{i}\r\nCookie: key=k{i}\r\n");
                body(&ask(port, &format!("/?key=k{i}"), &more).await).to_string()
            };
            let (x, again, y) = (one(port).await, one(port).await, one(small).await);
            assert_eq!(x, again, "{policy}");
            assert!(x == y || x == "c", "{policy}: {x} went to {y}");
            all.insert(x);
        }
        assert_eq!(all.len(), if varies { 3 } else { 1 }, "{policy}");
    }
}

/// The part of `Set-Cookie` that a client sends back.
fn cookie(r: &str) -> Option<String> {
    let l = r
        .lines()
        .find(|l| l.to_lowercase().starts_with("set-cookie: "))?;
    Some(l[12..].split(';').next().unwrap().to_string())
}

/// Clients stay where they were, with a cookie that nginr sets.
#[tokio::test(flavor = "multi_thread")]
async fn a_cookie_that_keeps_clients() {
    for (policy, name) in [
        ("sticky", "lb"),
        ("cookie", "lb"),
        ("sticky srv", "srv"),
        ("sticky srv secret", "srv"),
    ] {
        for lane in LANES {
            let (a, b) = (App::new("a").await, App::new("b").await);
            for app in [&a, &b] {
                app.say("/own", 200, "Set-Cookie: own=1\r\n", &app.name);
            }
            let port = free_port();
            let _s = start(
                "",
                &format!(
                    ":{port} {{\n{lane}\treverse_proxy 127.0.0.1:{} 127.0.0.1:{} {{\n\t\tlb_policy {policy}\n\t\tlb_retries 1\n\t\thealth_uri /health\n\t\thealth_interval 50ms\n\t}}\n}}\n",
                    a.port, b.port
                ),
            )
            .await;
            let mut seen = HashMap::new();
            for _ in 0..40 {
                let r = ask(port, "/", "").await;
                assert!(r.contains("; Path=/; HttpOnly; SameSite=Lax"), "{r}");
                let c = cookie(&r).unwrap();
                assert!(
                    c.starts_with(&format!("{name}=")) && !c.contains("127.0"),
                    "{c}"
                );
                seen.insert(c, body(&r).to_string());
            }
            assert_eq!(seen.len(), 2, "{policy}: {seen:?}");
            for (c, app) in &seen {
                for _ in 0..5 {
                    let r = ask(port, "/", &format!("Cookie: x=1; {c}\r\n")).await;
                    assert_eq!((body(&r), cookie(&r)), (&**app, None), "{policy}");
                }
            }
            // what the app sets stays, and a cookie that says nothing is replaced
            let r = ask(port, "/own", &format!("Cookie: {name}=nonsense\r\n")).await;
            assert_eq!(r.to_lowercase().matches("set-cookie: ").count(), 2, "{r}");
            // its app is gone: another one, and the client stays there
            let at_a = seen.iter().find(|(_, app)| *app == "a").unwrap().0;
            a.say("/health", 500, "", "");
            until("a to be left out", async || {
                let r = ask(port, "/", &format!("Cookie: {at_a}\r\n")).await;
                body(&r) == "b" && cookie(&r).is_some_and(|c| seen[&c] == "b")
            })
            .await;
        }
    }
    for bad in ["sticky a=b", "sticky a b c"] {
        let src = format!(
            "http://a.test {{\n\treverse_proxy a:1 b:1 {{\n\t\tlb_policy {bad}\n\t}}\n}}\n"
        );
        assert!(load("", &src).is_err(), "{bad}");
    }
    let tcp = "tcp://:9 {\n\tproxy a:1 b:1 {\n\t\tlb_policy sticky\n\t}\n}\n";
    assert!(load("", tcp).is_err());
}

/// Those without the cookie or the field do not all go to the same app.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_to_go_by() {
    for policy in ["cookie sid", "header X-Key", "hash {query.k}"] {
        let (a, b) = (App::new("a").await, App::new("b").await);
        let port = free_port();
        let _s = start(
            "",
            &format!(
                ":{port} {{\n\treverse_proxy 127.0.0.1:{} 127.0.0.1:{} {{\n\t\tlb_policy {policy}\n\t}}\n}}\n",
                a.port, b.port
            ),
        )
        .await;
        for _ in 0..40 {
            ask(port, "/", "").await;
        }
        assert!(a.asked("/") > 3 && b.asked("/") > 3, "{policy}");
    }
}

/// Everything streams, whatever a Caddyfile says about buffers.
#[tokio::test(flavor = "multi_thread")]
async fn answers_are_not_held_back() {
    for option in ["flush_interval -1", "buffer_requests", "buffer_responses"] {
        for lane in LANES {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let app = l.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let _ = s.read(&mut [0; 4096]).await;
                let first = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n";
                s.write_all(first.as_bytes()).await.unwrap();
                sleep(Duration::from_secs(30)).await;
            });
            let port = free_port();
            let _s = start(
                "",
                &format!(":{port} {{\n{lane}\tencode\n\treverse_proxy 127.0.0.1:{app} {{\n\t\t{option}\n\t}}\n}}\n"),
            )
            .await;
            let mut r = client()
                .get(format!("http://127.0.0.1:{port}/"))
                .send()
                .await
                .unwrap();
            let c = tokio::time::timeout(Duration::from_secs(3), r.chunk()).await;
            assert_eq!(&c.expect(option).unwrap().unwrap()[..], b"data: 1\n\n");
        }
    }
}

// ---- tcp ----

#[tokio::test(flavor = "multi_thread")]
async fn tcp_options() {
    let app = App::new("a").await;
    for name in ["fail_duration", "fail_timeout"] {
        let (port, dead) = (free_port(), free_port());
        let _s = start(
            "",
            &format!(
                "tcp://:{port} {{\n\tproxy 127.0.0.1:{dead} 127.0.0.1:{} {{\n\t\tlb_policy first\n\t\tmax_fails 1\n\t\t{name} 1s\n\t\tmax_duration 700ms\n\t}}\n}}\n",
                app.port
            ),
        )
        .await;
        assert_eq!(body(&ask(port, "/", "").await), "a");
        // the first one is up now, and gets its turn when the time is over
        let first = App::on("first", dead).await;
        assert_eq!(body(&ask(port, "/", "").await), "a");
        until("the first", async || {
            body(&ask(port, "/", "").await) == "first"
        })
        .await;
        drop(first);
        // nobody says anything
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let t = Instant::now();
        let end = tokio::time::timeout(Duration::from_secs(5), s.read(&mut [0; 9])).await;
        assert!(end.is_ok() && t.elapsed() > Duration::from_millis(500));
    }
}

// ---- cache ----

#[tokio::test(flavor = "multi_thread")]
async fn cache_options() {
    let app = App::new("a").await;
    let port = free_port();
    let _s = start(
        "",
        &format!(
            ":{port} {{\n\tcache {{\n\t\tmax_ttl 1s\n\t\tstale 30s\n\t\tmax_item_size 1KB\n\t}}\n\treverse_proxy 127.0.0.1:{} {{\n\t\tmax_fails 0\n\t}}\n}}\n",
            app.port
        ),
    )
    .await;
    let long = "Cache-Control: max-age=9999\r\n";
    app.say("/page", 200, long, "one");
    app.say("/big", 200, long, &"x".repeat(2000));
    for _ in 0..3 {
        assert_eq!(body(&ask(port, "/page", "").await), "one");
        assert_eq!(body(&ask(port, "/big", "").await).len(), 2000);
    }
    assert_eq!((app.asked("/page"), app.asked("/big")), (1, 3));
    // `max_ttl` counts more than what the app says
    app.say("/page", 200, long, "two");
    until("the new page", async || {
        body(&ask(port, "/page", "").await) == "two"
    })
    .await;
    // and an app in trouble is covered by the old page
    app.say("/page", 500, "", "broken");
    sleep(Duration::from_millis(1200)).await;
    for _ in 0..3 {
        assert_eq!(body(&ask(port, "/page", "").await), "two");
    }
}

// ---- other handlers ----

#[tokio::test(flavor = "multi_thread")]
async fn small_answers_are_not_compressed() {
    let app = App::new("a").await;
    let html = "Content-Type: text/html\r\n";
    app.say("/small", 200, html, &"x".repeat(1999));
    app.say("/large", 200, html, &"x".repeat(2001));
    let port = free_port();
    let _s = start(
        "",
        &format!(":{port} {{\n\tencode gzip {{\n\t\tminimum_length 2000\n\t}}\n\treverse_proxy 127.0.0.1:{}\n}}\n", app.port),
    )
    .await;
    for (path, packed) in [("/small", false), ("/large", true)] {
        let r = ask(port, path, "Accept-Encoding: gzip\r\n").await;
        let is = r.to_lowercase().contains("content-encoding: gzip");
        assert_eq!(is, packed, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rates_by_the_minute_and_hour() {
    for rate in ["2r/m", "2r/minute", "2r/h", "2r/hour"] {
        let port = free_port();
        let _s = start(
            "",
            &format!(":{port} {{\n\trate_limit {rate}\n\trespond ok\n}}\n"),
        )
        .await;
        let mut got = Vec::new();
        for _ in 0..4 {
            got.push(status(&ask(port, "/", "").await));
        }
        assert_eq!(got.last(), Some(&429), "{rate}: {got:?}");
        assert_eq!(got[0], 200, "{rate}: {got:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_is_cut_off_and_a_password() {
    let hash = bcrypt::hash("secret", 4).unwrap();
    for name in ["basicauth", "basic_auth"] {
        let port = free_port();
        let _s = start(
            "",
            &format!(
                ":{port} {{\n\thandle /gone {{\n\t\tabort\n\t}}\n\t{name} /in/* {{\n\t\tann {hash}\n\t}}\n\trespond ok\n}}\n"
            ),
        )
        .await;
        assert_eq!(ask(port, "/gone", "").await, "");
        assert_eq!(status(&ask(port, "/in/x", "").await), 401);
        // ann:wrong and ann:secret
        for (key, want) in [("YW5uOndyb25n", 401), ("YW5uOnNlY3JldA==", 200)] {
            let r = ask(port, "/in/x", &format!("Authorization: Basic {key}\r\n")).await;
            assert_eq!(status(&r), want, "{r}");
        }
        assert_eq!(status(&ask(port, "/", "").await), 200);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_too_long_to_look_into() {
    let app = App::new("a").await;
    for (what, want) in [("block", 413), ("pass", 200)] {
        let port = free_port();
        let _s = start(
            "",
            &format!(":{port} {{\n\twaf {{\n\t\tmax_body 1KB\n\t\toversize {what}\n\t}}\n\treverse_proxy 127.0.0.1:{}\n}}\n", app.port),
        )
        .await;
        let c = client();
        let url = format!("http://127.0.0.1:{port}/");
        let r = c.post(&url).body("a=".to_string() + &"b".repeat(5000));
        let r = r.header("content-type", "application/x-www-form-urlencoded");
        assert_eq!(r.send().await.unwrap().status(), want, "{what}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn error_pages_by_class() {
    let app = App::new("a").await;
    let port = free_port();
    let _s = start(
        "",
        &format!(":{port} {{\n\thandle /no {{\n\t\terror 404\n\t}}\n\thandle /bad {{\n\t\terror 503\n\t}}\n\treverse_proxy 127.0.0.1:{}\n\thandle_errors 4xx {{\n\t\trespond \"four {{err.status_code}}\"\n\t}}\n\thandle_errors 5xx {{\n\t\trespond \"five {{err.status_code}}\"\n\t}}\n}}\n", app.port),
    )
    .await;
    for (path, text, code) in [("/no", "four 404", 404), ("/bad", "five 503", 503)] {
        let r = ask(port, path, "").await;
        assert_eq!((body(&r), status(&r)), (text, code));
    }
}

/// `OPTIONS *` asks about the server as a whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_question_about_the_server() {
    let app = App::new("a").await;
    for lane in LANES {
        let (port, back) = (free_port(), format!("127.0.0.1:{}", app.port));
        let _s = start(
            &format!("\thttp_port {}\n\tauto_https off", free_port()),
            &format!("https://localhost:{port} {{\n\ttls internal\n{lane}\t@app header X-App 1\n\thandle @app {{\n\t\treverse_proxy {back}\n\t}}\n\trespond \"{{method}} {{proto}}\"\n}}\n"),
        )
        .await;
        for (version, says) in [
            ("--http2", "OPTIONS HTTP/2.0"),
            ("--http1.1", "OPTIONS HTTP/1.1"),
        ] {
            let url = format!("https://localhost:{port}/");
            let args = [
                "-sk",
                version,
                "-X",
                "OPTIONS",
                "--request-target",
                "*",
                &url,
            ];
            let c = alone(|| tokio::process::Command::new("curl").args(args).output());
            let c = c.await.unwrap();
            assert_eq!(String::from_utf8_lossy(&c.stdout), says);
            let to_app = [
                "-sk",
                version,
                "-X",
                "OPTIONS",
                "--request-target",
                "*",
                "-H",
                "X-App: 1",
                &url,
            ];
            app.seen.lock().clear();
            let c = alone(|| tokio::process::Command::new("curl").args(to_app).output());
            assert_eq!(c.await.unwrap().stdout, b"a");
            let head = app.seen.lock()[0].clone();
            assert!(head.starts_with("OPTIONS * HTTP/1.1\r\n"), "{head}");
        }
    }
}

// ---- matchers and placeholders ----

#[tokio::test(flavor = "multi_thread")]
async fn matchers_for_protocols_and_headers() {
    let (clear, tls) = (free_port(), free_port());
    let mut names = String::new();
    let all = [
        ("http", "a"),
        ("https", "b"),
        ("http/1.1", "c"),
        ("http/2", "d"),
        ("http/2+", "e"),
        ("http/1.1+", "f"),
        ("http/1.0", "g"),
        ("grpc", "h"),
    ];
    for (p, n) in all {
        names += &format!("\t@{n} protocol {p}\n\theader @{n} X-{n} yes\n");
    }
    names += "\t@bot header_regexp name User-Agent ^bot-([0-9]+)$\n\theader @bot X-Bot {re.name.1}\n\t@two header_regexp X-Two ^2+$\n\theader @two X-Two-Is yes\n\trespond ok\n";
    let _s = start(
        &format!("\thttp_port {clear}\n\thttps_port {tls}\n\tauto_https off"),
        &format!("http://localhost:{clear} {{\n{names}}}\nhttps://localhost:{tls} {{\n\ttls internal\n{names}}}\n"),
    )
    .await;
    let c = client();
    let is = |r: &reqwest::Response| -> String {
        let has = |n: &&(&str, &str)| r.headers().contains_key(format!("x-{}", n.1));
        all.iter().filter(has).map(|n| n.1).collect()
    };
    let r = c.get(format!("http://localhost:{clear}/"));
    let r = r.header("user-agent", "bot-42").header("x-two", "222");
    let r = r.send().await.unwrap();
    assert_eq!(is(&r), "acf");
    assert_eq!(r.headers()["x-bot"], "42");
    assert_eq!(r.headers()["x-two-is"], "yes");
    let r = c.get(format!("https://localhost:{tls}/"));
    let r = r.header("content-type", "application/grpc");
    let r = r.header("user-agent", "bot-x").header("x-two", "3");
    let r = r.send().await.unwrap();
    assert_eq!(is(&r), "bdefh");
    assert!(!r.headers().contains_key("x-bot") && !r.headers().contains_key("x-two-is"));
    let old = raw(clear, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n").await;
    let old = old.to_lowercase();
    assert!(
        old.contains("x-g: yes") && !old.contains("x-c: yes"),
        "{old}"
    );
    // one that can never match would be an access rule that does nothing
    let typo = "http://a.test {\n\t@x protocol htps\n\trespond @x ok\n}\n";
    assert!(load("", typo).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn placeholders() {
    let port = free_port();
    let _s = start(
        "",
        &format!(":{port} {{\n\trespond \"{{hostport}} {{remote_addr}} {{uuid}} {{uuid}} {{remote_host}} {{port}}\"\n}}\n"),
    )
    .await;
    let mut ids = Vec::new();
    for _ in 0..2 {
        let r = raw(
            port,
            &format!("GET / HTTP/1.0\r\nHost: a.test:{port}\r\n\r\n"),
        )
        .await;
        let b: Vec<&str> = body(&r).split(' ').collect();
        assert_eq!(b[0], format!("a.test:{port}"), "{r}");
        assert!(b[1].starts_with("127.0.0.1"), "{r}");
        assert!(b[2] == b[3] && b[2].len() >= 16, "{r}");
        assert_eq!((b[4], b[5]), ("127.0.0.1", &*port.to_string()), "{r}");
        ids.push(b[2].to_string());
    }
    assert_ne!(ids[0], ids[1]);
}

/// All the names a value goes by, and what stays of the address that was asked for.
#[tokio::test(flavor = "multi_thread")]
async fn names_of_placeholders() {
    let app = App::new("a").await;
    let port = free_port();
    let hash = bcrypt::hash("secret", 4).unwrap();
    let all = [
        ("path uri.path http.request.uri.path", "/new/dir/x.tar.gz"),
        ("dir uri.path.dir", "/new/dir/"),
        ("file uri.path.file", "x.tar.gz"),
        ("file.base uri.path.file.base", "x.tar"),
        ("file.ext uri.path.file.ext", ".gz"),
        ("query uri.query http.request.uri.query", "a=1&b=2"),
        ("uri", "/new/dir/x.tar.gz?a=1&b=2"),
        (
            "orig_uri http.request.orig_uri request_uri",
            "/old/dir/x.tar.gz?a=1&b=2",
        ),
        ("orig_path orig_uri.path", "/old/dir/x.tar.gz"),
        ("remote_host remote.host client_ip", "127.0.0.1"),
        ("port local.port", &port.to_string()),
        ("user http.auth.user.id", "ann"),
        ("query.b uri.query.b", "2"),
        ("method", "GET"),
        ("scheme", "http"),
    ];
    let mut lines = String::new();
    for (i, (names, _)) in all.iter().enumerate() {
        for (k, n) in names.split(' ').enumerate() {
            lines += &format!("\theader X-{i}-{k} \"<{{{n}}}>\"\n");
        }
    }
    let own = [
        "remote.port",
        "remote_port",
        "system.hostname",
        "time.now",
        "time.now.rfc3339",
        "time.now.unix",
    ];
    for (i, n) in own.iter().enumerate() {
        lines += &format!("\theader X-Own-{i} \"{{{n}}}\"\n");
    }
    let _s = start(
        "",
        &format!(
            ":{port} {{\n\troute {{\n\tbasic_auth {{\n\t\tann {hash}\n\t}}\n\trewrite * /new/dir/{{file}}\n{lines}\theader >X-Up {{upstream_hostport}}\n\theader >X-Up2 {{http.reverse_proxy.upstream.hostport}}\n\treverse_proxy 127.0.0.1:{}\n\t}}\n}}\n",
            app.port
        ),
    )
    .await;
    let r = client()
        .get(format!("http://127.0.0.1:{port}/old/dir/x.tar.gz?a=1&b=2"))
        .basic_auth("ann", Some("secret"))
        .send()
        .await
        .unwrap();
    let h = r.headers();
    assert_eq!(r.status(), 200);
    for (i, (names, want)) in all.iter().enumerate() {
        for (k, n) in names.split(' ').enumerate() {
            let got = h[&format!("x-{i}-{k}")].to_str().unwrap();
            assert_eq!(got, format!("<{want}>"), "{n}");
        }
    }
    let own = |i: usize| h[&format!("x-own-{i}")].to_str().unwrap();
    assert!(own(0).parse::<u16>().unwrap() > 0 && own(0) == own(1));
    assert!(!own(2).is_empty());
    assert!(own(3).starts_with("20") && own(3).contains('T') && own(3).len() == 20);
    assert!(own(5).parse::<u64>().unwrap() > 1_700_000_000);
    let up = format!("127.0.0.1:{}", app.port);
    assert!(h["x-up"] == *up && h["x-up2"] == *up, "{h:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn names_for_an_error() {
    let port = free_port();
    let _s = start(
        "",
        &format!(":{port} {{\n\terror \"no such thing\" 404\n\thandle_errors {{\n\t\trespond \"{{http.error.status_code}}|{{http.error.status_text}}|{{http.error.message}}|{{err.status_code}}|{{err.status_text}}|{{err.message}}\"\n\t}}\n}}\n"),
    )
    .await;
    let r = ask(port, "/", "").await;
    let one = "404|Not Found|no such thing";
    assert_eq!(body(&r), format!("{one}|{one}"));
}

// ---- logs ----

#[tokio::test(flavor = "multi_thread")]
async fn what_a_log_holds() {
    let app = App::new("a").await;
    app.say("/bad", 503, "", "bad");
    for lane in LANES {
        let dir = tempfile::tempdir().unwrap();
        let mut sites = String::new();
        let mut ports = Vec::new();
        for (name, more) in [
            ("combined", "format combined"),
            ("clf", "format clf"),
            ("common", "format common"),
            ("json", "format json\n\t\tlevel INFO"),
            ("error", "level ERROR"),
        ] {
            let port = free_port();
            ports.push(port);
            sites += &format!(
                ":{port} {{\n{lane}\tlog {{\n\t\toutput file {}/{name}\n\t\t{more}\n\t}}\n\treverse_proxy 127.0.0.1:{}\n}}\n",
                dir.path().display(),
                app.port
            );
        }
        let _s = start("", &sites).await;
        for p in &ports {
            for path in ["/fine", "/bad"] {
                ask(*p, path, "Referer: http://from.test/\r\nUser-Agent: me\r\n").await;
            }
        }
        let read = |n: &str| std::fs::read_to_string(dir.path().join(n)).unwrap_or_default();
        for name in ["combined", "clf", "common", "json", "error"] {
            // each line comes after its answer, so the two can change places
            let all = |t: String| t.contains("/bad") && (name == "error" || t.contains("/fine"));
            until(name, async || all(read(name))).await;
            assert_eq!(read(name).contains("/fine"), name != "error", "{name}");
        }
        for name in ["combined", "clf", "common"] {
            let l = read(name);
            let l = l.lines().find(|l| l.contains("/fine")).unwrap();
            assert!(
                l.starts_with("127.0.0.1 - - [") && l.contains("] \"GET /fine HTTP/1.1\" 200 1 "),
                "{l}"
            );
            assert!(l.ends_with("\"http://from.test/\" \"me\""), "{l}");
        }
    }
    let typo = "http://a.test {\n\tlog {\n\t\tlevel LOUD\n\t}\n}\n";
    assert!(load("", typo).is_err());
}

/// The part of the requests that is traced.
#[tokio::test(flavor = "multi_thread")]
async fn only_some_requests_are_traced() {
    let app = App::new("a").await;
    for (share, flag) in [("0%", "-00"), ("100%", "-01"), ("0", "-00"), ("1.0", "-01")] {
        let port = free_port();
        let _s = start(
            &format!(
                "\ttracing {{\n\t\totlp http://127.0.0.1:{}\n\t\tsample {share}\n\t}}",
                free_port()
            ),
            &format!(":{port} {{\n\treverse_proxy 127.0.0.1:{}\n}}\n", app.port),
        )
        .await;
        app.seen.lock().clear();
        ask(port, "/", "").await;
        let seen = app.seen.lock()[0].to_lowercase();
        let line = seen.lines().find(|l| l.starts_with("traceparent: "));
        assert!(line.is_some_and(|l| l.ends_with(flag)), "{share}: {seen}");
    }
    assert!(load("\ttracing {\n\t\totlp http://a:1\n\t\tsample 200%\n\t}", "").is_err());
}

/// Which of several directives counts does not depend on how the answer was made.
#[tokio::test(flavor = "multi_thread")]
async fn order_of_directives() {
    let app = App::new("app").await;
    let port = free_port();
    let _s = start(
        "",
        &format!(
            ":{port} {{
\thandle /vars {{
\t\tvars a hello
\t\tvars b {{vars.a}}
\t\trespond {{vars.b}}
\t}}
\thandle /r1 {{
\t\troute {{
\t\t\trewrite /r1 /r2
\t\t\trewrite /r2 /r3
\t\t\trespond {{path}}
\t\t}}
\t}}
\thandle /cached {{
\t\theader X-Test outer
\t\tcache {{
\t\t\tttl 1m
\t\t}}
\t\thandle {{
\t\t\theader X-Test inner
\t\t\treverse_proxy 127.0.0.1:{}
\t\t}}
\t}}
\tlocation /la {{
\t\theader X-Route a
\t\ttry_files /lb
\t}}
\tlocation /lb {{
\t\theader X-Route b
\t\trespond ok
\t}}
}}
",
            app.port
        ),
    )
    .await;
    assert_eq!(body(&ask(port, "/vars", "").await), "hello");
    assert_eq!(body(&ask(port, "/r1", "").await), "/r3");
    for how in ["MISS", "HIT", "HIT"] {
        let r = ask(port, "/cached", "").await.to_lowercase();
        assert!(
            r.contains(&format!("x-cache: {}", how.to_lowercase())),
            "{r}"
        );
        assert!(r.contains("x-test: inner") && !r.contains("outer"), "{r}");
    }
    let r = ask(port, "/la", "").await.to_lowercase();
    assert!(r.contains("x-route: b"), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn log_files_roll() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().display();
    let ports = [free_port(), free_port(), free_port()];
    let site = |n: usize, opts: &str| {
        format!(
            "http://127.0.0.1:{} {{\n\tlog {{\n\t\toutput file {d}/{n}.log {{\n{opts}\n\t\t}}\n\t}}\n\trespond ok\n}}\n",
            ports[n]
        )
    };
    let _s = start(
        "",
        &(site(0, "\t\t\troll_size 2KB\n\t\t\troll_keep 2\n\t\t\troll_uncompressed\n\t\t\troll_local_time")
            + &site(1, "\t\t\troll_disabled")
            + &site(2, "\t\t\troll_size 2KB\n\t\t\troll_keep_for 1s")),
    )
    .await;
    for _ in 0..60 {
        for port in ports {
            let r = raw(
                port,
                "GET /some/page HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            );
            assert_eq!(status(&r.await), 200);
        }
    }
    let files = |n: usize| {
        let start = format!("{n}.log");
        let all = std::fs::read_dir(dir.path()).unwrap();
        let all = all.map(|f| f.unwrap().file_name().into_string().unwrap());
        all.filter(|f| f.starts_with(&start)).count()
    };
    // Lines are written in batches and a batch is never split, so few cores roll less
    // often. And after a second its first old ones are gone. New lines get there in the end.
    for (n, enough) in [(0, 3), (2, 2)] {
        until("the logs", async || {
            for _ in 0..12 {
                raw(
                    ports[n],
                    "GET /some/page HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                )
                .await;
            }
            files(n) >= enough
        })
        .await;
    }
    assert_eq!(files(0), 3);
    assert_eq!(files(1), 1);
    // the time of the old ones passes, and the next line looks for them
    sleep(Duration::from_millis(1100)).await;
    until("the old ones to go", async || {
        for _ in 0..12 {
            raw(
                ports[2],
                "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await;
        }
        sleep(Duration::from_millis(1100)).await;
        files(2) <= 3
    })
    .await;
}

// ---- global options ----

#[tokio::test(flavor = "multi_thread")]
async fn automatic_https() {
    for (option, redirects, secure) in [
        ("on", true, true),
        ("disable_redirects", false, true),
        ("off", false, false),
    ] {
        let (http, https) = (free_port(), free_port());
        let s = load(
            &format!("\thttp_port {http}\n\thttps_port {https}\n\tauto_https {option}"),
            "localhost {\n\trespond ok\n}\n",
        );
        let s = Server::new(s.unwrap(), None);
        s.start().await.unwrap();
        let s = Up(s);
        let c = client();
        let r = c.get(format!("https://localhost:{https}/")).send().await;
        assert_eq!(r.is_ok_and(|r| r.status() == 200), secure, "{option}");
        let r = c.get(format!("http://localhost:{http}/")).send().await;
        let r = r.map_or(0, |r| r.status().as_u16());
        assert_eq!(r == 308, redirects, "{option}: {r}");
        assert_eq!(r == 200, !secure, "{option}: {r}");
        drop(s);
    }
}

/// Paths as Kubernetes means them, and names of any depth.
#[tokio::test(flavor = "multi_thread")]
async fn large_and_small_letters() {
    for lane in LANES {
        let port = free_port();
        let _s = start(
            "\tauto_https off",
            &format!(
                "http://**.b.localhost:{port} {{\n\trespond deep\n}}\nhttp://*.c.b.localhost:{port} {{\n\trespond one\n}}\nhttp://localhost:{port} {{\n{lane}\t@a path_case /App /Low/*\n\theader X-To {{orig_uri_escaped}}\n\trespond @a yes\n\trespond no\n}}\n"
            ),
        )
        .await;
        let c = client();
        let ask = async |host: &str, path: &str| {
            let r = c.get(format!("http://{host}:{port}{path}")).send().await;
            let r = r.unwrap();
            let to = r
                .headers()
                .get("x-to")
                .map(|v| v.to_str().unwrap().to_string());
            (r.text().await.unwrap(), to)
        };
        for (path, want) in [
            ("/App", "yes"),
            ("/%41pp", "yes"),
            ("/app", "no"),
            ("/App/x", "no"),
            ("/Low/x", "yes"),
            ("/low/x", "no"),
        ] {
            assert_eq!(ask("localhost", path).await.0, want, "{path}");
        }
        let to = ask("localhost", "/App?a=1&b=2").await.1;
        assert_eq!(to.unwrap(), "%2FApp%3Fa%3D1%26b%3D2");
        for (host, want) in [
            ("x.b.localhost", "deep"),
            ("x.y.b.localhost", "deep"),
            ("x.c.b.localhost", "one"),
            ("x.y.c.b.localhost", "deep"),
        ] {
            assert_eq!(ask(host, "/").await.0, want, "{host}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_name_of_the_server() {
    let app = App::new("a").await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f.txt"), "file").unwrap();
    for lane in LANES {
        let (port, tls) = (free_port(), free_port());
        let all = format!(
            "{lane}\troot * {}\n\thandle /app {{\n\t\treverse_proxy 127.0.0.1:{}\n\t}}\n\tfile_server\n",
            dir.path().display(),
            app.port
        );
        let dead = free_port();
        let _s = start(
            &format!("\tserver_header off\n\thttp_port {port}\n\thttps_port {tls}\n\tauto_https off"),
            &format!("http://localhost:{port} {{\n{all}\n}}\nhttps://localhost:{tls} {{\n\ttls internal\n{all}\n}}\nhttp://dead.localhost:{port} {{\n\treverse_proxy 127.0.0.1:{dead}\n}}\n"),
        )
        .await;
        let c = client();
        for base in [
            format!("http://localhost:{port}"),
            format!("https://localhost:{tls}"),
            format!("http://dead.localhost:{port}"),
        ] {
            for path in ["/f.txt", "/none", "/app"] {
                let r = c.get(format!("{base}{path}")).send().await.unwrap();
                let name = r.headers().get("server");
                assert!(name.is_none(), "{base}{path}: {name:?}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_for_all_sites() {
    let port = free_port();
    let _s = start(
        "\tdefault_bind 127.0.0.1\n\tcpu_affinity off\n\tdebug",
        &format!(":{port} {{\n\trespond ok\n}}\n"),
    )
    .await;
    assert_eq!(status(&ask(port, "/", "").await), 200);
    assert!(TcpStream::connect(("::1", port)).await.is_err());
}

/// A typo that loads is an option that quietly does nothing.
#[test]
fn typos_do_not_load() {
    for option in [
        "health_status 2x",
        "health_status",
        "health_status 200-299",
        "unhealthy_status 5XX",
        "unhealthy_status",
        "health_body",
        "health_body all fine",
        "health_uri",
        "health_interval 0",
        "lb_try_interval soon",
    ] {
        let src = format!("http://a.test {{\n\treverse_proxy a:1 {{\n\t\t{option}\n\t}}\n}}\n");
        assert!(load("", &src).is_err(), "{option}");
    }
    // Most of these are a matcher without its first sign. What was meant for one path would
    // hold for the whole site.
    for line in [
        "abort api/*",
        "route api/* {\n\t\tabort\n\t}",
        "cache api/*",
        "cache {\n\t\tttl 5s 6s\n\t}",
        "rewrite api/* /x",
        "redir api/* /x 301",
        "root api/* /x",
        "vars api/*",
        "vars",
        "request_body api/* {\n\t\tmax_size 1MB\n\t}",
        "basic_auth api/* {\n\t\tann $2b$04$x\n\t}",
        "deny 1.1.1.1 {\n\t\tdeny 2.2.2.2\n\t}",
        "abort {\n\t\tnow\n\t}",
        "try_files {path} /x {\n\t\tpolicy first\n\t}",
        "@x path api/*\n\tdeny @x",
        "@x not path api/*\n\tallow @x",
        "@x host a.test/\n\trespond @x a",
        "@x host a.test:80\n\trespond @x a",
        // only one of the two would count
        "@x path /a\n\t@x path /b\n\tdeny @x",
        "rate_limit 0r/s",
        "rate_limit nanr/s",
        "redir https://x 999",
        "redir https://x 200",
        "error 200",
        // a client goes on waiting after it
        "respond x 103",
    ] {
        let src = format!("http://a.test {{\n\t{line}\n}}\n");
        assert!(load("", &src).is_err(), "{line}");
    }
    for line in [
        "request_body 5MB",
        "@x host *.a.test [::1] ::1\n\trespond @x a",
        "@x path *.php /a\n\t@x path *.php /a\n\trespond @x a",
        "vars {\n\t\ta b\n\t}",
        "redir https://x html",
    ] {
        let src = format!("http://a.test {{\n\t{line}\n}}\n");
        assert!(load("", &src).is_ok(), "{line}");
    }
    for address in ["a*.test", "a.*.test", "*.*.test"] {
        let src = format!("http://{address} {{\n\trespond a\n}}\n");
        assert!(load("", &src).is_err(), "{address}");
    }
    for line in [
        "admin 2019",
        "admin localhost:99999",
        "email nobody",
        "acme_ca example.com",
        "server_header fales",
        "fast_lane of",
        "cpu_affinity no",
        "debug off",
        "workers 2 3",
        "grace_period 3s {\n\t\tx\n\t}",
    ] {
        assert!(load(&format!("\t{line}"), "").is_err(), "{line}");
    }
    for names in ["", " http3", " h1 h2 H3"] {
        let global = format!("\tservers {{\n\t\tprotocols{names}\n\t}}");
        assert!(load(&global, "").is_err(), "{names}");
    }
}

#[test]
fn global_options_that_are_only_kept() {
    let g = |s: &str| load(s, "").unwrap_or_else(|e| panic!("{s}: {e}")).global;
    for name in ["grace_period", "shutdown_timeout"] {
        let g = g(&format!("\t{name} 7s\n\tupgrade_grace_period 3m"));
        assert_eq!(g.grace_period, Duration::from_secs(7));
        assert_eq!(g.upgrade_grace_period, Duration::from_secs(180));
    }
    let both = "\tdynamic_dns cloudflare x {\n\t\tdomains a.example.com\n\t\tipv6\n\t}";
    assert!(g(both).dynamic_dns.is_some());
    assert!(g("\tacme_staging").acme_ca.contains("staging"));
    let g = g(
        "\temail a@b.test\n\tacme_ca https://ca.test/dir\n\tacme_ca_root /ca.pem\n\tcpu_affinity off\n\tdebug",
    );
    assert_eq!(g.email.as_deref(), Some("a@b.test"));
    assert_eq!(g.acme_ca, "https://ca.test/dir");
    assert_eq!(g.acme_ca_root, Some("/ca.pem".into()));
    assert!(g.debug && !g.cpu_affinity);
}

// ---- and all of them ----

/// What is between quotes, if it could be an option.
fn word(w: &str) -> Option<&str> {
    // `Some("x")` is a value of an option
    let w = w
        .strip_prefix("Some(")
        .map_or(w, |w| w.trim_end_matches(')'));
    let w = w.strip_prefix('"')?.strip_suffix('"')?;
    let fine = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.".contains(&b);
    (!w.is_empty() && w.bytes().all(fine)).then_some(w)
}

/// The options a file of the program knows: the words that a `match` compares with.
fn options(src: &str) -> Vec<String> {
    let src = src.split("#[cfg(test)]").next().unwrap();
    let mut out = Vec::new();
    for line in src.lines().map(str::trim) {
        let Some((arm, _)) = line.split_once("=>") else {
            continue;
        };
        let arm = arm.split(" if ").next().unwrap().trim();
        let words: Vec<&str> = arm.split('|').map(str::trim).collect();
        if let Some(all) = words.into_iter().map(word).collect::<Option<Vec<_>>>() {
            out.extend(all.into_iter().map(str::to_string));
        }
    }
    out
}

/// An option that nobody tries is one that may do nothing, and several did.
#[test]
fn every_option_is_tried_somewhere() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
    let mut tests = String::new();
    for f in std::fs::read_dir(root.join("tests")).unwrap() {
        let p = f.unwrap().path();
        if p.extension().is_some_and(|e| e == "rs") {
            tests += &std::fs::read_to_string(p).unwrap();
        }
    }
    // the tests write configs with \t and \n in them
    let tests = tests.replace("\\t", " ").replace("\\n", " ");
    let tried: std::collections::HashSet<&str> = tests
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .collect();
    // these have tests next to the code
    let inside = ["mode", "threshold", "exclude", "skip_fields"];
    let mut missing = Vec::new();
    let mut seen = 0;
    for file in [
        "src/config/build.rs",
        "src/crowdsec.rs",
        "src/apps/docker.rs",
        "src/apps/list.rs",
        "src/apps/nomad.rs",
        "src/geoip.rs",
        "src/http/handlers/ban.rs",
        "src/http/handlers/cache.rs",
        "src/http/handlers/challenge.rs",
        "src/http/handlers/encode.rs",
        "src/http/handlers/file_server.rs",
        "src/http/handlers/forward_auth.rs",
        "src/http/handlers/limits.rs",
        "src/http/handlers/mirror.rs",
        "src/proxy/transport.rs",
        "src/http/handlers/mod.rs",
        "src/http/handlers/waf.rs",
        "src/http/matcher.rs",
        "src/http/placeholder.rs",
        "src/http/route.rs",
        "src/logging.rs",
        "src/otlp.rs",
        "src/plugins/dyndns.rs",
        "src/proxy/fastcgi.rs",
        "src/proxy/mod.rs",
        "src/proxy/stream.rs",
        "src/proxy/upstream.rs",
        "src/tls/client_auth.rs",
        "src/tls/dns.rs",
        "src/ai/mod.rs",
        "src/ai/provider.rs",
        "src/ai/convert.rs",
    ] {
        for o in options(&read(file)) {
            seen += 1;
            if !tried.contains(&*o)
                && !(o.contains('.') && tests.contains(&*o))
                && !tried.contains(&*format!("tls_client_{o}"))
                && !inside.contains(&&*o)
            {
                missing.push(format!("{o} ({file})"));
            }
        }
    }
    assert!(
        seen > 200,
        "only {seen} options were found, look at `options`"
    );
    assert!(missing.is_empty(), "no test tries {missing:#?}");
}

/// Without `lb_policy` each copy has its turn, the same as with `round_robin`.
#[tokio::test(flavor = "multi_thread")]
async fn turns_without_a_word() {
    for lane in LANES {
        for policy in ["", "\t\tlb_policy round_robin\n"] {
            let apps = [
                App::new("a").await,
                App::new("b").await,
                App::new("c").await,
            ];
            let port = free_port();
            let to = apps.each_ref().map(|a| format!("127.0.0.1:{}", a.port));
            let _s = start(
                "",
                &format!(
                    ":{port} {{\n{lane}\treverse_proxy {} {{\n{policy}\t\thealth_uri /health\n\t}}\n}}\n",
                    to.join(" ")
                ),
            )
            .await;
            for _ in 0..90 {
                ask(port, "/", "").await;
            }
            let got = apps.each_ref().map(|a| a.asked("/"));
            assert_eq!(got.iter().sum::<usize>(), 90);
            // each worker takes its own turns, so it is not 30 to the last one
            assert!(
                got.iter().all(|n| (24..=36).contains(n)),
                "{policy:?} {got:?}"
            );
        }
    }
}
