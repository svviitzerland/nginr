#![cfg(unix)]
//! An app at home behind `nginr tunnel`, and the messages of `notify`. Each side is a process
//! of its own, as in real life.

use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

mod common;
use common::{free_port, nginr};

const KEY: &str = "0123456789abcdef0123456789abcdef";

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The nginr on the internet.
struct Outside {
    dir: tempfile::TempDir,
    http: u16,
    https: u16,
    admin: u16,
    _run: Running,
}

impl Outside {
    async fn start(global: &str, site: &str) -> Outside {
        let dir = tempfile::tempdir().unwrap();
        let (http, https, admin) = (free_port(), free_port(), free_port());
        let file = dir.path().join("Nginrfile");
        std::fs::write(&file, config(dir.path(), http, https, admin, global, site)).unwrap();
        let run = nginr()
            .args(["run", "--config"])
            .arg(&file)
            .stdout(log(&dir.path().join("outside.log")))
            .spawn()
            .unwrap();
        let me = Outside {
            dir,
            http,
            https,
            admin,
            _run: Running(run),
        };
        wait("the port", async || {
            TcpStream::connect(("127.0.0.1", http)).await.is_ok()
        })
        .await;
        me
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn reload(&self, global: &str, site: &str) {
        let c = config(
            self.dir.path(),
            self.http,
            self.https,
            self.admin,
            global,
            site,
        );
        std::fs::write(self.path("Nginrfile"), c).unwrap();
        self.command("reload");
    }

    fn command(&self, what: &str) {
        let mut c = nginr();
        c.arg(what);
        if what == "reload" {
            c.arg("--config").arg(self.path("Nginrfile"));
        }
        let c = c.arg("--address").arg(format!("localhost:{}", self.admin));
        let out = c.output().unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    fn home(&self, name: &str, key: &str, app: u16) -> Running {
        self.home_with(name, key, &["--to", &format!("127.0.0.1:{app}")])
    }

    fn home_with(&self, name: &str, key: &str, apps: &[&str]) -> Running {
        let file = self.path("home.log");
        let run = nginr()
            .arg("tunnel")
            .arg(format!("localhost:{}", self.https))
            .args(["--name", name])
            .args(apps)
            .arg("--ca")
            .arg(self.path("data/pki/authorities/local/root.crt"))
            .env("NGINR_TUNNEL_KEY", key)
            .stdout(log(&file))
            .spawn();
        Running(run.unwrap())
    }

    fn said(&self) -> String {
        let read = |n| std::fs::read_to_string(self.path(n)).unwrap_or_default();
        format!(
            "--- outside\n{}--- home\n{}",
            read("outside.log"),
            read("home.log")
        )
    }

    async fn get(&self, path: &str) -> (u16, Vec<u8>) {
        let mut s = TcpStream::connect(("127.0.0.1", self.http)).await.unwrap();
        let ask = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        s.write_all(ask.as_bytes()).await.unwrap();
        answer(s).await
    }

    async fn is(&self, status: u16) {
        let r = tokio::time::timeout(Duration::from_secs(20), async {
            while self.get("/").await.0 != status {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        if r.await.is_err() {
            panic!("never {status}\n{}", self.said());
        }
    }
}

fn log(p: &Path) -> Stdio {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true).open(p).unwrap().into()
}

fn config(d: &Path, http: u16, https: u16, admin: u16, global: &str, site: &str) -> String {
    let data = d.join("data");
    format!(
        "{{\n\tadmin localhost:{admin}\n\tstorage {}\n{global}\n}}\nhttp://localhost:{http}, https://localhost:{https} {{\n{site}\n}}\n",
        data.display()
    )
}

async fn wait(what: &str, f: impl AsyncFn() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !f().await {
        assert!(Instant::now() < end, "still waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn answer(mut s: TcpStream) -> (u16, Vec<u8>) {
    let mut all = Vec::new();
    let _ = s.read_to_end(&mut all).await;
    let Some(i) = all.windows(4).position(|w| w == b"\r\n\r\n") else {
        return (0, all);
    };
    let status = std::str::from_utf8(&all[9..12]).unwrap().parse().unwrap();
    (status, all[i + 4..].to_vec())
}

async fn bound(port: u16) -> TcpListener {
    // a connection of another test can sit on the port for a moment
    let mut tries = 0;
    loop {
        match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => return l,
            Err(e) if tries == 50 => panic!("port {port}: {e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
        tries += 1;
    }
}

/// `/` says hello, `/big` sends 20 MB, `/slow` answers after a second, a POST says how much
/// came, `/ws` sends back what it gets.
async fn app(port: u16) -> tokio::task::JoinHandle<()> {
    let l = bound(port).await;
    tokio::spawn(async move {
        let mut all = tokio::task::JoinSet::new();
        loop {
            let (s, _) = l.accept().await.unwrap();
            all.spawn(visit(s));
        }
    })
}

async fn visit(mut s: TcpStream) {
    let mut b = vec![0; 64 * 1024];
    let mut have = Vec::new();
    loop {
        let end = loop {
            if let Some(i) = have.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            match s.read(&mut b).await {
                Ok(n) if n > 0 => have.extend_from_slice(&b[..n]),
                _ => return,
            }
        };
        let head = String::from_utf8(have.drain(..end).collect()).unwrap();
        let path = head.split(' ').nth(1).unwrap();
        let body = match path {
            "/big" => vec![b'x'; 20 << 20],
            "/host" => {
                let h = head.to_ascii_lowercase();
                let l = h.lines().find(|l| l.starts_with("host:")).unwrap();
                l.as_bytes().to_vec()
            }
            "/slow" => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                b"slow".to_vec()
            }
            "/ws" => {
                let r = "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";
                s.write_all(r.as_bytes()).await.unwrap();
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        return;
                    }
                }
                return;
            }
            "/post" => {
                let h = head.to_ascii_lowercase();
                let l = h.lines().find_map(|l| l.strip_prefix("content-length: "));
                let len: usize = l.unwrap().parse().unwrap();
                let mut n = have.len();
                have.clear();
                while n < len {
                    n += s.read(&mut b).await.unwrap();
                }
                n.to_string().into_bytes()
            }
            "/broken" => {
                let r = "HTTP/1.1 500 No\r\nContent-Length: 0\r\n\r\n";
                s.write_all(r.as_bytes()).await.unwrap();
                continue;
            }
            _ => b"hello from home".to_vec(),
        };
        let r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        if s.write_all(r.as_bytes()).await.is_err() || s.write_all(&body).await.is_err() {
            return;
        }
    }
}

async fn socket(port: u16) -> TcpStream {
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let ask =
        "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    c.write_all(ask.as_bytes()).await.unwrap();
    let mut b = [0; 1024];
    let n = c.read(&mut b).await.unwrap();
    let head = String::from_utf8_lossy(&b[..n]).into_owned();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    c
}

async fn echo(c: &mut TcpStream, what: &[u8]) {
    let talk = async {
        c.write_all(what).await.unwrap();
        let mut b = vec![0; what.len()];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(b, what);
    };
    tokio::time::timeout(Duration::from_secs(5), talk)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_at_home() {
    let port = free_port();
    let app = app(port).await;
    let o = Arc::new(
        Outside::start(
            &format!("\ttunnel home {KEY}"),
            "\treverse_proxy tunnel/home",
        )
        .await,
    );
    let home = o.home("home", KEY, port);
    o.is(200).await;
    assert_eq!(o.get("/").await.1, b"hello from home");
    // the app sees the name that the visitor asked for
    assert_eq!(o.get("/host").await.1, b"host: localhost");

    let mut ws = socket(o.http).await;
    echo(&mut ws, b"ping").await;

    // visitors who read nothing do not hold up the others
    let mut stuck = Vec::new();
    for _ in 0..20 {
        let mut s = TcpStream::connect(("127.0.0.1", o.http)).await.unwrap();
        s.write_all(b"GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        stuck.push(s);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let many = (0..100).map(|i| {
        let o = o.clone();
        tokio::spawn(async move {
            let (path, len) = if i % 50 == 0 {
                ("/big", 20 << 20)
            } else {
                ("/", 15)
            };
            let (s, b) = o.get(path).await;
            assert_eq!((s, b.len()), (200, len), "{}", o.said());
        })
    });
    let many: Vec<_> = many.collect();
    for m in many {
        let r = tokio::time::timeout(Duration::from_secs(30), m).await;
        r.expect("others wait for them").unwrap();
    }
    drop(stuck);

    let mut s = TcpStream::connect(("127.0.0.1", o.http)).await.unwrap();
    let len = 10 << 20;
    let head = format!(
        "POST /post HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {len}\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(&vec![1; len]).await.unwrap();
    assert_eq!(answer(s).await, (200, len.to_string().into_bytes()));

    // the app is down, and then it is there again
    app.abort();
    let _ = app.await;
    o.is(502).await;
    let _app = self::app(port).await;
    o.is(200).await;

    // home is gone, which visitors hear without a long wait, and comes back
    drop(home);
    let t = Instant::now();
    assert!(matches!(o.get("/").await.0, 502..=504));
    assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
    let _home = o.home("home", KEY, port);
    o.is(200).await;
    assert!(!o.said().contains(KEY));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_with_the_key() {
    let port = free_port();
    let _app = app(port).await;
    let on = format!(
        "\ttunnel home {KEY}\n\ttunnel other {}",
        KEY.replace('0', "9")
    );
    let o = Outside::start(&on, "\treverse_proxy tunnel/home").await;
    let refused = async |home: Running| {
        let had = o.said().matches("refuses it").count();
        wait("a refusal", async || {
            o.said().matches("refuses it").count() > had
        })
        .await;
        drop(home);
    };
    refused(o.home("home", &KEY.replace('0', "1"), port)).await;
    // the key of another one
    refused(o.home("home", &KEY.replace('0', "9"), port)).await;
    refused(o.home("nothing", KEY, port)).await;
    // a visitor who opens the address sees what the site has there
    let r = o.get("/.well-known/nginr-tunnel").await;
    assert!(matches!(r.0, 502..=504), "{r:?}");

    let _home = o.home("home", KEY, port);
    o.is(200).await;
    let mut ws = socket(o.http).await;
    echo(&mut ws, b"ping").await;

    // another key: whoever has the old one is out, with all that is open
    o.reload(
        &format!("\ttunnel home {}", KEY.replace('0', "2")),
        "\treverse_proxy tunnel/home",
    );
    let mut b = [0; 1];
    let end = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut b)).await;
    assert!(matches!(end, Ok(Ok(0) | Err(_))), "{end:?}");
    let r = o.get("/").await;
    assert!(matches!(r.0, 502..=504), "{r:?}");
    o.reload(
        &format!("\ttunnel home {KEY}"),
        "\treverse_proxy tunnel/home",
    );
    o.is(200).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_over_an_upgrade() {
    let port = free_port();
    let _app = app(port).await;
    let on = format!("\ttunnel home {KEY}");
    let o = Arc::new(Outside::start(&on, "\treverse_proxy tunnel/home").await);
    let _home = o.home("home", KEY, port);
    o.is(200).await;
    let mut ws = socket(o.http).await;
    echo(&mut ws, b"before").await;
    let bad = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicUsize::new(0));
    let visitors: Vec<_> = (0..4)
        .map(|i| {
            let (o, bad, stop) = (o.clone(), bad.clone(), stop.clone());
            tokio::spawn(async move {
                while stop.load(Ordering::Relaxed) == 0 {
                    let r = o.get(if i == 0 { "/slow" } else { "/" }).await;
                    if r.0 != 200 {
                        bad.lock().unwrap().push(r.0);
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        })
        .collect();
    o.command("upgrade");
    wait("the new connection", async || o.said().contains("restarts")).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    stop.store(1, Ordering::Relaxed);
    for v in visitors {
        v.await.unwrap();
    }
    assert_eq!(*bad.lock().unwrap(), [0u16; 0], "{}", o.said());
    // what was open goes on through the old one
    echo(&mut ws, b"after").await;
    drop(ws);
    // the new process is no child of ours
    o.command("stop");
}

/// Collects what is sent to it. The first try fails.
async fn hook() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let got = Arc::new(Mutex::new(Vec::new()));
    let all = got.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let (mut have, mut b) = (Vec::new(), [0; 4096]);
            let body = loop {
                let n = s.read(&mut b).await.unwrap();
                have.extend_from_slice(&b[..n]);
                let t = String::from_utf8_lossy(&have).into_owned();
                let Some((h, body)) = t.split_once("\r\n\r\n") else {
                    assert!(n > 0);
                    continue;
                };
                let h = h.to_ascii_lowercase();
                let len = h.lines().find_map(|l| l.strip_prefix("content-length: "));
                if body.len() == len.unwrap().parse::<usize>().unwrap() {
                    assert!(h.contains("authorization: bearer s3cret"), "{h}");
                    break body.to_string();
                }
            };
            all.lock().unwrap().push(body);
            let r = "HTTP/1.1 204 OK\r\nConnection: close\r\n\r\n";
            let _ = s.write_all(r.as_bytes()).await;
        }
    });
    (port, got)
}

#[tokio::test(flavor = "multi_thread")]
async fn somebody_is_told() {
    let (port, second) = (free_port(), free_port());
    let first = app(port).await;
    let _second = app(second).await;
    let (hook, got) = hook().await;
    let on = format!(
        "\ttunnel home {KEY}\n\tnotify webhook http://127.0.0.1:{hook}/x s3cret {{\n\t\ton app tunnel\n\t\ton errors 5 in 1m\n\t\tafter 2s\n\t}}"
    );
    let site = format!(
        "\thandle /home* {{\n\t\treverse_proxy tunnel/home\n\t}}\n\thandle {{\n\t\treverse_proxy 127.0.0.1:{port}\n\t}}"
    );
    let o = Outside::start(&on, &site).await;
    let heard = async |what: &str| {
        let is = async || got.lock().unwrap().iter().any(|t| t.contains(what));
        wait(what, is).await;
    };
    heard("tunnel home is down").await;
    let _home = o.home("home", KEY, second);
    heard("tunnel home is back").await;
    let app_name = format!("app http://127.0.0.1:{port}");
    assert!(!got.lock().unwrap().iter().any(|t| t.contains(&app_name)));
    for _ in 0..6 {
        assert_eq!(o.get("/broken").await.0, 500);
    }
    heard("6 requests ended with a server error").await;

    first.abort();
    let _ = first.await;
    heard(&format!("{app_name} is down")).await;
    // a reload is no reason to say it again
    o.reload(&format!("{on}\n\tgrace_period 1s"), &site);
    tokio::time::sleep(Duration::from_secs(4)).await;
    let down = format!("{app_name} is down");
    let times = got
        .lock()
        .unwrap()
        .iter()
        .filter(|t| t.contains(&down))
        .count();
    assert_eq!(times, 1);
    let _first = app(port).await;
    heard(&format!("{app_name} is back")).await;

    let (_, metrics) = {
        let mut s = TcpStream::connect(("127.0.0.1", o.admin)).await.unwrap();
        let ask = "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        s.write_all(ask.as_bytes()).await.unwrap();
        answer(s).await
    };
    let metrics = String::from_utf8_lossy(&metrics).into_owned();
    assert!(
        metrics.contains("nginr_tunnel_up{name=\"home\"} 1"),
        "{metrics}"
    );

    let test = nginr()
        .args(["notify", "test", "just a test", "--address"])
        .arg(format!("localhost:{}", o.admin))
        .output()
        .unwrap();
    assert!(test.status.success(), "{test:?}");
    heard("just a test").await;
}

#[test]
fn what_a_config_may_not_say() {
    let bad = |src: &str| match nginr::config::build::load_str(src, "t") {
        Ok(_) => panic!("{src}"),
        Err(e) => e,
    };
    let on = format!("{{\n\ttunnel home {KEY}\n}}\n");
    let site = |s: &str| format!("{on}:8080 {{\n\t{s}\n}}");
    assert!(nginr::config::build::load_str(&site("reverse_proxy tunnel/home"), "t").is_ok());
    let e = bad(&site("reverse_proxy tunnel/hme"));
    assert!(e.contains("no tunnel hme"), "{e}");
    bad(&site("reverse_proxy https://tunnel/home"));
    bad(&site("reverse_proxy tunnel/"));
    assert!(nginr::config::build::load_str(&site("reverse_proxy tunnel/home/x"), "t").is_ok());
    bad(&site("reverse_proxy tunnel/home/x/y"));
    for l4 in ["tcp", "udp"] {
        let to = |t: &str| format!("{on}{l4}/:8080 {{\n\tproxy tunnel/{t}\n}}");
        assert!(nginr::config::build::load_str(&to("home"), "t").is_ok());
        assert!(nginr::config::build::load_str(&to("home/ssh"), "t").is_ok());
        assert!(bad(&to("hme/ssh")).contains("no tunnel hme"));
        bad(&to("home/a/b"));
    }
    bad("{\n\ttunnel home short\n}\n:8080 {\n\trespond hi\n}");
    bad(&format!(
        "{{\n\ttunnel {KEY}\n}}\n:8080 {{\n\trespond hi\n}}"
    ));
}

/// One command on the server and the one it shows at home. The Nginrfile knows neither.
#[tokio::test(flavor = "multi_thread")]
async fn by_command() {
    let out = Outside::start("", "\trespond \"the file\"").await;
    let port = free_port();
    let _app = app(port).await;
    let run = |args: &[&str]| {
        let mut c = nginr();
        c.args(args);
        c.arg("--address").arg(format!("localhost:{}", out.admin));
        let o = c.output().unwrap();
        let said = [o.stdout, o.stderr].concat();
        (o.status.success(), String::from_utf8(said).unwrap())
    };
    // on ports that nothing listened on until now
    let https = free_port();
    let name = format!("https://localhost:{https}");
    let (ok, said) = run(&["tunnel", "add", &name]);
    assert!(ok, "{said}");
    let mut lines = said.lines().map(str::trim);
    let key = lines.find_map(|l| l.strip_prefix("export NGINR_TUNNEL_KEY="));
    let key = key.unwrap_or_else(|| panic!("{said}"));
    let want = format!("nginr tunnel localhost:{https} --to localhost:3000");
    assert_eq!(lines.next(), Some(&*want));
    let saved = || std::fs::read_to_string(out.path("data/saved.json")).unwrap();
    assert!(!saved().contains(key) && saved().contains("sha256:"));

    let _home = out.home("localhost", key, port);
    let ca = std::fs::read(out.path("data/pki/authorities/local/root.crt")).unwrap();
    let ca = reqwest::Certificate::from_pem(&ca).unwrap();
    let web = reqwest::Client::builder().add_root_certificate(ca);
    let web = web.pool_max_idle_per_host(0).build().unwrap();
    let is = async |text: &str| match web.get(&name).send().await {
        Ok(r) => r.text().await.is_ok_and(|t| t == text),
        Err(_) => false,
    };
    wait("the app at home", async || is("hello from home").await).await;
    out.command("reload");
    assert!(is("hello from home").await, "{}", out.said());

    // a second site takes the same tunnel, and there is no new key to show
    let second = format!("http://localhost:{}", free_port());
    let (ok, said) = run(&["site", "add", &second, "tunnel/localhost"]);
    assert!(ok && !said.contains("KEY"), "{said}");
    let third = format!("http://localhost.test:{}", free_port());
    let (ok, said) = run(&["tunnel", "add", &third]);
    assert!(ok && said.contains("there already"), "{said}");
    assert!(run(&["tunnel", "remove", &third]).0);
    // at home nothing may be left out
    assert!(!run(&["tunnel", "localhost"]).0);
    let (ok, said) = run(&["tunnel", "add", "http://x.localhost", "--name", "Home"]);
    assert!(!ok && said.contains("name of a tunnel"), "{said}");

    // the key ends with the last site that uses it
    assert!(run(&["tunnel", "remove", &name]).0);
    assert!(saved().contains("sha256:"));
    let r = web.get(&second).send().await.unwrap();
    assert_eq!(r.text().await.unwrap(), "hello from home");
    assert!(run(&["site", "remove", &second]).0);
    assert!(!saved().contains("sha256:"));
    wait("the end of the key", async || {
        out.said().contains("its key is not in the config anymore")
    })
    .await;
}

/// Somebody who hears by command, and whose address nobody reads again.
#[tokio::test(flavor = "multi_thread")]
async fn told_by_command() {
    let (hook, got) = hook().await;
    let o = Outside::start("", "\trespond hi").await;
    let run = |args: &[&str], input: &str| {
        use std::io::Write;
        let mut c = nginr();
        c.args(args);
        c.arg("--address").arg(format!("localhost:{}", o.admin));
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut c = c.spawn().unwrap();
        let _ = writeln!(c.stdin.take().unwrap(), "{input}");
        let o = c.wait_with_output().unwrap();
        let said = String::from_utf8([o.stdout, o.stderr].concat()).unwrap();
        (o.status.success(), said)
    };
    let heard = |what: &str| got.lock().unwrap().iter().any(|t| t.contains(what));

    // nobody listens there, so it is not kept
    let dead = format!("http://127.0.0.1:{}/secret-way", free_port());
    let (ok, said) = run(&["notify", "add", "webhook"], &dead);
    assert!(!ok && said.contains("nothing is saved"), "{said}");
    assert!(!said.contains("secret-way"), "{said}");
    assert!(run(&["notify", "list"], "").1.contains("Nobody hears"));

    let url = format!("http://127.0.0.1:{hook}/secret-way");
    let on = ["--on", "app", "--on", "tunnel", "--after", "1s"];
    let (ok, said) = run(
        &[&["notify", "add", "webhook", &url, "s3cret"][..], &on].concat(),
        "",
    );
    assert!(ok, "{said}");
    assert!(heard("Messages from nginr arrive here"));
    let saved = std::fs::read_to_string(o.path("data/saved.json")).unwrap();
    assert!(
        !saved.contains("secret-way") && !saved.contains("s3cret") && saved.contains("webhook")
    );
    assert!(
        !run(&["notify", "add", "webhook"], &url).0,
        "it is there already"
    );
    assert!(!run(&["notify", "add", "pigeon", &url], "").0);
    assert!(!run(&["notify", "add", "ntfy", &url, "--on", "rain"], "").0);

    // it works like one from the file, also after a reload
    let port = free_port();
    let site = format!("http://localhost:{}", free_port());
    assert!(run(&["site", "add", &site, &format!("127.0.0.1:{port}")], "").0);
    o.command("reload");
    let down = format!("app http://127.0.0.1:{port} is down");
    wait("the message", async || heard(&down)).await;
    let (_, list) = run(&["notify", "list"], "");
    assert!(
        list.contains("app, tunnel") && !list.contains("secret-way"),
        "{list}"
    );
    assert!(run(&["notify", "test", "one two"], "").0);
    assert!(heard("one two"));
    assert!(run(&["notify", "remove", "webhook"], "").0);
    assert!(!run(&["notify", "test"], "").0);
}

/// Says back all that it gets.
async fn lines(port: u16) -> tokio::task::JoinHandle<()> {
    let l = bound(port).await;
    tokio::spawn(async move {
        let mut all = tokio::task::JoinSet::new();
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            all.spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    })
}

/// Sends every packet back.
async fn packets(port: u16) -> tokio::task::JoinHandle<()> {
    let mut tries = 0;
    let s = loop {
        match UdpSocket::bind(("127.0.0.1", port)).await {
            Ok(s) => break s,
            Err(e) if tries == 50 => panic!("port {port}: {e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
        tries += 1;
    };
    tokio::spawn(async move {
        let mut b = vec![0; 65536];
        loop {
            if let Ok((n, a)) = s.recv_from(&mut b).await {
                let _ = s.send_to(&b[..n], a).await;
            }
        }
    })
}

async fn client(port: u16) -> UdpSocket {
    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    c.connect(("127.0.0.1", port)).await.unwrap();
    c
}

/// Whether a packet comes back. UDP may lose one, so it is asked again.
async fn back(c: &UdpSocket, what: &[u8]) -> bool {
    let mut b = vec![0; 65536];
    for _ in 0..40 {
        let _ = c.send(what).await;
        let r = tokio::time::timeout(Duration::from_millis(500), c.recv(&mut b)).await;
        if let Ok(Ok(n)) = r {
            assert!(b[..n] == *what);
            return true;
        }
    }
    false
}

/// One tunnel, and behind it a site, two apps for TCP and two for UDP.
#[tokio::test(flavor = "multi_thread")]
async fn tcp_and_udp() {
    let [web, one, two, dns, dead] = std::array::from_fn(|_| free_port());
    let [t1, t2, t3, tx, u1, u2, u3] = std::array::from_fn(|_| free_port());
    let _apps = (
        app(web).await,
        lines(one).await,
        lines(two).await,
        packets(dns).await,
    );
    let on = format!("\ttunnel home {KEY}");
    let site = format!(
        "\treverse_proxy tunnel/home\n}}\n\
         tcp/:{t1} {{\n\tproxy tunnel/home/one\n}}\n\
         tcp/:{t2} {{\n\tproxy tunnel/home/two {{\n\t\tproxy_protocol v1\n\t}}\n}}\n\
         tcp/:{t3} {{\n\tproxy tunnel/home/three 127.0.0.1:{one} {{\n\t\tlb_policy first\n\t}}\n}}\n\
         tcp/:{tx} {{\n\tproxy tunnel/home/dns\n}}\n\
         udp/:{u1} {{\n\tproxy tunnel/home/dns\n}}\n\
         udp/:{u2} {{\n\tproxy tunnel/home/dns {{\n\t\tresponses 1\n\t}}\n}}\n\
         udp/:{u3} {{\n\tproxy tunnel/home/dead\n"
    );
    let o = Outside::start(&on, &site).await;
    let apps = [
        "--to".to_string(),
        format!("127.0.0.1:{web}"),
        "--to".into(),
        format!("one=127.0.0.1:{one}"),
        "--to".into(),
        format!("two=127.0.0.1:{two}"),
        "--udp".into(),
        format!("dns=127.0.0.1:{dns}"),
        "--udp".into(),
        format!("dead=127.0.0.1:{dead}"),
    ];
    let apps: Vec<&str> = apps.iter().map(String::as_str).collect();
    let home = o.home_with("home", KEY, &apps);
    o.is(200).await;

    // both ways at once, and the end of one side reaches the other
    let mut c = TcpStream::connect(("127.0.0.1", t1)).await.unwrap();
    let much: Vec<u8> = (0..8u32 << 20).map(|i| (i % 251) as u8).collect();
    let (mut r, mut w) = c.split();
    let mut got = Vec::new();
    let (a, b) = tokio::join!(
        async {
            w.write_all(&much).await?;
            w.shutdown().await
        },
        r.read_to_end(&mut got)
    );
    a.unwrap();
    b.unwrap();
    assert!(got == much, "{} of {}", got.len(), much.len());

    // who it was goes along
    let mut c = TcpStream::connect(("127.0.0.1", t2)).await.unwrap();
    let from = c.local_addr().unwrap();
    c.write_all(b"hi").await.unwrap();
    c.shutdown().await.unwrap();
    let mut got = String::new();
    c.read_to_string(&mut got).await.unwrap();
    let head = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {} {t2}\r\nhi", from.port());
    assert_eq!(got, head);

    // home does not know this name, and the second app is asked
    let mut c = TcpStream::connect(("127.0.0.1", t3)).await.unwrap();
    c.write_all(b"hi").await.unwrap();
    c.shutdown().await.unwrap();
    got.clear();
    c.read_to_string(&mut got).await.unwrap();
    assert_eq!(got, "hi");
    assert!(
        o.said().contains("--to three=localhost:<port>"),
        "{}",
        o.said()
    );
    // an app for UDP is none for TCP
    let mut c = TcpStream::connect(("127.0.0.1", tx)).await.unwrap();
    let _ = c.write_all(b"hi").await;
    got.clear();
    let _ = c.read_to_string(&mut got).await;
    assert_eq!(got, "");

    // many clients, each gets its own answers, and no packet is too large or too small
    let mut all = tokio::task::JoinSet::new();
    for i in 0..50u16 {
        all.spawn(async move {
            let c = client(u1).await;
            for len in [1, 2, 700, 1400, 9000] {
                let d = [&i.to_be_bytes()[..], &vec![i as u8; len]].concat();
                assert!(back(&c, &d).await, "{i} {len}");
            }
        });
    }
    while let Some(r) = all.join_next().await {
        r.unwrap();
    }
    let c = client(u1).await;
    assert!(back(&c, b"").await);
    let c = client(u2).await;
    for _ in 0..5 {
        assert!(back(&c, b"question").await);
    }
    // nobody is there, and that harms no other
    let c = client(u3).await;
    let _ = c.send(b"x").await;

    // a tunnel that comes back serves the same client again
    let c = client(u1).await;
    assert!(back(&c, b"before").await);
    drop(home);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _home = o.home_with("home", KEY, &apps);
    assert!(back(&c, b"after").await, "{}", o.said());
    o.is(200).await;
}

/// Ports by command: with a site, later, and without a tunnel.
#[tokio::test(flavor = "multi_thread")]
async fn ports_by_command() {
    let o = Outside::start("", "\trespond \"the file\"").await;
    let run = |args: &[&str]| {
        let mut c = nginr();
        c.args(args);
        c.arg("--address").arg(format!("localhost:{}", o.admin));
        let o = c.output().unwrap();
        let said = String::from_utf8([o.stdout, o.stderr].concat()).unwrap();
        (o.status.success(), said)
    };
    let [web, ssh, dns] = std::array::from_fn(|_| free_port());
    let _apps = (app(web).await, lines(ssh).await, packets(dns).await);
    let [https, blog, t, u] = std::array::from_fn(|_| free_port());
    let (site, blog) = (
        format!("https://localhost:{https}"),
        format!("https://blog.localhost:{blog}"),
    );
    let (tcp, udp) = (format!("tcp/:{t}"), format!("udp/:{u}"));

    let (ok, said) = run(&["tunnel", "add", &tcp]);
    assert!(!ok && said.contains("--name"), "{said}");
    let (ok, said) = run(&["tunnel", "add", &tcp, "--name", "nope"]);
    assert!(!ok && said.contains("no tunnel nope"), "{said}");
    let (ok, said) = run(&["tunnel", "add", &site, &tcp]);
    assert!(ok, "{said}");
    let key = said
        .lines()
        .find_map(|l| l.trim().strip_prefix("export NGINR_TUNNEL_KEY="));
    let key = key.unwrap().to_string();
    let line = format!("--to localhost:3000 --to {t}=localhost:{t}");
    assert!(said.contains(&line), "{said}");
    // the key is not shown again
    let (ok, said) = run(&["tunnel", "add", &udp, "--name", "localhost"]);
    assert!(
        ok && said.contains(&format!("--udp {u}=localhost:{u}")),
        "{said}"
    );
    assert!(!said.contains("KEY"), "{said}");
    let (ok, said) = run(&["tunnel", "add", &blog, "--name", "localhost"]);
    assert!(ok && said.contains("--to blog=localhost:3000"), "{said}");

    let apps = [
        "--to",
        &format!("blog=127.0.0.1:{web}"),
        "--to",
        &format!("{t}=127.0.0.1:{ssh}"),
        "--udp",
        &format!("{u}=127.0.0.1:{dns}"),
    ];
    let home = nginr()
        .args(["tunnel", &format!("localhost:{https}")])
        .args(apps)
        .arg("--ca")
        .arg(o.path("data/pki/authorities/local/root.crt"))
        .env("NGINR_TUNNEL_KEY", key)
        .stdout(log(&o.path("home.log")))
        .spawn();
    let _home = Running(home.unwrap());
    let c = client(u).await;
    assert!(back(&c, b"dns").await, "{}", o.said());
    let mut c = TcpStream::connect(("127.0.0.1", t)).await.unwrap();
    c.write_all(b"ssh").await.unwrap();
    c.shutdown().await.unwrap();
    let mut got = String::new();
    c.read_to_string(&mut got).await.unwrap();
    assert_eq!(got, "ssh");

    // without a tunnel it is a plain proxy, and what is for websites is refused
    let plain = format!("tcp/:{}", free_port());
    let to = format!("127.0.0.1:{ssh}");
    assert!(!run(&["site", "add", &plain, &to, "--waf"]).0);
    assert!(!run(&["site", "add", &plain, &to, "--health", "/up"]).0);
    assert!(!run(&["site", "add", &plain, "/srv/www"]).0);
    let (ok, said) = run(&["site", "add", &plain, &to]);
    assert!(ok, "{said}");
    let (_, said) = run(&["site", "list"]);
    assert!(said.contains(&plain) && said.contains(&udp), "{said}");
    // a port that somebody has changes nothing
    let held = std::net::TcpListener::bind("[::]:0").unwrap();
    let at = format!("tcp/:{}", held.local_addr().unwrap().port());
    let (ok, said) = run(&["site", "add", &at, &to]);
    assert!(!ok && !run(&["site", "list"]).1.contains(&at), "{said}");

    let (ok, said) = run(&["tunnel", "remove", &site, &blog, &tcp, &udp]);
    assert!(ok, "{said}");
    let saved = std::fs::read_to_string(o.path("data/saved.json")).unwrap();
    assert!(!saved.contains("sha256:"), "{saved}");
    wait("the port to close", async || {
        TcpStream::connect(("127.0.0.1", t)).await.is_err()
    })
    .await;
}
