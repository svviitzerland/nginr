//! Apps that come and go: services of Swarm and Nomad, a list, and names with many addresses.

use nginr::server::Server;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod common;
use common::free_port;

fn ok(body: &str, more: &str) -> String {
    let n = body.len();
    format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\n{more}connection: close\r\n\r\n{body}")
}

/// One that says its name.
async fn app(at: &str, name: &'static str) -> u16 {
    let l = TcpListener::bind(at).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let _ = s.read(&mut [0u8; 4096]).await;
                let _ = s.write_all(ok(name, "").as_bytes()).await;
            });
        }
    });
    port
}

/// Answers by path. What changes moves the index, and a question with an index waits for that.
struct Api {
    port: u16,
    now: tokio::sync::watch::Sender<(u64, BTreeMap<String, Value>)>,
    asked: parking_lot::Mutex<Vec<String>>,
}

impl Api {
    async fn start(all: Value) -> Arc<Api> {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Arc::new(Api {
            port: l.local_addr().unwrap().port(),
            now: tokio::sync::watch::channel((1, BTreeMap::new())).0,
            asked: Default::default(),
        });
        api.set(all);
        let me = api.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(me.clone().answer(s));
            }
        });
        api
    }

    fn set(&self, all: Value) {
        self.now.send_modify(|(i, now)| {
            *i += 1;
            now.extend(all.as_object().unwrap().clone());
        });
    }

    async fn answer(self: Arc<Self>, mut s: TcpStream) {
        let mut b = vec![0u8; 8192];
        let n = s.read(&mut b).await.unwrap_or(0);
        let head = String::from_utf8_lossy(&b[..n]).to_string();
        let url = head.split(' ').nth(1).unwrap_or("").to_string();
        self.asked.lock().push(head);
        let (path, query) = url.split_once('?').unwrap_or((&url, ""));
        if path == "/events" {
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
                .await;
            return std::future::pending().await;
        }
        let mut now = self.now.subscribe();
        let index = query.split('&').find_map(|q| q.strip_prefix("index="));
        if let Some(old) = index.and_then(|i| i.parse::<u64>().ok()) {
            now.wait_for(|(i, _)| *i > old).await.unwrap();
        }
        let r = {
            let now = now.borrow();
            match now.1.get(path) {
                Some(v) => ok(&v.to_string(), &format!("x-nomad-index: {}\r\n", now.0)),
                None => "HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n".into(),
            }
        };
        let _ = s.write_all(r.as_bytes()).await;
    }
}

struct Up {
    server: Arc<Server>,
    port: u16,
    _alone: Alone,
}

impl Drop for Up {
    fn drop(&mut self) {
        self.server.trigger_shutdown();
    }
}

type Alone = Arc<tokio::sync::OwnedMutexGuard<()>>;

/// What was found belongs to the process, so one test after the other.
async fn alone() -> Alone {
    static ONE: std::sync::LazyLock<Arc<tokio::sync::Mutex<()>>> =
        std::sync::LazyLock::new(Default::default);
    Arc::new(ONE.clone().lock_owned().await)
}

fn load(global: &str, sites: &str) -> Result<nginr::config::build::Runtime, String> {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap().keep();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n{global}\n}}\n{sites}",
        dir.display()
    );
    nginr::config::build::load_str(&src, "test")
}

async fn start(alone: &Alone, global: &str, sites: &str) -> Up {
    let port = free_port();
    // the port is open with and without apps
    let sites = format!("http://own.test:PORT {{\n\trespond own\n}}\n{sites}");
    let sites = sites.replace("PORT", &port.to_string());
    // apps with TLS that a test before this one left behind can not have port 443 everywhere
    let tls = free_port();
    let global = format!("\thttp_port {port}\n\thttps_port {tls}\n{global}");
    let rt = load(&global, &sites);
    let server = Server::new(rt.unwrap(), None);
    server.start().await.unwrap();
    Up {
        server,
        port,
        _alone: alone.clone(),
    }
}

impl Up {
    async fn ask(&self, host: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        let r = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        s.write_all(r.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out).await;
        let status = out.split(' ').nth(1).unwrap_or("").to_string();
        match status == "200" {
            true => out.rsplit("\r\n").next().unwrap_or("").to_string(),
            false => status,
        }
    }

    /// Who answers, in twenty requests.
    async fn who(&self, host: &str) -> Vec<String> {
        let mut all = Vec::new();
        for _ in 0..20 {
            all.push(self.ask(host).await);
        }
        all.sort();
        all.dedup();
        all
    }

    async fn until(&self, host: &str, want: &[&str]) {
        let mut last = Vec::new();
        for _ in 0..100 {
            last = self.who(host).await;
            if last == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{host}: {last:?} and not {want:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn services_of_swarm() {
    let alone = alone().await;
    let (a, b) = (app("127.0.0.1:0", "a").await, app("127.0.0.1:0", "b").await);
    let service = |port: u16| {
        json!([{"ID": "s", "Spec": {"Name": "web", "Labels": {
                "nginr": "http://app.test", "nginr.port": "80", "nginr.denylist-source-range": "10.9.9.9"}},
            "Endpoint": {"Ports": [{"Protocol": "tcp", "TargetPort": 80, "PublishedPort": port}]}}])
    };
    let api = Api::start(json!({
        "/containers/json": [], "/tasks": [], "/services": service(a),
        "/info": {"Swarm": {"LocalNodeState": "active", "ControlAvailable": true}},
    }))
    .await;
    let up = start(
        &alone,
        &format!("\tdocker tcp://127.0.0.1:{}", api.port),
        "",
    )
    .await;
    up.until("app.test", &["a"]).await;
    // nobody says that a service has changed on another machine
    api.set(json!({"/services": service(b)}));
    up.until("app.test", &["b"]).await;
    api.set(json!({"/services": []}));
    up.until("app.test", &["404"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn services_of_nomad() {
    let alone = alone().await;
    let (a, b) = (app("127.0.0.1:0", "a").await, app("127.0.0.1:0", "b").await);
    let tags = json!(["nginr=http://app.test", "nginr.limit-rps=1000", "other"]);
    let one = |id: &str, port: u16| json!({"ServiceName": "web", "AllocID": id, "Address": "127.0.0.1", "Port": port, "Tags": tags});
    let alloc = |healthy: Value| {
        json!({"DesiredStatus": "run", "ClientStatus": "running", "DeploymentID": "d",
            "DeploymentStatus": {"Healthy": healthy}})
    };
    let api = Api::start(json!({
        "/v1/services": [{"Namespace": "default", "Services": [
            {"ServiceName": "web", "Tags": tags}, {"ServiceName": "db", "Tags": ["x"]}]}],
        "/v1/service/web": [one("one", a)],
        "/v1/allocation/one": alloc(json!(true)),
        "/v1/allocation/two": alloc(json!(null)),
    }))
    .await;
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, "secret\n").unwrap();
    let nomad = format!(
        "\tnomad http://127.0.0.1:{} {{\n\t\ttoken_file {}\n\t\tnamespace *\n\t}}",
        api.port,
        token.display()
    );
    let up = start(&alone, &nomad, "").await;
    up.until("app.test", &["a"]).await;
    // a new version that has started and can not answer yet gets nothing
    api.set(json!({"/v1/service/web": [one("one", a), one("two", b)]}));
    let asked = || {
        api.asked
            .lock()
            .iter()
            .any(|r| r.contains("/allocation/two"))
    };
    while !asked() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(up.who("app.test").await, ["a"]);
    api.set(json!({"/v1/allocation/two": alloc(json!(true))}));
    up.until("app.test", &["a", "b"]).await;
    api.set(json!({"/v1/service/web": [one("two", b)]}));
    up.until("app.test", &["b"]).await;
    // without the right to ask for the state it still works
    api.set(json!({"/v1/service/web": [one("three", a)]}));
    up.until("app.test", &["a"]).await;
    let all = api.asked.lock();
    assert!(!all.iter().any(|r| r.contains("/service/db")));
    assert!(
        all.iter()
            .all(|r| r.contains("authorization: Bearer secret"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_of_apps() {
    let alone = alone().await;
    let (a, b) = (app("127.0.0.1:0", "a").await, app("127.0.0.1:0", "b").await);
    let list = |to: &[u16]| {
        let to: Vec<_> = to.iter().map(|p| format!("127.0.0.1:{p}")).collect();
        json!([
            {"host": "http://app.test", "to": to, "waf": "on"},
            {"host": "http://mine.test", "to": to},
            // two of three are gone, and nothing answers at their addresses
            {"host": "http://gone.test", "to": [to[0], "192.0.2.1:9", "192.0.2.2:9"]},
            {"host": "http://bad.test", "to": ["{env.HOME}:80"]},
            {"host": "http://closed.test", "to": to, "allowlist-source-range": "10.9.9.9"},
        ])
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("apps.json");
    std::fs::write(&file, list(&[a]).to_string()).unwrap();
    let mine = "http://mine.test:PORT {\n\trespond file\n}\n";
    let up = start(&alone, &format!("\tapps {}", file.display()), mine).await;
    up.until("app.test", &["a"]).await;
    assert_eq!(up.ask("mine.test").await, "file");
    let t = std::time::Instant::now();
    let all = tokio::join!(
        up.ask("gone.test"),
        up.ask("gone.test"),
        up.ask("gone.test")
    );
    assert_eq!((&*all.0, &*all.1, &*all.2), ("a", "a", "a"));
    assert!(
        t.elapsed() < Duration::from_millis(3500),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(up.ask("bad.test").await, "404");
    assert_eq!(up.ask("closed.test").await, "403");
    std::fs::write(&file, list(&[a, b]).to_string()).unwrap();
    up.until("app.test", &["a", "b"]).await;
    // half a file changes nothing
    std::fs::write(&file, "[{\"host\":").unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(up.who("app.test").await, ["a", "b"]);

    let api = Api::start(json!({"/all": list(&[b])})).await;
    let url = format!(
        "\tapps http://127.0.0.1:{}/all?of=me {{\n\t\tevery 1s\n\t}}",
        api.port
    );
    let up = start(&alone, &url, "").await;
    up.until("app.test", &["b"]).await;
    api.set(json!({"/all": []}));
    up.until("app.test", &["404"]).await;
}

/// The first of two places that have the same name serves it, and the other one the rest.
#[tokio::test(flavor = "multi_thread")]
async fn one_name_in_two_places() {
    let alone = alone().await;
    let (a, b) = (app("127.0.0.1:0", "a").await, app("127.0.0.1:0", "b").await);
    let api = Api::start(
        json!({"/containers/json": [{"Id": "x", "Names": ["/web"], "Status": "Up", "Ports": [],
        "Labels": {"nginr": "http://app.test", "nginr.port": a.to_string()},
        "NetworkSettings": {"Networks": {"n": {"IPAddress": "127.0.0.1"}}}}]}),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("apps.json");
    let to = [format!("127.0.0.1:{b}")];
    let list = json!([{"host": "http://app.test", "to": to}, {"host": "http://b.test", "to": to}]);
    std::fs::write(&file, list.to_string()).unwrap();
    let global = format!(
        "\tdocker tcp://127.0.0.1:{}\n\tapps {}",
        api.port,
        file.display()
    );
    let up = start(&alone, &global, "").await;
    up.until("app.test", &["a"]).await;
    up.until("b.test", &["b"]).await;
    assert_eq!(up.who("app.test").await, ["a"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn all_addresses_of_a_name() {
    let alone = alone().await;
    let port = app("127.0.0.1:0", "four").await;
    // this machine may have no IPv6
    let six = TcpListener::bind(format!("[::1]:{port}")).await.is_ok();
    let both = tokio::net::lookup_host(("localhost", port)).await.unwrap();
    if !six || both.count() < 2 {
        return;
    }
    app(&format!("[::1]:{port}"), "six").await;
    let site = format!(
        "http://a.test:PORT {{\n\treverse_proxy localhost:{port} {{\n\t\tresolve 1s\n\t}}\n}}\n"
    );
    let up = start(&alone, "", &site).await;
    up.until("a.test", &["four", "six"]).await;
}

#[tokio::test]
async fn what_is_not_taken() {
    let _alone = alone().await;
    let load = |global: &str, site: &str| {
        load(global, &format!("http://a.test {{\n{site}\n}}\n")).map(|_| ())
    };
    for bad in [
        "docker ftp://x",
        "nomad a b",
        "nomad http://u:p@host",
        "nomad {\n\tnamespace a&b\n}",
        "nomad {\n\tcolor red\n}",
        "apps",
        "apps ftp://x/y",
        "apps x.json {\n\tevery soon\n}",
    ] {
        assert!(load(bad, "respond a").is_err(), "{bad}");
    }
    for good in [
        "nomad",
        "nomad https://10.0.0.1:4646 {\n\tca_file /x\n}",
        "apps /x.json",
    ] {
        load(good, "respond a").unwrap();
    }
    let proxy = |to: &str| load("", &format!("reverse_proxy {to} {{\n\tresolve\n}}"));
    proxy("https://app.test").unwrap();
    assert!(proxy("https://a.test https://b.test").is_err());
    assert!(load("", "reverse_proxy a:1 {\n\tresolve 1s 2s\n}").is_err());
}

/// A mistake in what keeps people out must not let them in, and nobody else is touched.
#[tokio::test(flavor = "multi_thread")]
async fn mistakes_stay_shut() {
    let alone = alone().await;
    let (a, b) = (app("127.0.0.1:0", "a").await, app("127.0.0.1:0", "b").await);
    let one = |of: serde_json::Value| {
        let mut v = json!({"to": format!("127.0.0.1:{a}")});
        v.as_object_mut()
            .unwrap()
            .extend(of.as_object().unwrap().clone());
        v
    };
    let taken = free_port();
    let _busy = std::net::TcpListener::bind(("0.0.0.0", taken)).unwrap();
    let apps = json!([
        one(json!({"host": "http://good.test"})),
        // the open part of a host does not get what was meant for the closed one
        one(json!({"host": "http://two.test"})),
        one(json!({"host": "http://two.test", "path": "/admin", "allowlist-source-range": ""})),
        one(json!({"host": "http://two.test", "path": "/in", "import": "nowhere"})),
        one(json!({"host": "http://two.test", "path": "/wrong", "import": "wrong"})),
        one(json!({"host": "http://two.test", "path": "/typo", "alowlist-sourcerange": "10.0.0.1"})),
        one(json!({"host": "http://empty.test", "auth-url": ""})),
        // a new version is no way around a list
        one(json!({"host": "http://can.test"})),
        {"host": "http://can.test", "to": [format!("127.0.0.1:{b}")], "canary": "yes",
            "canary-weight": "50", "denylist-source-range": "127.0.0.0/8"},
        // words for yes and no
        one(json!({"host": "http://word.test", "waf": "false", "strip-path": "1", "path": "/x"})),
        one(json!({"host": "own.test, www.own.test", "tls": "off"})),
        one(json!({"host": "http://alias.test", "server-alias": "second.test"})),
        one(json!({"host": format!("http://port.test:{taken}")})),
        // the Nginrfile has it, with whatever scheme
        one(json!({"host": "mine.test"})),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("apps.json");
    std::fs::write(&file, apps.to_string()).unwrap();
    let sites = "http://mine.test:PORT {\n\trespond file\n}\n(wrong) {\n\treverse_proxy a:1 {\n\t\tnonsense\n\t}\n}\n";
    let up = start(&alone, &format!("\tapps {}", file.display()), sites).await;
    up.until("good.test", &["a"]).await;
    let path = async |host: &str, path: &str| {
        let r = reqwest::Client::builder().no_proxy().build().unwrap();
        let r = r.get(format!("http://127.0.0.1:{}{path}", up.port));
        let r = r.header("host", host).send().await.unwrap();
        r.status().as_u16()
    };
    assert_eq!(path("two.test", "/").await, 200);
    for p in ["/admin", "/admin/x", "/in", "/wrong", "/typo"] {
        assert_eq!(path("two.test", p).await, 503, "{p}");
    }
    assert_ne!(path("empty.test", "/").await, 200);
    assert_eq!(up.who("can.test").await, ["403"]);
    assert_eq!(path("word.test", "/x/y").await, 200);
    assert_eq!(up.ask("second.test").await, "a");
    assert_eq!(up.ask("mine.test").await, "file");
    assert_eq!(up.ask("www.own.test").await, "a");
}
