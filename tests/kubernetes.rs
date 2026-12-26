//! Sites from the Ingresses of a cluster. The cluster is a small stand-in for its API.

use nginr::server::Server;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

mod common;
use common::free_port;

fn ok(v: &Value) -> String {
    let v = v.to_string();
    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{v}", v.len())
}

/// By path of the list and `namespace/name`.
type Objects = BTreeMap<&'static str, BTreeMap<String, Value>>;

struct Api {
    /// Whether it has the Gateway API.
    gateway: bool,
    port: u16,
    all: parking_lot::Mutex<Objects>,
    events: broadcast::Sender<(&'static str, Value)>,
    patched: parking_lot::Mutex<Vec<(String, Value)>>,
}

const INGRESS: &str = "/apis/networking.k8s.io/v1/ingresses";
const SERVICE: &str = "/api/v1/services";
const SLICE: &str = "/apis/discovery.k8s.io/v1/endpointslices";
const SECRET: &str = "/api/v1/secrets";

impl Api {
    async fn start(gateway: bool) -> Arc<Api> {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Arc::new(Api {
            gateway,
            port: l.local_addr().unwrap().port(),
            all: Default::default(),
            events: broadcast::channel(1000).0,
            patched: Default::default(),
        });
        let me = api.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(me.clone().answer(s));
            }
        });
        api
    }

    async fn answer(self: Arc<Self>, mut s: TcpStream) {
        let mut b = Vec::new();
        while !b.windows(4).any(|w| w == b"\r\n\r\n") {
            if s.read_buf(&mut b).await.unwrap_or(0) == 0 {
                return;
            }
        }
        let head = String::from_utf8_lossy(&b).to_string();
        assert!(head.contains("authorization: Bearer secret\r\n"), "{head}");
        let mut first = head.split(' ');
        let (method, path) = (first.next().unwrap(), first.next().unwrap());
        let (at, query) = path.split_once('?').unwrap_or((path, ""));
        if method == "PATCH" {
            let start = b.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let body = loop {
                match serde_json::from_slice(&b[start..]) {
                    Ok(v) => break v,
                    Err(_) if s.read_buf(&mut b).await.unwrap_or(0) > 0 => {}
                    Err(e) => panic!("{e}"),
                }
            };
            self.patched.lock().push((at.to_string(), body));
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")
                .await;
            return;
        }
        // before the list is made, so that nothing is missed
        let mut news = self.events.subscribe();
        const GROUP: &str = "/apis/gateway.networking.k8s.io";
        if at.starts_with(GROUP) && at.matches('/').count() < 4 {
            let r = match (self.gateway, at == GROUP) {
                (false, _) => "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_string(),
                (_, true) => ok(&json!({"versions": [{"version": "v1"}, {"version": "v1beta1"}]})),
                _ => {
                    let v1 = [
                        "gatewayclasses",
                        "gateways",
                        "httproutes",
                        "grpcroutes",
                        "tlsroutes",
                        "tcproutes",
                        "udproutes",
                    ];
                    let names = if at.ends_with("/v1") {
                        &v1[..]
                    } else {
                        &["referencegrants"]
                    };
                    let all: Vec<Value> = names.iter().map(|n| json!({"name": n})).collect();
                    ok(&json!({"resources": all}))
                }
            };
            let _ = s.write_all(r.as_bytes()).await;
            return;
        }
        if !query.contains("watch=1") {
            let items: Vec<Value> = {
                let all = self.all.lock();
                all.get(at)
                    .into_iter()
                    .flatten()
                    .map(|(_, v)| v.clone())
                    .collect()
            };
            // in two parts
            let half = items.len() / 2;
            let (part, more) = match query.contains("continue=") {
                false if half > 0 => (&items[..half], "a/b+c="),
                false => (&items[..], ""),
                true => {
                    assert!(query.contains("continue=a%2Fb%2Bc%3D"), "{query}");
                    (&items[half..], "")
                }
            };
            let l = json!({"metadata": {"resourceVersion": "1", "continue": more}, "items": part});
            let _ = s.write_all(ok(&l).as_bytes()).await;
            return;
        }
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")
            .await;
        while let Ok((of, ev)) = news.recv().await {
            if of == at {
                // in pieces, as they come over a network
                for p in format!("{ev}\n").as_bytes().chunks(100) {
                    if s.write_all(p).await.is_err() {
                        return;
                    }
                }
                if ev["type"] == "ERROR" {
                    return;
                }
            }
        }
    }

    fn put(&self, of: &'static str, v: Value) {
        let k = v["metadata"]["name"].as_str().unwrap().to_string();
        let old = self.all.lock().entry(of).or_default().insert(k, v.clone());
        let kind = if old.is_some() { "MODIFIED" } else { "ADDED" };
        let _ = self.events.send((of, json!({"type": kind, "object": v})));
    }

    fn remove(&self, of: &'static str, name: &str) {
        let v = self.all.lock().get_mut(of).unwrap().remove(name).unwrap();
        let _ = self
            .events
            .send((of, json!({"type": "DELETED", "object": v})));
    }

    /// A service `name` with a pod at each of `ports`.
    fn service(&self, name: &str, ports: &[u16]) {
        self.put(
            SERVICE,
            json!({"metadata": {"namespace": "d", "name": name},
                "spec": {"ports": [{"port": 80, "name": "http"}, {"port": 81, "name": "other"}]}}),
        );
        for i in 0..2 {
            let one = ports.get(i);
            self.put(
                SLICE,
                json!({"metadata": {"namespace": "d", "name": format!("{name}-{i}"),
                        "labels": {"kubernetes.io/service-name": name}},
                    "ports": [{"name": "other", "port": 1}, {"name": "http", "port": one.unwrap_or(&1)}],
                    "endpoints": [
                        {"addresses": ["127.0.0.1"], "conditions": {"ready": one.is_some()}},
                        {"addresses": ["127.0.0.9"], "conditions": {"ready": false}}]}),
            );
        }
    }

    fn ingress(&self, name: &str, more: Value, spec: Value) {
        let mut v = json!({"metadata": {"namespace": "d", "name": name, "annotations": more,
            "creationTimestamp": format!("2026-01-01T00:00:{:02}Z", self.all.lock().get(INGRESS).map_or(0, BTreeMap::len))}, "spec": spec});
        if v["spec"]["ingressClassName"].is_null() {
            v["spec"]["ingressClassName"] = "nginr".into();
        }
        self.put(INGRESS, v);
    }
}

fn rule(host: &str, path: &str, kind: &str, service: &str) -> Value {
    json!({"host": host, "http": {"paths": [{"path": path, "pathType": kind,
        "backend": {"service": {"name": service, "port": {"number": 80}}}}]}})
}

/// Answers with its name and the path it was asked for.
async fn app(name: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0; 4096];
                while let Ok(n @ 1..) = s.read(&mut b).await {
                    let r = String::from_utf8_lossy(&b[..n]).to_string();
                    let has = |k: &str| {
                        let l = r.lines().find(|l| l.to_ascii_lowercase().starts_with(k));
                        l.map(|l| l[k.len()..].trim()).unwrap_or("-").to_string()
                    };
                    let path = r.split(' ').nth(1).unwrap_or("");
                    let t = format!(
                        "{name} {path} host={} x={} who={}",
                        has("host:"),
                        has("x-test:"),
                        has("x-who:")
                    );
                    let head = match path.strip_prefix("/verify") {
                        Some(_) if has("cookie:") != "in=1" => {
                            "401 Unauthorized\r\nset-cookie: csrf=1"
                        }
                        Some(_) => "200 OK\r\nx-who: alice",
                        None => "200 OK",
                    };
                    let r = format!("HTTP/1.1 {head}\r\ncontent-length: {}\r\n\r\n{t}", t.len());
                    if s.write_all(r.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// What nginr knows of a cluster is there once in a process, so one test after the other.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Up {
    server: Arc<Server>,
    port: u16,
    tls: u16,
    dir: std::path::PathBuf,
}

impl Drop for Up {
    fn drop(&mut self) {
        self.server.trigger_shutdown();
    }
}

async fn start(api: &Api) -> Up {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap().keep();
    std::fs::write(dir.join("token"), "secret\n").unwrap();
    let (port, tls, d) = (free_port(), free_port(), dir.display());
    let src = format!(
        "{{\n\tadmin off\n\tstorage {d}\n\thttp_port {port}\n\thttps_port {tls}\n\tkubernetes {{\n\t\tapi http://127.0.0.1:{}\n\t\ttoken_file {d}/token\n\t\tpublish 192.0.2.7 lb.example.com\n\t\tservices\n\t\tshare_certificates d\n\t\topen_ports d/edge\n\t}}\n\tacme_ca http://127.0.0.1:1/dir\n}}\n\
         (inside) {{\n\tdeny all\n}}\n\
         http://file.test:{port} {{\n\trespond file\n}}\n",
        api.port
    );
    let rt = nginr::config::build::load_str(&src, "test").unwrap();
    let server = Server::new(rt, None);
    server.start().await.unwrap();
    Up {
        server,
        port,
        tls,
        dir,
    }
}

impl Up {
    async fn ask(&self, host: &str, path: &str) -> (u16, String) {
        match self.send(host, path, "GET", &[]).await {
            Some(r) => (r.status().as_u16(), r.text().await.unwrap_or_default()),
            // nobody listens there yet
            None => (0, String::new()),
        }
    }

    async fn send(
        &self,
        host: &str,
        path: &str,
        method: &str,
        h: &[(&str, &str)],
    ) -> Option<reqwest::Response> {
        let c = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let (host, port) = match host.split_once(':') {
            Some((h, p)) => (h, p.parse().unwrap()),
            None => (host, self.port),
        };
        let method = method.parse().unwrap();
        let mut r = c
            .request(method, format!("http://127.0.0.1:{port}{path}"))
            .header("host", host);
        for (k, v) in h {
            r = r.header(*k, *v);
        }
        r.send().await.ok()
    }

    /// Status, field and text of an answer.
    async fn get(
        &self,
        host: &str,
        path: &str,
        h: &[(&str, &str)],
        field: &str,
    ) -> (u16, String, String) {
        let r = self.send(host, path, "GET", h).await.unwrap();
        let f = r
            .headers()
            .get(field)
            .map_or("", |v| v.to_str().unwrap())
            .to_string();
        (r.status().as_u16(), f, r.text().await.unwrap())
    }

    /// Until the answer is the one.
    async fn gives(&self, host: &str, path: &str, status: u16, text: &str) {
        let mut got = (0, String::new());
        for _ in 0..100 {
            got = self.ask(host, path).await;
            if got.0 == status && got.1.contains(text) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{host}{path}: {got:?} and not {status} {text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn follows_a_cluster() {
    let _one = ONE.lock().await;
    let (a, b, c) = (app("a").await, app("b").await, app("c").await);
    let api = Api::start(false).await;
    api.service("one", &[a]);
    api.service("two", &[b]);
    api.service("none", &[]);
    api.ingress(
        "main",
        json!({}),
        json!({"rules": [
            rule("a.test", "/", "Prefix", "one"),
            rule("a.test", "/two/", "Prefix", "two"),
            rule("a.test", "/two/exact", "Exact", "one"),
            rule("a.test", "/none", "Prefix", "none"),
            rule("*.w.test", "/", "ImplementationSpecific", "two"),
        ]}),
    );
    api.ingress(
        "strip",
        json!({"nginr/strip-path": "true"}),
        json!({"rules": [rule("s.test", "/api", "Prefix", "one")]}),
    );
    api.ingress(
        "closed",
        json!({"nginr/import": "inside"}),
        json!({"rules": [rule("closed.test", "/", "Prefix", "one")]}),
    );
    // what must not work, and must not hold up the rest
    api.ingress(
        "other",
        json!({}),
        json!({"ingressClassName": "nginx", "rules": [rule("other.test", "/", "Prefix", "one")]}),
    );
    api.ingress(
        "late",
        json!({}),
        json!({"rules": [rule("a.test", "/", "Prefix", "two")]}),
    );
    api.ingress(
        "typo",
        json!({"nginr/import": "insdie"}),
        json!({"rules": [rule("typo.test", "/", "Prefix", "one")]}),
    );
    api.ingress(
        "lost",
        json!({}),
        json!({"rules": [rule("lost.test", "/", "Prefix", "gone")]}),
    );
    api.ingress("odd", json!({}), json!({"rules": [
        rule("odd.test", "/{env.HOME}", "Prefix", "one"), rule("o dd.test", "/", "Prefix", "one")]}));
    api.ingress(
        "taken",
        json!({}),
        json!({"rules": [rule("file.test", "/", "Prefix", "one")]}),
    );

    let up = start(&api).await;
    up.gives("a.test", "/x?y=1", 200, "a /x?y=1").await;
    for (host, path, status, text) in [
        ("a.test", "/two", 200, "b /two"),
        ("a.test", "/two/x", 200, "b /two/x"),
        ("a.test", "/two/exact", 200, "a /two/exact"),
        ("a.test", "/two/exact/x", 200, "b /two/exact/x"),
        ("a.test", "/twofold", 200, "a /twofold"),
        ("a.test", "/none/x", 503, "no pod"),
        ("x.w.test", "/", 200, "b /"),
        ("s.test", "/api/v1", 200, "a /v1"),
        ("closed.test", "/", 403, ""),
        ("file.test", "/", 200, "file"),
    ] {
        let (s, t) = up.ask(host, path).await;
        assert!(s == status && t.contains(text), "{host}{path}: {s} {t}");
    }
    for host in ["other.test", "typo.test", "lost.test", "odd.test"] {
        let (s, t) = up.ask(host, "/").await;
        assert!(s != 200 && !t.starts_with("a "), "{host}: {s} {t}");
    }
    // where they can be reached is told to all of ours, and to no others
    let want = json!({"status": {"loadBalancer": {"ingress": [{"ip": "192.0.2.7"}, {"hostname": "lb.example.com"}]}}});
    let mut patched = api.patched.lock().clone();
    // what replicas share is told there too
    patched.retain(|(p, _)| p.ends_with("/status"));
    assert!(patched.iter().all(|(_, v)| *v == want), "{patched:?}");
    let of = |n: &str| format!("/apis/networking.k8s.io/v1/namespaces/d/ingresses/{n}/status");
    assert!(patched.iter().any(|(p, _)| *p == of("main")));
    assert!(!patched.iter().any(|(p, _)| *p == of("other")));

    // pods come and go, services appear, rules change
    api.service("one", &[c]);
    up.gives("a.test", "/", 200, "c /").await;
    api.service("none", &[a, b]);
    up.gives("a.test", "/none", 200, "/none").await;
    api.service("gone", &[a]);
    up.gives("lost.test", "/", 200, "a /").await;
    // a Service alone is enough, but does not take what an Ingress has
    let alone = |name: &str, host: &str| {
        let notes = json!({"nginr/host": host, "nginr/tls": "off", "nginr/strip-path": "true", "nginr/path": "/api"});
        api.put(
            SERVICE,
            json!({"metadata": {"namespace": "d", "name": name, "annotations": notes},
            "spec": {"ports": [{"port": 80, "name": "http"}]}}),
        );
    };
    alone("two", "alone.test, a.test");
    up.gives("alone.test", "/api/x", 200, "b /x ").await;
    up.gives("a.test", "/two", 200, "b /two ").await;
    // the list is read again when the cluster has forgotten what was new
    let _ = api
        .events
        .send((INGRESS, json!({"type": "ERROR", "object": {"code": 410}})));
    api.all.lock().get_mut(INGRESS).unwrap().remove("strip");
    tokio::time::sleep(Duration::from_millis(100)).await;
    api.ingress(
        "new",
        json!({}),
        json!({"defaultBackend": {"service": {"name": "two", "port": {"name": "http"}}}}),
    );
    up.gives("whoever.test", "/", 200, "b /").await;
    up.gives("s.test", "/api/v1", 200, "b /api/v1").await;
    // without `main` the younger one has the host
    api.remove(INGRESS, "main");
    up.gives("a.test", "/", 200, "b /").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn certificates_from_secrets() {
    let _one = ONE.lock().await;
    use base64::Engine;
    let a = app("a").await;
    let api = Api::start(false).await;
    api.service("one", &[a]);
    let secret = |names: &[&str]| {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let c = rcgen::generate_simple_self_signed(names).unwrap();
        let b = |s: String| base64::engine::general_purpose::STANDARD.encode(s);
        let v = json!({"metadata": {"namespace": "d", "name": "cert"}, "type": "kubernetes.io/tls",
            "data": {"tls.crt": b(c.cert.pem()), "tls.key": b(c.signing_key.serialize_pem())}});
        (v, c.cert.der().to_vec())
    };
    let (v, first) = secret(&["t.test"]);
    api.put(SECRET, v);
    api.ingress(
        "tls",
        json!({}),
        json!({"tls": [{"hosts": ["t.test"], "secretName": "cert"}],
        "rules": [rule("t.test", "/", "Prefix", "one"), rule("plain.test", "/", "Prefix", "one")]}),
    );
    let up = start(&api).await;
    up.gives("plain.test", "/", 200, "a /").await;

    let shown = async || {
        let to = std::net::SocketAddr::from(([127, 0, 0, 1], up.tls));
        let c = reqwest::Client::builder()
            .no_proxy()
            .tls_info(true)
            .danger_accept_invalid_certs(true)
            .resolve("t.test", to)
            .build()
            .unwrap();
        let r = c
            .get(format!("https://t.test:{}/", up.tls))
            .send()
            .await
            .ok()?;
        let info = r.extensions().get::<reqwest::tls::TlsInfo>()?;
        let cert = info.peer_certificate()?.to_vec();
        Some((cert, r.text().await.ok()?))
    };
    let (cert, text) = shown().await.unwrap();
    assert!(cert == first && text.starts_with("a / "), "{text}");
    // plain HTTP leads there
    let c = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = c
        .get(format!("http://127.0.0.1:{}/", up.port))
        .header("host", "t.test")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 308);

    // renewed, as cert-manager does it
    let (v, second) = secret(&["t.test"]);
    api.put(SECRET, v);
    let mut got = None;
    for _ in 0..80 {
        got = shown().await;
        if got.as_ref().is_some_and(|g| g.0 == second) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(got.unwrap().0 == second, "still the old one");
    // the key is for us only, and the old one is gone
    use std::os::unix::fs::PermissionsExt;
    let files = std::fs::read_dir(up.dir.join("kubernetes")).unwrap();
    let files: Vec<_> = files.map(|f| f.unwrap()).collect();
    assert_eq!(files.len(), 2);
    for f in files {
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
}

/// Another replica has the Lease here, or rather nobody gets it.
#[tokio::test(flavor = "multi_thread")]
async fn certificates_of_other_replicas() {
    let _one = ONE.lock().await;
    use base64::Engine;
    let b = |s: String| base64::engine::general_purpose::STANDARD.encode(s);
    let a = app("a").await;
    let api = Api::start(false).await;
    api.service("one", &[a]);
    let spec = json!({"tls": [{}], "rules": [rule("auto.example.com", "/", "Prefix", "one")]});
    api.ingress("auto", json!({}), spec);
    let up = start(&api).await;
    let shown = async || {
        let c = reqwest::Client::builder()
            .no_proxy()
            .tls_info(true)
            .danger_accept_invalid_certs(true)
            .resolve("auto.example.com", ([127, 0, 0, 1], up.tls).into());
        let to = format!("https://auto.example.com:{}/", up.tls);
        let r = c.build().unwrap().get(to).send().await.ok()?;
        let info = r.extensions().get::<reqwest::tls::TlsInfo>()?;
        info.peer_certificate().map(<[u8]>::to_vec)
    };

    // the CA asks us for what another one has ordered
    let shared = |name: &str, kind: &str, file: &str, data: Value| {
        api.put(
            SECRET,
            json!({"metadata": {"namespace": "d", "name": name,
            "labels": {"nginr/shared": kind}, "annotations": {"nginr/file": file}}, "data": data}),
        );
    };
    let data = json!({"token": b("tok".into()), "answer": b("tok.key".into())});
    shared("c", "challenge", "", data);
    let path = "/.well-known/acme-challenge/tok";
    up.gives("auto.example.com", path, 200, "tok.key").await;

    // what signs the certificates of nginr itself is the same for all
    let mut ca = rcgen::CertificateParams::new(vec![]).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().unwrap();
    let ca = ca.self_signed(&key).unwrap().pem();
    let data = json!({"tls.crt": b(ca.clone()), "tls.key": b(key.serialize_pem())});
    shared("a", "authority", "pki/authorities/local/root.crt", data);
    for _ in 0..100 {
        if nginr::tls::internal::root().as_ref() == Some(&ca) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(nginr::tls::internal::root() == Some(ca));

    // and its certificate is used at once
    let c = rcgen::generate_simple_self_signed(vec!["auto.example.com".to_string()]).unwrap();
    let data = json!({"tls.crt": b(c.cert.pem()), "tls.key": b(c.signing_key.serialize_pem())});
    let folder = "certificates/127.0.0.1-1/auto.example.com";
    shared(
        "x",
        "certificate",
        "certificates/../../out.crt",
        data.clone(),
    );
    shared(
        "y",
        "certificate",
        &format!("{folder}/auto.example.com.crt"),
        data,
    );
    let mut got = None;
    for _ in 0..60 {
        got = shown().await;
        if got.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got.as_deref() == Some(c.cert.der().as_ref()), "not used");
    assert!(!up.dir.join("../out.crt").exists() && !up.dir.join("out.crt").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn annotations_of_ingress_nginx() {
    let _one = ONE.lock().await;
    let (a, b) = (app("a").await, app("b").await);
    let api = Api::start(false).await;
    api.service("one", &[a]);
    api.service("two", &[b]);
    let put = |name: &'static str, notes: &[(&str, &str)], path: &str, service: &str| {
        let all = notes
            .iter()
            .map(|(k, v)| (format!("nginx.ingress.kubernetes.io/{k}"), json!(v)));
        let host = name.split("--").next().unwrap();
        let spec = json!({"rules": [rule(&format!("{host}.test"), path, "ImplementationSpecific", service)]});
        api.ingress(name, Value::Object(all.collect()), spec);
    };
    let hash = "$2b$04$abcdefghijklmnopqrstuuKaj2iPPYNdbIyOiVXKFzxStmp6WqpGy";
    use base64::Engine;
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    for (name, text) in [
        ("users", format!("bob:{hash}")),
        ("old", "bob:$apr1$x$UKuMBND8xlxT5G/AErCfs.".into()),
        ("plain", "bob:hunter2".into()),
    ] {
        api.put(
            SECRET,
            json!({"metadata": {"namespace": "d", "name": name}, "data": {"auth": b64(&text)}}),
        );
    }
    put(
        "rewrite",
        &[("rewrite-target", "/new/$2")],
        "/old(/|$)(.*)",
        "one",
    );
    put(
        "root",
        &[
            ("app-root", "/app"),
            ("upstream-vhost", "in.side"),
            ("x-forwarded-prefix", "/p"),
        ],
        "/",
        "one",
    );
    put(
        "moved",
        &[("permanent-redirect", "https://new.test$request_uri")],
        "/",
        "one",
    );
    put(
        "closed",
        &[("whitelist-source-range", "10.0.0.0/8")],
        "/",
        "one",
    );
    put(
        "limit",
        &[("limit-rps", "1"), ("limit-burst-multiplier", "1")],
        "/",
        "one",
    );
    put("small", &[("proxy-body-size", "10")], "/", "one");
    put(
        "cors",
        &[
            ("enable-cors", "true"),
            ("cors-allow-origin", "https://a.test, https://*.b.test"),
        ],
        "/",
        "one",
    );
    put(
        "basic",
        &[("auth-type", "basic"), ("auth-secret", "users")],
        "/",
        "one",
    );
    put(
        "plain",
        &[("auth-type", "basic"), ("auth-secret", "plain")],
        "/",
        "one",
    );
    put(
        "apr1",
        &[("auth-type", "basic"), ("auth-secret", "old")],
        "/",
        "one",
    );
    put(
        "login",
        &[
            (
                "auth-url",
                "http://two.d.svc.cluster.local/verify?u=$escaped_request_uri",
            ),
            ("auth-signin", "https://login.test/start"),
            ("auth-response-headers", "X-Who"),
        ],
        "/",
        "one",
    );
    put(
        "snippet",
        &[("configuration-snippet", "deny all;")],
        "/",
        "one",
    );
    put(
        "ignored",
        &[
            ("configuration-snippet", "more_set_headers x;"),
            ("ignore", "configuration-snippet"),
        ],
        "/",
        "one",
    );
    put("reads", &[("upstream-vhost", "{env.PATH}")], "/", "one");
    put(
        "sneaky",
        &[("auth-url", "http://127.0.0.1:2019/config")],
        "/",
        "one",
    );
    put(
        "sticky",
        &[("affinity", "cookie"), ("session-cookie-name", "here")],
        "/",
        "one",
    );
    put("canary", &[], "/", "one");
    put(
        "canary--2",
        &[
            ("canary", "true"),
            ("canary-by-header", "X-New"),
            ("canary-by-cookie", "new"),
            ("canary-weight", "30"),
        ],
        "/",
        "two",
    );

    let up = start(&api).await;
    up.gives("rewrite.test", "/old/x?y=1", 200, "a /new/x?y=1 ")
        .await;
    up.gives("root.test", "/z", 200, "a /z host=in.side").await;
    assert_eq!(up.ask("rewrite.test", "/older").await.0, 404);
    let get = |host: &'static str, path: &'static str, field: &'static str| {
        up.get(host, path, &[], field)
    };
    assert_eq!(get("root.test", "/", "location").await.1, "/app");
    let (s, to, _) = get("moved.test", "/x?y", "location").await;
    assert_eq!((s, &*to), (301, "https://new.test/x?y"));
    assert_eq!(up.ask("closed.test", "/").await.0, 403);
    let mut codes = Vec::new();
    for _ in 0..4 {
        codes.push(up.ask("limit.test", "/").await.0);
    }
    assert!(codes[0] == 200 && codes[3] == 429, "{codes:?}");
    let r = up
        .send("small.test", "/", "POST", &[("content-length", "11")])
        .await;
    assert!(r.is_none_or(|r| r.status() == 413));

    let origin = "access-control-allow-origin";
    for (from, want) in [
        ("https://a.test", true),
        ("https://x.b.test", true),
        ("https://c.test", false),
    ] {
        let (_, f, _) = up.get("cors.test", "/", &[("origin", from)], origin).await;
        assert_eq!(f == from, want, "{from}: {f}");
        let asks = [("origin", from), ("access-control-request-method", "PUT")];
        let r = up.send("cors.test", "/", "OPTIONS", &asks).await.unwrap();
        assert_eq!(
            r.status() == 204 && r.headers().contains_key("access-control-allow-methods"),
            want
        );
    }

    assert_eq!(up.ask("basic.test", "/").await.0, 401);
    // what can not be done is not left out
    // what `htpasswd` makes without -B
    assert_eq!(up.ask("apr1.test", "/").await.0, 401);
    let auth = |p: &str| format!("Basic {}", b64(&format!("bob:{p}")));
    for (p, want) in [("hunter2", 200), ("hunter3", 401)] {
        let user = auth(p);
        let head = [("authorization", &*user)];
        assert_eq!(up.get("apr1.test", "/", &head, "x").await.0, want);
    }
    for host in ["plain.test", "snippet.test", "reads.test", "sneaky.test"] {
        assert_eq!(up.ask(host, "/").await.0, 503, "{host}");
    }
    assert_eq!(up.ask("ignored.test", "/").await.0, 200);

    let (s, to, _) = get("login.test", "/a?b=c", "location").await;
    let port = up.port;
    assert_eq!(s, 302);
    assert!(
        to.starts_with("https://login.test/start?rd=http://login.test"),
        "{to} {port}"
    );
    assert!(to.ends_with("%2Fa%3Fb%3Dc"), "{to}");
    let in_ = [("cookie", "in=1"), ("x-who", "mallory")];
    let (s, _, t) = up.get("login.test", "/a", &in_, "x").await;
    assert!(
        s == 200 && t.starts_with("a /a ") && t.ends_with("who=alice"),
        "{t}"
    );

    let (_, c, _) = get("sticky.test", "/", "set-cookie").await;
    assert!(c.starts_with("here="), "{c}");

    let who =
        async |h: &[(&str, &str)]| up.get("canary.test", "/", h, "x").await.2.starts_with('b');
    assert!(who(&[("x-new", "always")]).await && who(&[("cookie", "a=b; new=always")]).await);
    let (mut new, mut never) = (0, 0);
    for _ in 0..100 {
        new += who(&[]).await as u32;
        never += who(&[("x-new", "never")]).await as u32;
    }
    assert!((22..=38).contains(&new) && never == 0, "{new} {never}");
}

#[tokio::test(flavor = "multi_thread")]
async fn gateway_api() {
    let _one = ONE.lock().await;
    const G: &str = "/apis/gateway.networking.k8s.io/v1";
    let list = |k: &str| -> &'static str { format!("{G}/{k}").leak() };
    let (a, b) = (app("a").await, app("b").await);
    let api = Api::start(true).await;
    api.service("one", &[a]);
    api.service("two", &[b]);
    let (web, raw) = (free_port(), free_port());
    let meta = |ns: &str, name: &str| json!({"namespace": ns, "name": name, "generation": 3, "creationTimestamp": "2026-01-01T00:00:00Z"});
    api.put(list("gatewayclasses"), json!({"metadata": {"name": "nginr", "generation": 1}, "spec": {"controllerName": "svviitzerland.github.io/nginr"}}));
    api.put(list("gateways"), json!({"metadata": meta("d", "gw"), "status": {"conditions": [{"type": "Theirs", "status": "True", "reason": "So", "message": "", "lastTransitionTime": "2026-01-01T00:00:00Z"}]}, "spec": {"gatewayClassName": "nginr", "listeners": [
        {"name": "web", "port": web, "protocol": "HTTP", "hostname": "*.test"},
        {"name": "raw", "port": raw, "protocol": "TCP"},
        {"name": "safe", "port": 8443, "protocol": "HTTPS", "tls": {"certificateRefs": [{"name": "nope"}]}}]}}));
    let route = |ns: &str, name: &str, hosts: Value, rules: Value| {
        let parent = json!([{"name": "gw", "namespace": "d", "sectionName": "web"}]);
        api.put(list("httproutes"), json!({"metadata": meta(ns, name), "spec": {"parentRefs": parent, "hostnames": hosts, "rules": rules}}));
    };
    let to = |name: &str, weight: u32| json!({"name": name, "port": 80, "weight": weight});
    route(
        "d",
        "main",
        json!(["m.test"]),
        json!([
            {"matches": [{"path": {"type": "PathPrefix", "value": "/"}}], "backendRefs": [to("one", 1)]},
            {"matches": [{"path": {"type": "Exact", "value": "/exact"}}], "backendRefs": [to("two", 1)]},
            {"matches": [{"path": {"type": "PathPrefix", "value": "/pre"}}], "backendRefs": [to("one", 1)],
             "filters": [{"type": "URLRewrite", "urlRewrite": {"hostname": "other.test", "path": {"type": "ReplacePrefixMatch", "replacePrefixMatch": "/new"}}},
                         {"type": "RequestHeaderModifier", "requestHeaderModifier": {"set": [{"name": "x-test", "value": "{env.HOME}"}]}},
                         {"type": "ResponseHeaderModifier", "responseHeaderModifier": {"add": [{"name": "x-out", "value": "yes"}]}}]},
            {"matches": [{"headers": [{"name": "v", "value": "2"}], "queryParams": [{"name": "p", "value": "1"}, {"name": "q", "value": "2"}]}], "backendRefs": [to("two", 1)]},
            {"matches": [{"path": {"value": "/go"}}], "filters": [{"type": "RequestRedirect", "requestRedirect": {"scheme": "https", "statusCode": 301, "path": {"type": "ReplacePrefixMatch", "replacePrefixMatch": "/went"}}}]},
            {"matches": [{"path": {"value": "/split"}}], "backendRefs": [to("one", 3), to("two", 1)]},
            {"matches": [{"path": {"value": "/broken"}}], "backendRefs": [to("nobody", 1)]}
        ]),
    );
    route(
        "d",
        "cannot",
        json!(["c.test"]),
        json!([{"filters": [{"type": "RequestMirror"}], "backendRefs": [to("one", 1)]}]),
    );
    route(
        "e",
        "foreign",
        json!(["f.test"]),
        json!([{"backendRefs": [to("one", 1)]}]),
    );
    route(
        "d",
        "elsewhere",
        json!(["a.example"]),
        json!([{"backendRefs": [to("one", 1)]}]),
    );
    api.put(list("tcproutes"), json!({"metadata": meta("d", "tcp"), "spec": {"parentRefs": [{"name": "gw"}], "rules": [{"backendRefs": [to("two", 1)]}]}}));

    api.put(SERVICE, json!({"metadata": {"namespace": "d", "name": "edge"}, "spec": {"ports": [{"name": "http", "port": 80}]}}));
    let up = start(&api).await;
    let m: &'static str = format!("m.test:{web}").leak();
    // the ports are opened on our own Service, without those it has
    for _ in 0..60 {
        if api.patched.lock().iter().any(|(p, _)| p.ends_with("/edge")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let opened = api
        .patched
        .lock()
        .iter()
        .rev()
        .find(|(p, _)| p.ends_with("/services/edge"))
        .cloned();
    let mut want = [web, raw];
    want.sort();
    let want = want.map(|p| json!({"name": format!("gateway-tcp-{p}"), "port": p, "targetPort": p, "protocol": "TCP"}));
    assert_eq!(opened.unwrap().1["spec"]["ports"], json!(want));
    up.gives(m, "/x", 200, "a /x ").await;
    for (path, h, want) in [
        ("/exact", &[][..], "b /exact "),
        ("/exact/x", &[], "a /exact/x "),
        (
            "/pre/x?y=1",
            &[],
            "a /new/x?y=1 host=other.test x={env.HOME}",
        ),
        ("/pre", &[], "a /new "),
        ("/?p=1&q=2", &[("v", "2")], "b /?p=1&q=2 "),
        ("/?p=1", &[("v", "2")], "a /?p=1 "),
        ("/?p=1&q=2", &[], "a /?p=1&q=2 "),
    ] {
        let (_, _, t) = up.get(m, path, h, "x").await;
        assert!(t.starts_with(want), "{path}: {t}");
    }
    assert_eq!(up.get(m, "/pre", &[], "x-out").await.1, "yes");
    let (s, to_, _) = up.get(m, "/go/x?y=1", &[], "location").await;
    assert_eq!((s, &*to_), (301, "https://m.test/went/x?y=1"));
    let mut two = 0;
    for _ in 0..40 {
        two += up.ask(m, "/split").await.1.starts_with('b') as u32;
    }
    // each core counts for itself
    assert!((7..=13).contains(&two), "{two}");
    assert_eq!(up.ask(m, "/broken").await.0, 500);
    for h in ["c.test", "f.test", "a.example"] {
        assert_ne!(up.ask(&format!("{h}:{web}"), "/").await.0, 200, "{h}");
    }
    up.gives(&format!("any:{raw}"), "/", 200, "b / ").await;

    // what became of them
    let said = async |kind: &str, ns: &str, name: &str| -> Value {
        let at = match ns {
            "" => format!("{G}/{kind}/{name}/status"),
            _ => format!("{G}/namespaces/{ns}/{kind}/{name}/status"),
        };
        for _ in 0..50 {
            if let Some((_, v)) = api.patched.lock().iter().rev().find(|(p, _)| *p == at) {
                return v["status"].clone();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("nothing about {at}");
    };
    let cond = |v: &Value, k: &str| {
        let all = v["conditions"].as_array().unwrap();
        let c = all.iter().find(|c| c["type"] == k).unwrap();
        assert!(c["lastTransitionTime"].as_str().unwrap().ends_with('Z'));
        format!(
            "{} {}",
            c["status"].as_str().unwrap(),
            c["reason"].as_str().unwrap()
        )
    };
    assert_eq!(
        cond(&said("gatewayclasses", "", "nginr").await, "Accepted"),
        "True Accepted"
    );
    let gw = said("gateways", "d", "gw").await;
    assert_eq!(cond(&gw, "Theirs"), "True So");
    assert_eq!(cond(&gw, "Programmed"), "True Programmed");
    assert_eq!(
        gw["addresses"][0],
        json!({"type": "IPAddress", "value": "192.0.2.7"})
    );
    assert_eq!(gw["listeners"][0]["attachedRoutes"], 1);
    assert_eq!(gw["listeners"][1]["attachedRoutes"], 1);
    assert_eq!(
        cond(&gw["listeners"][2], "ResolvedRefs"),
        "False InvalidCertificateRef"
    );
    for (ns, name, accepted, refs) in [
        ("d", "main", "True Accepted", "False BackendNotFound"),
        ("d", "cannot", "False UnsupportedValue", "True ResolvedRefs"),
        (
            "e",
            "foreign",
            "False NotAllowedByListeners",
            "False BackendNotFound",
        ),
        (
            "d",
            "elsewhere",
            "False NoMatchingListenerHostname",
            "True ResolvedRefs",
        ),
    ] {
        let v = said("httproutes", ns, name).await;
        let p = &v["parents"][0];
        assert_eq!(
            (&*cond(p, "Accepted"), &*cond(p, "ResolvedRefs")),
            (accepted, refs),
            "{name}"
        );
    }

    // a younger Gateway can not take a name from this one
    let mut younger = meta("e", "gw2");
    younger["creationTimestamp"] = "2026-02-01T00:00:00Z".into();
    api.put(list("gateways"), json!({"metadata": younger, "spec": {"gatewayClassName": "nginr", "listeners": [{"name": "web", "port": web, "protocol": "HTTP"}]}}));
    api.put(SERVICE, json!({"metadata": {"namespace": "e", "name": "own"}, "spec": {"ports": [{"port": 80, "name": "http"}]}}));
    api.put(SLICE, json!({"metadata": {"namespace": "e", "name": "own-0", "labels": {"kubernetes.io/service-name": "own"}},
        "ports": [{"name": "http", "port": b}], "endpoints": [{"addresses": ["127.0.0.1"]}]}));
    let back = json!([{"backendRefs": [{"name": "own", "port": 80}], "matches": [{"path": {"value": "/x/y"}}]}]);
    api.put(list("httproutes"), json!({"metadata": meta("e", "thief"), "spec": {"parentRefs": [{"name": "gw2"}], "hostnames": ["m.test", "own.test"], "rules": back}}));
    up.gives(&format!("own.test:{web}"), "/x/y", 200, "b /x/y ")
        .await;
    assert!(up.ask(m, "/x/y").await.1.starts_with("a "));

    // a route of another namespace to a service here needs both sides to agree
    api.put(list("gateways"), json!({"metadata": meta("d", "gw"), "spec": {"gatewayClassName": "nginr", "listeners": [
        {"name": "web", "port": web, "protocol": "HTTP", "allowedRoutes": {"namespaces": {"from": "All"}}}]}}));
    route(
        "e",
        "foreign",
        json!(["f.test"]),
        json!([{"backendRefs": [{"name": "one", "namespace": "d", "port": 80}]}]),
    );
    let f = format!("f.test:{web}");
    up.gives(&f, "/", 500, "").await;
    api.put("/apis/gateway.networking.k8s.io/v1beta1/referencegrants", json!({"metadata": meta("d", "let"), "spec": {
        "from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "e"}], "to": [{"group": "", "kind": "Service"}]}}));
    up.gives(&f, "/", 200, "a / ").await;
}
