//! Certificates on demand, and an account that belongs to another one, with a small CA that
//! checks what a real one would: it fetches the answer to its challenge over HTTP.
#![cfg(unix)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

mod common;
use common::{Start, free_port};

/// Reads one request: its first line and its body.
async fn request<S: tokio::io::AsyncRead + Unpin>(
    s: &mut BufReader<S>,
) -> Option<(String, Vec<u8>)> {
    let mut first = String::new();
    if s.read_line(&mut first).await.ok()? == 0 {
        return None;
    }
    let mut len = 0;
    loop {
        let mut l = String::new();
        s.read_line(&mut l).await.ok()?;
        let l = l.trim().to_ascii_lowercase();
        if l.is_empty() {
            break;
        }
        if let Some(v) = l.strip_prefix("content-length:") {
            len = v.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; len];
    s.read_exact(&mut body).await.ok()?;
    Some((first, body))
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

#[derive(Default)]
struct Order {
    name: String,
    valid: bool,
    cert: Option<String>,
}

struct Ca {
    url: String,
    root: String,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    /// Where the names lead to.
    http: u16,
    orders: Mutex<Vec<Order>>,
    eab: Mutex<Option<Value>>,
}

impl Ca {
    async fn start(http: u16) -> Arc<Ca> {
        nginr::init_crypto();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "Test CA");
        let root = p.self_signed(&key).unwrap().pem();
        let issuer = rcgen::Issuer::new(p, key);
        let own = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert = cert.signed_by(&own, &issuer).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(own.serialize_der()).into(),
            )
            .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ca = Arc::new(Ca {
            url: format!("https://localhost:{}", l.local_addr().unwrap().port()),
            root,
            issuer,
            http,
            orders: Default::default(),
            eab: Default::default(),
        });
        let (me, tls) = (ca.clone(), tokio_rustls::TlsAcceptor::from(Arc::new(tls)));
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                let (me, tls) = (me.clone(), tls.clone());
                tokio::spawn(async move {
                    let Ok(s) = tls.accept(s).await else { return };
                    let mut s = BufReader::new(s);
                    while let Some((first, body)) = request(&mut s).await {
                        let path = first.split(' ').nth(1).unwrap().to_string();
                        let (code, at, body) = me.answer(&path, &body).await;
                        let r = format!(
                            "HTTP/1.1 {code} X\r\nreplay-nonce: n\r\nlocation: {}{at}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                            me.url,
                            body.len()
                        );
                        if s.write_all(r.as_bytes()).await.is_err() || s.flush().await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        ca
    }

    fn order(&self, n: usize) -> String {
        let all = self.orders.lock().unwrap();
        let (o, u) = (&all[n], &self.url);
        let status = match (&o.cert, o.valid) {
            (Some(_), _) => "valid",
            (_, true) => "ready",
            _ => "pending",
        };
        json!({"status": status, "authorizations": [format!("{u}/authz/{n}")],
            "identifiers": [{"type": "dns", "value": o.name}],
            "finalize": format!("{u}/finalize/{n}"), "certificate": format!("{u}/cert/{n}")})
        .to_string()
    }

    async fn answer(&self, path: &str, body: &[u8]) -> (u16, String, String) {
        let u = &self.url;
        let jws: Value = serde_json::from_slice(body).unwrap_or_default();
        let payload = B64.decode(jws["payload"].as_str().unwrap_or("")).unwrap();
        let payload: Value = serde_json::from_slice(&payload).unwrap_or_default();
        let (what, n) = path[1..].split_once('/').unwrap_or((&path[1..], "0"));
        let n: usize = n.parse().unwrap_or(0);
        let ok = |b: String| (200, path.to_string(), b);
        match what {
            "directory" => ok(json!({"newNonce": format!("{u}/nonce"),
                "newAccount": format!("{u}/account"), "newOrder": format!("{u}/new")})
            .to_string()),
            "account" => {
                *self.eab.lock().unwrap() = payload.get("externalAccountBinding").cloned();
                (
                    201,
                    "/account/1".into(),
                    json!({"status": "valid"}).to_string(),
                )
            }
            "new" => {
                let name = payload["identifiers"][0]["value"].as_str().unwrap();
                let n = {
                    let mut all = self.orders.lock().unwrap();
                    all.push(Order {
                        name: name.into(),
                        ..Default::default()
                    });
                    all.len() - 1
                };
                (201, format!("/order/{n}"), self.order(n))
            }
            "nonce" => ok(String::new()),
            "order" => ok(self.order(n)),
            "authz" => {
                let o = &self.orders.lock().unwrap()[n];
                let status = if o.valid { "valid" } else { "pending" };
                ok(
                    json!({"status": status, "identifier": {"type": "dns", "value": o.name},
                    "challenges": [{"type": "http-01", "url": format!("{u}/check/{n}"),
                        "token": format!("token{n}"), "status": status}]})
                    .to_string(),
                )
            }
            "check" => {
                let name = self.orders.lock().unwrap()[n].name.clone();
                let mut s = TcpStream::connect(("127.0.0.1", self.http)).await.unwrap();
                let r = format!(
                    "GET /.well-known/acme-challenge/token{n} HTTP/1.1\r\nhost: {name}\r\nconnection: close\r\n\r\n"
                );
                s.write_all(r.as_bytes()).await.unwrap();
                let mut a = String::new();
                s.read_to_string(&mut a).await.unwrap();
                self.orders.lock().unwrap()[n].valid = a.contains(&format!("token{n}."));
                ok(json!({"type": "http-01", "url": format!("{u}/check/{n}"),
                    "token": format!("token{n}"), "status": "processing"})
                .to_string())
            }
            "finalize" => {
                let der = B64.decode(payload["csr"].as_str().unwrap()).unwrap();
                let csr = rcgen::CertificateSigningRequestParams::from_der(&der.into()).unwrap();
                let cert = csr.signed_by(&self.issuer).unwrap().pem();
                self.orders.lock().unwrap()[n].cert = Some(cert);
                ok(self.order(n))
            }
            "cert" => ok(self.orders.lock().unwrap()[n].cert.clone().unwrap()),
            _ => (404, path.into(), "{}".into()),
        }
    }

    fn names(&self) -> Vec<String> {
        let all = self.orders.lock().unwrap();
        all.iter().map(|o| o.name.clone()).collect()
    }
}

/// Says yes to names that begin with `good`, and counts.
async fn doorman() -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let task = tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let mut s = BufReader::new(s);
            let Some((first, _)) = request(&mut s).await else {
                continue;
            };
            count.fetch_add(1, SeqCst);
            let code = if first.contains("?domain=good") {
                200
            } else {
                404
            };
            let r = format!("HTTP/1.1 {code} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            let _ = s.write_all(r.as_bytes()).await;
        }
    });
    (port, asked, task)
}

struct Nginr(std::process::Child);
impl Drop for Nginr {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn start(dir: &std::path::Path, port: u16) -> Nginr {
    let log = std::fs::File::create(dir.join("log")).unwrap();
    let child = common::nginr()
        .args(["run", "--config"])
        .arg(dir.join("Nginrfile"))
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .start();
    let n = Nginr(child);
    for _ in 0..200 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return n;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{}", std::fs::read_to_string(dir.join("log")).unwrap());
}

/// The status and text for `https://name/`, trusting only the CA.
async fn get(ca: &Ca, name: &str, port: u16) -> Result<(u16, String), String> {
    let root = reqwest::Certificate::from_pem(ca.root.as_bytes()).unwrap();
    let c = reqwest::Client::builder()
        .tls_certs_only([root])
        .resolve(name, ([127, 0, 0, 1], port).into())
        .timeout(Duration::from_secs(40))
        .build()
        .unwrap();
    let r = c.get(format!("https://{name}:{port}/")).send().await;
    let r = r.map_err(|e| format!("{e:?}"))?;
    Ok((r.status().as_u16(), r.text().await.unwrap()))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_when_somebody_comes() {
    let (http, https) = (free_port(), free_port());
    let ca = Ca::start(http).await;
    let (ask, asked, doorman) = doorman().await;
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    std::fs::write(d.join("root.pem"), &ca.root).unwrap();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {0}/data\n\thttp_port {http}\n\thttps_port {https}\n\tacme_ca {1}/directory\n\tacme_ca_root {0}/root.pem\n\tacme_eab {{\n\t\tkey_id me-7\n\t\tmac_key c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0\n\t}}\n\ton_demand_tls {{\n\t\task http://127.0.0.1:{ask}/may\n\t}}\n}}\nhttps:// {{\n\ttls {{\n\t\ton_demand\n\t}}\n\trespond {{host}}\n}}\n",
        d.display(),
        ca.url
    );
    std::fs::write(d.join("Nginrfile"), src).unwrap();
    let n = start(d, https).await;

    // many at once are one order
    let all = (0..8).map(|_| get(&ca, "good.shop.example", https));
    for r in futures_util::future::join_all(all).await {
        let log = std::fs::read_to_string(d.join("log")).unwrap();
        assert_eq!(r.expect(&log), (200, "good.shop.example".into()));
    }
    assert_eq!(ca.names(), ["good.shop.example"]);
    assert_eq!(asked.load(SeqCst), 1);
    let eab = ca.eab.lock().unwrap().clone().expect("no account binding");
    let head = B64.decode(eab["protected"].as_str().unwrap()).unwrap();
    assert!(String::from_utf8(head).unwrap().contains("me-7"));

    // no order without a yes, and it is not asked again right away
    for _ in 0..3 {
        assert!(get(&ca, "bad.shop.example", https).await.is_err());
    }
    assert_eq!(asked.load(SeqCst), 2);
    // nor for what no CA would sign, which nobody has to be asked about
    assert!(get(&ca, "good", https).await.is_err());
    assert_eq!((asked.load(SeqCst), ca.names().len()), (2, 1));

    // whoever says no name does not learn of a customer
    let mut roots = rustls::RootCertStore::empty();
    use rustls::pki_types::pem::PemObject;
    roots
        .add(rustls::pki_types::CertificateDer::from_pem_slice(ca.root.as_bytes()).unwrap())
        .unwrap();
    let c = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let s = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
    let ip = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let e = tokio_rustls::TlsConnector::from(Arc::new(c))
        .connect(ip, s)
        .await;
    let e = e.unwrap_err().to_string();
    assert!(!e.contains("good.shop"), "{e}");

    // over http it leads to https
    let c = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = c.get(format!("http://127.0.0.1:{http}/a?b"));
    let r = r.header("host", "good.shop.example").send().await.unwrap();
    assert_eq!(r.status(), 308);
    let to = format!("https://good.shop.example:{https}/a?b");
    assert_eq!(r.headers()["location"].to_str().unwrap(), to);

    // after a restart it is there, even if nobody can be asked
    drop(n);
    doorman.abort();
    let _ = doorman.await;
    let _n = start(d, https).await;
    let r = get(&ca, "good.shop.example", https).await.unwrap();
    assert_eq!(r.0, 200);
    assert!(get(&ca, "good.other.example", https).await.is_err());
    assert_eq!(ca.names().len(), 1);
}

#[test]
fn what_is_refused() {
    let load = |s: &str| {
        nginr::config::build::load_str(s, "t")
            .map(drop)
            .unwrap_err()
    };
    let tls = |s: &str| {
        format!("{{\n\ton_demand_tls {{\n\t\task http://a/\n\t}}\n}}\nhttps:// {{\n\ttls {s}\n}}\n")
    };
    for (src, want) in [
        (
            "https:// {\n\ttls {\n\t\ton_demand\n\t}\n}\n".to_string(),
            "on_demand_tls",
        ),
        (tls("internal {\n\t\ton_demand\n\t}"), "public CA"),
        (tls("a.pem b.pem {\n\t\ton_demand\n\t}"), "public CA"),
        (tls("{\n\t\ton_demand yes\n\t}"), "on_demand"),
        (
            "{\n\ton_demand_tls {\n\t\task nobody\n\t}\n}\n".into(),
            "URL",
        ),
        (
            "{\n\ton_demand_tls {\n\t\tburst 5\n\t}\n}\n".into(),
            "burst",
        ),
        ("{\n\tacme_eab {\n\t\tkey_id a\n\t}\n}\n".into(), "mac_key"),
    ] {
        let e = load(&src);
        assert!(e.contains(want), "{src}\n{e}");
    }
}
