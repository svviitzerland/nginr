//! Certificates of clients, of apps behind nginr, and of nginr itself.

use nginr::server::Server;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod common;
use common::free_port;

/// Sends a request down the full pipeline.
const FULL: &str = "\theader X-Uri {http.request.uri}\n";

struct Authority(rcgen::Certificate, rcgen::KeyPair);

/// A certificate and its key as PEM.
type Pair = (String, String);

impl Authority {
    fn new(dir: &Path, name: &str) -> Authority {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name
            .push(rcgen::DnType::CommonName, format!("Authority {name}"));
        let cert = p.self_signed(&key).unwrap();
        std::fs::write(dir.join(format!("{name}.pem")), cert.pem()).unwrap();
        let mut again = rcgen::CertificateParams::new(vec![]).unwrap();
        again.is_ca = p.is_ca;
        again.distinguished_name = p.distinguished_name;
        Authority(cert, key)
    }

    fn sign(&self, name: &str, hosts: &[&str], days: i64) -> Pair {
        let key = rcgen::KeyPair::generate().unwrap();
        let hosts: Vec<String> = hosts.iter().map(|h| h.to_string()).collect();
        let mut p = rcgen::CertificateParams::new(hosts).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name
            .push(rcgen::DnType::OrganizationName, "Shop, Inc");
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        let now = std::time::SystemTime::now();
        let day = Duration::from_secs(86_400);
        p.not_before = (now - day * 10).into();
        p.not_after = match days < 0 {
            true => now - day * days.unsigned_abs() as u32,
            false => now + day * days as u32,
        }
        .into();
        p.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let issuer = rcgen::Issuer::from_ca_cert_der(self.0.der(), &self.1).unwrap();
        let cert = p.signed_by(&key, &issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }
}

fn write(dir: &Path, name: &str, p: &Pair) -> String {
    let (c, k) = (
        dir.join(format!("{name}.crt")),
        dir.join(format!("{name}.key")),
    );
    std::fs::write(&c, &p.0).unwrap();
    std::fs::write(&k, &p.1).unwrap();
    format!("{} {}", c.display(), k.display())
}

fn load(global: &str, src: &str) -> Result<nginr::config::build::Runtime, String> {
    nginr::init_crypto();
    nginr::config::build::load_str(&config(global, src), "test")
}

fn config(global: &str, src: &str) -> String {
    let dir = tempfile::tempdir().unwrap().keep();
    format!(
        "{{\n\tadmin off\n\tstorage {}\n\thttp_port {}\n{global}\n}}\n{src}",
        dir.display(),
        free_port()
    )
}

/// Ends with the test.
struct Up(Arc<Server>);

impl Drop for Up {
    fn drop(&mut self) {
        self.0.trigger_shutdown();
    }
}

async fn start(global: &str, src: &str) -> Up {
    let s = Server::new(
        load(global, src).unwrap_or_else(|e| panic!("{e}\n{src}")),
        None,
    );
    s.start().await.unwrap();
    Up(s)
}

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

/// A connection for `name`, with a certificate or without one.
async fn connect(port: u16, name: &str, id: Option<&Pair>) -> std::io::Result<Tls> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    let mut cfg =
        nginr::proxy::transport::tls_client_config(&nginr::proxy::transport::TransportCfg {
            insecure: true,
            ..Default::default()
        })
        .unwrap();
    if let Some((cert, key)) = id {
        let certs = CertificateDer::pem_slice_iter(cert.as_bytes()).map(Result::unwrap);
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
        let p = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
        let ck = rustls::sign::CertifiedKey::new(certs.collect(), key);
        drop(p);
        // shows it whatever the server asks for
        cfg.client_auth_cert_resolver = Arc::new(rustls::sign::SingleCertAndKey::from(ck));
    }
    let s = TcpStream::connect(("127.0.0.1", port)).await?;
    let name = ServerName::try_from(name.to_string()).unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, s)
        .await
}

/// One request on an open connection. Status 0: there was no answer.
async fn ask(s: &mut Tls, host: &str, more: &str) -> (u16, String) {
    let r = format!("GET /x HTTP/1.1\r\nHost: {host}\r\n{more}\r\n");
    let mut got = Vec::new();
    if s.write_all(r.as_bytes()).await.is_ok() {
        loop {
            let text = String::from_utf8_lossy(&got).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let head = head.to_lowercase();
                let len = head.split("content-length: ").nth(1);
                let len: usize = len.unwrap().lines().next().unwrap().parse().unwrap();
                if body.len() >= len {
                    return (head[9..12].parse().unwrap(), text);
                }
            }
            let read = tokio::time::timeout(Duration::from_secs(5), s.read_buf(&mut got));
            match read.await.expect("an answer in time") {
                Ok(n) if n > 0 => {}
                _ => break,
            }
        }
    }
    (0, String::new())
}

async fn visit(port: u16, name: &str, host: &str, id: Option<&Pair>) -> (u16, String) {
    match connect(port, name, id).await {
        Ok(mut s) => ask(&mut s, host, "X-Who: forged\r\n").await,
        Err(_) => (0, String::new()),
    }
}

/// An app that answers with the head of the request.
async fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = Vec::new();
                while let Ok(n) = s.read_buf(&mut b).await {
                    if n == 0 {
                        return;
                    }
                    if b.ends_with(b"\r\n\r\n") {
                        let r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", b.len());
                        let _ = s.write_all(r.as_bytes()).await;
                        let _ = s.write_all(&b).await;
                        b.clear();
                    }
                }
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn only_clients_with_the_right_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().display();
    let (ours, theirs) = (
        Authority::new(dir.path(), "ours"),
        Authority::new(dir.path(), "theirs"),
    );
    let ann = ours.sign("ann", &[], 5);
    let old = ours.sign("old", &[], -2);
    let eve = theirs.sign("ann", &[], 5);
    let app = echo().await;
    for (i, lane) in ["", FULL].into_iter().enumerate() {
        let port = free_port();
        let auth = |ca: &str, mode: &str| {
            format!(
                "\ttls internal {{\n\t\tclient_auth {{\n{mode}\t\t\ttrust_pool file {d}/{ca}.pem\n\t\t}}\n\t}}\n"
            )
        };
        let to = format!(
            "{lane}\treverse_proxy 127.0.0.1:{app} {{\n\t\theader_up X-Who {{tls_client_subject}}\n\t}}\n"
        );
        let n = |s: &str| format!("{s}{i}.mtls.test");
        let (open, safe, other, maybe) = (n("open"), n("safe"), n("other"), n("maybe"));
        let src = format!(
            "https://{open}:{port} {{\n\ttls internal\n{lane}\trespond open\n}}\n\
             https://{safe}:{port} {{\n{}{to}}}\n\
             https://{other}:{port} {{\n{}{lane}\trespond other\n}}\n\
             https://{maybe}:{port} {{\n{}{to}}}\n",
            auth("ours", ""),
            auth("theirs", "\t\t\tmode require_and_verify\n"),
            auth("ours", "\t\t\tmode verify_if_given\n"),
        );
        let s = start("", &src).await;
        // a site without rules asks nobody
        assert_eq!(visit(port, &open, &open, None).await.0, 200);
        let (code, r) = visit(port, &safe, &safe, Some(&ann)).await;
        assert_eq!(code, 200);
        assert!(
            r.contains("x-who: CN=ann,O=Shop\\, Inc\r\n")
                || r.contains("X-Who: CN=ann,O=Shop\\, Inc\r\n"),
            "{r}"
        );
        assert!(!r.contains("forged"), "{r}");
        for id in [None, Some(&old), Some(&eve)] {
            assert_eq!(visit(port, &safe, &safe, id).await.0, 0);
        }
        assert_eq!(visit(port, &other, &other, Some(&eve)).await.0, 200);
        // to say one name in the handshake and another one in the request opens nothing
        for (name, id) in [
            (&open, None),
            (&open, Some(&ann)),
            (&other, Some(&eve)),
            (&maybe, None),
        ] {
            assert_eq!(visit(port, name, &safe, id).await.0, 421, "{name}");
        }
        assert_eq!(visit(port, "nobody.test", &safe, Some(&ann)).await.0, 421);
        assert_eq!(visit(port, &safe, &open, Some(&ann)).await.0, 200);
        // the same with another case and a dot at the end
        assert_eq!(
            visit(port, &open, &format!("{}.", safe.to_uppercase()), None)
                .await
                .0,
            421
        );
        // here a certificate is welcome, but not a wrong one
        let (code, r) = visit(port, &maybe, &maybe, None).await;
        assert!(code == 200 && !r.contains("forged"), "{r}");
        assert!(
            visit(port, &maybe, &maybe, Some(&ann))
                .await
                .1
                .contains("CN=ann")
        );
        assert_eq!(visit(port, &maybe, &maybe, Some(&eve)).await.0, 0);

        // over HTTP/2 too, where one connection serves many names
        let client = |id: Option<&Pair>| {
            let b = reqwest::Client::builder()
                .no_proxy()
                .danger_accept_invalid_certs(true)
                .resolve(&safe, ([127, 0, 0, 1], port).into())
                .resolve(&open, ([127, 0, 0, 1], port).into());
            let b = match id {
                Some((c, k)) => {
                    b.identity(reqwest::Identity::from_pem(format!("{c}{k}").as_bytes()).unwrap())
                }
                None => b,
            };
            b.build().unwrap()
        };
        let url = format!("https://{safe}:{port}/");
        let r = client(Some(&ann)).get(&url).send().await.unwrap();
        assert_eq!(
            (r.status().as_u16(), r.version()),
            (200, http::Version::HTTP_2)
        );
        assert!(r.text().await.unwrap().contains("CN=ann"));
        assert!(client(None).get(&url).send().await.is_err());
        let r = client(None).get(format!("https://{open}:{port}/"));
        let r = r.header("host", format!("{safe}:{port}")).send().await;
        assert!(r.is_err() || r.is_ok_and(|r| r.status().as_u16() >= 400));

        // other rules count at once, on connections that are open too
        let mut held = connect(port, &safe, Some(&ann)).await.unwrap();
        assert_eq!(ask(&mut held, &safe, "").await.0, 200);
        let changed = src.replacen("ours.pem", "theirs.pem", 1);
        s.0.load(&config("", &changed), "test").await.unwrap();
        assert_eq!(ask(&mut held, &safe, "").await.0, 421);
        assert_eq!(visit(port, &safe, &safe, Some(&ann)).await.0, 0);
        assert_eq!(visit(port, &safe, &safe, Some(&eve)).await.0, 200);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_known_about_a_client() {
    let dir = tempfile::tempdir().unwrap();
    let ours = Authority::new(dir.path(), "ours");
    let ann = ours.sign("ann\r\nX-Admin: 1 é", &[], 5);
    let port = free_port();
    let _s = start(
        "",
        &format!(
            "https://known.mtls.test:{port} {{\n\ttls internal {{\n\t\tclient_auth {{\n\t\t\ttrusted_ca_cert_file {}/ours.pem\n\t\t}}\n\t}}\n\trespond \"{{tls.client.subject}}|{{http.request.tls.client.issuer}}|{{tls.client.serial}}|{{tls.client.fingerprint}}|{{tls.client.certificate_der_base64}}\"\n}}\n",
            dir.path().display()
        ),
    )
    .await;
    let n = "known.mtls.test";
    let (_, r) = visit(port, n, n, Some(&ann)).await;
    let body = r.split_once("\r\n\r\n").unwrap().1;
    let v: Vec<&str> = body.split('|').collect();
    assert_eq!(v[0], "CN=ann\\0D\\0AX-Admin: 1 \\C3\\A9,O=Shop\\, Inc");
    assert_eq!(v[1], "CN=Authority ours");
    assert!(v[2].parse::<num::Big>().is_ok(), "{r}");
    assert!(v[3].len() == 64 && v[3].bytes().all(|b| b.is_ascii_hexdigit()));
    let pem: String = ann.0.lines().filter(|l| !l.starts_with('-')).collect();
    assert_eq!(v[4], pem);
}

mod num {
    /// Larger than any number type here.
    pub struct Big;
    impl std::str::FromStr for Big {
        type Err = ();
        fn from_str(s: &str) -> Result<Big, ()> {
            match !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                true => Ok(Big),
                false => Err(()),
            }
        }
    }
}

#[test]
fn rules_that_would_let_people_in_do_not_load() {
    let dir = tempfile::tempdir().unwrap();
    Authority::new(dir.path(), "ours");
    let ca = format!("trust_pool file {}/ours.pem", dir.path().display());
    let site = |address: &str, auth: &str| {
        format!(
            "{address} {{\n\ttls internal {{\n\t\tclient_auth {{\n{auth}\n\t\t}}\n\t}}\n\trespond ok\n}}\n"
        )
    };
    assert!(load("", &site("a.test", &ca)).is_ok());
    for (address, auth) in [
        ("a.test", ""),
        ("a.test", "mode require_and_verify"),
        ("a.test", "trust_pool file /none.pem"),
        ("a.test", "trust_pool file"),
        ("a.test", "trust_pool http https://a.test"),
        ("a.test", &format!("mode request\n{ca}")),
        ("a.test", &format!("mode require\n{ca}")),
        ("a.test", &format!("leaf x\n{ca}")),
        // the same site without any certificate next to it
        ("http://a.test, https://a.test", &ca),
        ("http://a.test", &ca),
    ] {
        assert!(load("", &site(address, auth)).is_err(), "{address} {auth}");
    }
}

/// An app that wants a certificate of nginr, and has one of an authority of its own.
#[tokio::test(flavor = "multi_thread")]
async fn an_app_with_an_authority_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().display();
    let (ours, _theirs) = (
        Authority::new(dir.path(), "ours"),
        Authority::new(dir.path(), "theirs"),
    );
    let app = write(dir.path(), "app", &ours.sign("app", &["app.internal"], 5));
    let me = write(dir.path(), "me", &ours.sign("nginr", &[], 5));
    let back = free_port();
    let _app = start(
        "",
        &format!("https://app.internal:{back} {{\n\ttls {app} {{\n\t\tclient_auth {{\n\t\t\ttrust_pool file {d}/ours.pem\n\t\t}}\n\t}}\n\trespond \"{{proto}} {{tls_client_subject}}\"\n}}\n"),
    )
    .await;
    for (options, fine) in [
        (
            format!(
                "tls_trust_pool file {d}/ours.pem\ntls_client_auth {me}\ntls_server_name app.internal"
            ),
            true,
        ),
        (
            format!(
                "tls_trusted_ca_certs {d}/ours.pem\ntls_client_auth {me}\ntls_server_name app.internal\nversions 1.1"
            ),
            true,
        ),
        // each of these alone is not enough
        (
            format!("tls_client_auth {me}\ntls_server_name app.internal"),
            false,
        ),
        (
            format!(
                "tls_trust_pool file {d}/theirs.pem\ntls_client_auth {me}\ntls_server_name app.internal"
            ),
            false,
        ),
        (
            format!("tls_trust_pool file {d}/ours.pem\ntls_client_auth {me}"),
            false,
        ),
        (
            format!("tls_trust_pool file {d}/ours.pem\ntls_server_name app.internal"),
            false,
        ),
    ] {
        let port = free_port();
        let _s = start(
            "",
            &format!("http://:{port} {{\n\treverse_proxy https://127.0.0.1:{back} {{\n\t\theader_up Host app.internal\n\t\ttransport http {{\n{options}\n\t\t}}\n\t}}\n}}\n"),
        )
        .await;
        for _ in 0..2 {
            let r = reqwest::Client::builder().no_proxy().build().unwrap();
            let r = r
                .get(format!("http://127.0.0.1:{port}/"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status() == 200, fine, "{options}: {}", r.status());
            if fine {
                let b = r.text().await.unwrap();
                assert!(b.contains("CN=nginr"), "{b}");
            }
        }
    }
    for bad in [
        "tls_client_auth /none /none".to_string(),
        format!("tls_client_auth {d}/app.crt {d}/me.key"),
        "tls_server_name \"a b\"".into(),
        "tls_trusted_ca_certs".into(),
    ] {
        let src = format!(
            "http://a.test {{\n\treverse_proxy https://a {{\n\t\ttransport http {{\n{bad}\n\t\t}}\n\t}}\n}}\n"
        );
        assert!(load("", &src).is_err(), "{bad}");
    }
}
