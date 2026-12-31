//! `mail/` sites: logins of IMAP, POP3 and SMTP, and who gets the connection after it.

use base64::Engine;
use base64::prelude::BASE64_STANDARD as B64;
use nginr::server::Server;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

mod common;
use common::free_port;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
type Boxed = Box<dyn Io>;

struct Up(Arc<Server>, #[allow(dead_code)] tempfile::TempDir);

impl Drop for Up {
    fn drop(&mut self) {
        self.0.trigger_shutdown();
    }
}

async fn start(src: &str) -> Up {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n}}\n{src}",
        dir.path().display()
    );
    let rt = nginr::config::build::load_str(&src, "test").unwrap();
    let s = Server::new(rt, None);
    s.start().await.unwrap();
    Up(s, dir)
}

/// Lines in and out.
struct Talk(BufReader<Boxed>);

impl Talk {
    async fn say(&mut self, s: &str) {
        self.0.write_all(s.as_bytes()).await.unwrap();
        self.0.flush().await.unwrap();
    }
    /// The next line, or nothing if the other side has closed.
    async fn hear(&mut self) -> String {
        let mut l = String::new();
        let r = tokio::time::timeout(Duration::from_secs(15), self.0.read_line(&mut l));
        let _ = r.await.expect("an answer");
        l.trim_end().to_string()
    }
    async fn ask(&mut self, s: &str) -> String {
        self.say(&format!("{s}\r\n")).await;
        self.hear().await
    }
    async fn encrypt(self) -> Talk {
        Talk(BufReader::new(tls(self.0.into_inner()).await))
    }
}

async fn tls(io: Boxed) -> Boxed {
    #[derive(Debug)]
    struct Any;
    use rustls::client::danger::*;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    impl ServerCertVerifier for Any {
        fn verify_server_cert(
            &self,
            cert: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            // also for clients that say no name
            assert_eq!(nginr::tls::names_in(cert).unwrap(), ["mail.test"]);
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut c = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Any))
        .with_no_client_auth();
    c.enable_sni = false;
    let name = ServerName::try_from("mail.test").unwrap();
    let c = tokio_rustls::TlsConnector::from(Arc::new(c));
    Box::new(c.connect(name, io).await.unwrap())
}

async fn plain_from(host: &str, port: u16) -> Talk {
    let s = TcpStream::connect((host, port)).await.unwrap();
    Talk(BufReader::new(Box::new(s)))
}

async fn plain(port: u16) -> Talk {
    plain_from("127.0.0.1", port).await
}

async fn secure_from(host: &str, port: u16) -> Talk {
    plain_from(host, port).await.encrypt().await
}

async fn secure(port: u16) -> Talk {
    secure_from("127.0.0.1", port).await
}

/// A mail server that lets in whoever has the password `pass word"`, and then says its name
/// and repeats what it hears.
async fn server(name: &'static str, proto: &'static str) -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let n = seen.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            n.fetch_add(1, SeqCst);
            tokio::spawn(async move {
                let mut t = Talk(BufReader::new(Box::new(s)));
                let ok = match proto {
                    "imap" => imap(&mut t).await,
                    "pop3" => pop3(&mut t).await,
                    _ => smtp(&mut t).await,
                };
                if !ok {
                    return;
                }
                loop {
                    let l = t.hear().await;
                    if l.is_empty() {
                        return;
                    }
                    t.say(&format!("{name} {l}\r\n")).await;
                }
            });
        }
    });
    (port, seen)
}

const PASS: &str = "pass word\"";

async fn imap(t: &mut Talk) -> bool {
    t.say("* OK hi\r\n").await;
    let l = t.hear().await;
    let tag = l.split(' ').next().unwrap().to_string();
    assert!(l.ends_with("LOGIN {8}"), "{l}");
    let user = t.ask("+ go").await;
    assert_eq!(user, "me@a.org {10}");
    let pass = t.ask("+ go").await;
    if pass != PASS {
        t.say(&format!("{tag} NO no\r\n")).await;
        return false;
    }
    t.say(&format!(
        "* CAPABILITY IMAP4rev1 IDLE\r\n{tag} OK [X] in\r\n"
    ))
    .await;
    true
}

async fn pop3(t: &mut Talk) -> bool {
    t.say("+OK hi\r\n").await;
    assert_eq!(t.hear().await, "USER me@a.org");
    let pass = t.ask("+OK").await;
    let ok = pass == format!("PASS {PASS}");
    t.say(if ok { "+OK 3 mails\r\n" } else { "-ERR no\r\n" })
        .await;
    ok
}

async fn smtp(t: &mut Talk) -> bool {
    t.say("220-hi\r\n220 there\r\n").await;
    assert_eq!(t.hear().await, "EHLO mail.test");
    let l = t.ask("250-x\r\n250-SIZE 1\r\n250 AUTH LOGIN PLAIN").await;
    let all = B64.decode(l.strip_prefix("AUTH PLAIN ").unwrap()).unwrap();
    let ok = all == format!("\0me@a.org\0{PASS}").as_bytes();
    t.say(if ok { "235 in\r\n" } else { "535 no\r\n" }).await;
    ok
}

#[tokio::test(flavor = "multi_thread")]
async fn imap_logs_in() {
    let (a, seen) = server("a", "imap").await;
    let (p, q) = (free_port(), free_port());
    let _s = start(&format!(
        "mail/mail.test {{\n\timap 127.0.0.1:{a}\n\tlisten imaps:{p} imap:{q}\n}}"
    ))
    .await;
    // every way to write it
    let sasl = B64.encode(format!("\0me@a.org\0{PASS}"));
    let ways = [
        "1 LOGIN me@a.org \"pass word\\\"\"\r\n".to_string(),
        format!("1 login {{8+}}\r\nme@a.org {{10+}}\r\n{PASS}\r\n"),
        format!("1 AUTHENTICATE PLAIN {sasl}\r\n"),
        format!("1 AUTHENTICATE PLAIN\r\n{sasl}\r\n"),
        format!(
            "1 AUTHENTICATE LOGIN\r\n{}\r\n{}\r\n",
            B64.encode("me@a.org"),
            B64.encode(PASS)
        ),
    ];
    for w in &ways {
        let mut c = secure(p).await;
        assert!(c.hear().await.contains("AUTH=PLAIN"));
        // what comes right behind the login is for the server
        c.say(&format!("{w}2 SELECT x\r\n")).await;
        let mut l = c.hear().await;
        while l.starts_with('+') {
            l = c.hear().await;
        }
        assert_eq!(l, "* CAPABILITY IMAP4rev1 IDLE", "{w}");
        assert_eq!(c.hear().await, "1 OK [X] in");
        assert_eq!(c.hear().await, "a 2 SELECT x");
        assert_eq!(c.ask("3 IDLE").await, "a 3 IDLE");
    }
    // one step at a time, with STARTTLS
    let mut c = plain(q).await;
    assert!(c.hear().await.contains("STARTTLS LOGINDISABLED"));
    let no = c.ask("1 LOGIN me@a.org x").await;
    assert!(no.starts_with("1 NO [PRIVACYREQUIRED]"), "{no}");
    assert!(c.ask("2 STARTTLS").await.starts_with("2 OK"));
    let mut c = c.encrypt().await;
    assert_eq!(c.ask("3 NOOP").await, "3 OK Done");
    assert!(c.ask("4 SELECT x").await.starts_with("4 BAD"));
    assert!(c.ask("5 LOGIN {8}").await.starts_with('+'));
    assert!(c.ask("me@a.org {10}").await.starts_with('+'));
    assert!(c.ask(PASS).await.starts_with("* CAPABILITY"));
    assert_eq!(seen.load(SeqCst), ways.len() + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn pop3_and_smtp_log_in() {
    let ((a, _), (b, _)) = (server("a", "pop3").await, server("b", "smtp").await);
    let ports = [free_port(), free_port(), free_port()];
    let [p, q, r] = ports;
    let _s = start(&format!(
        "mail/mail.test {{\n\tpop3 127.0.0.1:{a}\n\tsmtp 127.0.0.1:{b}\n\tlisten pop3s:{p} smtps:{q} smtp:{r}\n}}"
    ))
    .await;
    let mut c = secure(p).await;
    assert!(c.hear().await.starts_with("+OK"));
    assert_eq!(c.ask("USER me@a.org").await, "+OK");
    assert_eq!(c.ask(&format!("PASS {PASS}")).await, "+OK 3 mails");
    assert_eq!(c.ask("STAT").await, "a STAT");

    let sasl = B64.encode(format!("\0me@a.org\0{PASS}"));
    let mut c = secure(q).await;
    assert_eq!(c.hear().await, "220 mail.test ESMTP");
    assert!(c.ask("MAIL FROM:<me@a.org>").await.starts_with("530"));
    assert!(
        c.ask(&format!("AUTH PLAIN {sasl}"))
            .await
            .starts_with("235")
    );
    assert_eq!(
        c.ask("MAIL FROM:<me@a.org>").await,
        "b MAIL FROM:<me@a.org>"
    );

    let mut c = plain(r).await;
    c.hear().await;
    c.say("EHLO me\r\n").await;
    let can = [c.hear().await, c.hear().await, c.hear().await];
    assert_eq!(can[2], "250 STARTTLS");
    assert!(
        c.ask(&format!("AUTH PLAIN {sasl}"))
            .await
            .starts_with("530")
    );
    assert!(c.ask("STARTTLS").await.starts_with("220"));
    let mut c = c.encrypt().await;
    assert_eq!(c.ask("AUTH LOGIN").await, "334 VXNlcm5hbWU6");
    assert_eq!(c.ask(&B64.encode("me@a.org")).await, "334 UGFzc3dvcmQ6");
    assert!(c.ask(&B64.encode(PASS)).await.starts_with("235"));
}

/// A command that somebody else has put behind STARTTLS must not count as encrypted.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_slips_in_before_the_encryption() {
    let ports = [free_port(), free_port(), free_port()];
    let [p, q, r] = ports;
    let _s = start(&format!(
        "mail/mail.test {{\n\tproxy 127.0.0.1\n\tlisten imap:{p} pop3:{q} smtp:{r}\n}}"
    ))
    .await;
    for (port, say) in [
        (p, "1 STARTTLS\r\n2 NOOP\r\n"),
        (q, "STLS\r\nNOOP\r\n"),
        (r, "STARTTLS\r\nNOOP\r\n"),
    ] {
        let mut c = plain(port).await;
        c.hear().await;
        c.say(say).await;
        assert_eq!(c.hear().await, "", "{say}");
    }
}

/// From `::1`, since a ban holds for all tests that run at the same time.
#[tokio::test(flavor = "multi_thread")]
async fn wrong_logins_and_broken_servers() {
    let (a, _) = server("a", "smtp").await;
    let (p, q) = (free_port(), free_port());
    let dead = free_port();
    let _s = start(&format!(
        "mail/mail.test {{\n\tsmtp 127.0.0.1:{a}\n\timap 127.0.0.1:{dead}\n\tlisten smtps:{p} imaps:{q}\n\tban 4 in 1m for 1m\n}}"
    ))
    .await;
    let wrong = format!("AUTH PLAIN {}", B64.encode("\0me@a.org\0nope"));
    // the server being away is nobody's fault, and does not count for a ban
    for _ in 0..3 {
        let mut c = secure_from("::1", q).await;
        c.hear().await;
        let l = c.ask("1 LOGIN me@a.org x").await;
        assert!(l.starts_with("1 NO [UNAVAILABLE]"), "{l}");
    }
    let mut c = secure_from("::1", p).await;
    c.hear().await;
    for _ in 0..3 {
        assert!(c.ask(&wrong).await.starts_with("535"));
    }
    assert!(c.hear().await.starts_with("421"));
    assert_eq!(c.hear().await, "");
    let mut c = secure_from("::1", p).await;
    c.hear().await;
    assert!(c.ask(&wrong).await.starts_with("535"));
    // the fourth one was the last
    let mut c = plain_from("::1", p).await;
    assert_eq!(c.hear().await, "");
    let me: std::net::IpAddr = "::1".parse().unwrap();
    let banned = nginr::http::handlers::ban::list();
    assert!(banned.iter().any(|(ip, _)| *ip == me), "{banned:?}");
    nginr::http::handlers::ban::lift(Some(me));
    assert!(secure_from("::1", p).await.hear().await.starts_with("220"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_decides() {
    let ((a, _), (b, _)) = (server("a", "smtp").await, server("b", "smtp").await);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut t = Talk(BufReader::new(Box::new(s)));
                loop {
                    let mut head = String::new();
                    loop {
                        match t.hear().await.as_str() {
                            "" => break,
                            l => head.push_str(&format!("{}\n", l.to_ascii_lowercase())),
                        }
                    }
                    if head.is_empty() {
                        return;
                    }
                    for h in ["auth-protocol: smtp", "client-ip: 127.0.0.1", "x-key: 1"] {
                        assert!(head.contains(h), "{head}");
                    }
                    let more = if head.contains("auth-user: alias%20x\n") {
                        // another name and password at the server
                        format!(
                            "Auth-Status: OK\r\nAuth-Server: 127.0.0.1\r\nAuth-Port: {b}\r\nAuth-User: me@a.org\r\nAuth-Pass: {PASS}"
                        )
                    } else if head.contains("auth-pass: pass%20word") {
                        "Auth-Status: OK".to_string()
                    } else {
                        "Auth-Status: Invalid login\r\nAuth-Wait: 1".to_string()
                    };
                    t.say(&format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{more}\r\n\r\n"
                    ))
                    .await;
                }
            });
        }
    });
    let p = free_port();
    let _s = start(&format!(
        "mail/mail.test {{\n\tauth http://127.0.0.1:{web}/auth {{\n\t\theader X-Key 1\n\t}}\n\tsmtp 127.0.0.1:{a}\n\tlisten smtps:{p}\n}}"
    ))
    .await;
    for (user, pass, name) in [("me@a.org", PASS, "a"), ("alias x", "other", "b")] {
        let mut c = secure(p).await;
        c.hear().await;
        let all = B64.encode(format!("\0{user}\0{pass}"));
        assert!(c.ask(&format!("AUTH PLAIN {all}")).await.starts_with("235"));
        assert_eq!(c.ask("NOOP").await, format!("{name} NOOP"));
    }
    let mut c = secure(p).await;
    c.hear().await;
    let all = B64.encode("\0me@a.org\0nope");
    assert!(c.ask(&format!("AUTH PLAIN {all}")).await.starts_with("535"));
}

/// To a server over TLS, whose certificate has to be good, and with the address of the client.
#[tokio::test(flavor = "multi_thread")]
async fn tls_to_the_server() {
    let ck = rcgen::generate_simple_self_signed(["mail.inside".to_string()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, ck.cert.pem()).unwrap();
    nginr::init_crypto();
    let key = nginr::tls::certified_key_from_pem(
        ck.cert.pem().as_bytes(),
        ck.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let own = nginr::tls::plain_config(Some(key));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let own = tokio_rustls::TlsAcceptor::from(own.clone());
            tokio::spawn(async move {
                let mut t = Talk(BufReader::new(Box::new(s)));
                assert!(t.hear().await.starts_with("PROXY TCP4 127.0.0.1 "));
                t.say("220 hi\r\n").await;
                t.hear().await;
                assert_eq!(t.ask("250 STARTTLS").await, "STARTTLS");
                t.say("220 go\r\n").await;
                let Ok(s) = own.accept(t.0.into_inner()).await else {
                    return;
                };
                let mut t = Talk(BufReader::new(Box::new(s)));
                t.hear().await;
                assert!(t.ask("250 AUTH PLAIN").await.starts_with("AUTH PLAIN"));
                t.say("235 in\r\n").await;
                let l = t.hear().await;
                t.say(&format!("tls {l}\r\n")).await;
            });
        }
    });
    let (p, q) = (free_port(), free_port());
    let site = |name: &str, port: u16, more: &str| {
        format!(
            "mail/{name} {{\n\tsmtp starttls://127.0.0.1:{a} {{\n\t\tproxy_protocol v1\n{more}\t}}\n\tlisten smtps:{port}\n\ttls internal\n}}\n"
        )
    };
    let trust = format!(
        "\t\ttls_trust_pool file {}\n\t\ttls_server_name mail.inside\n",
        ca.display()
    );
    let _s = start(&format!(
        "{}{}",
        site("mail.test", p, &trust),
        // the public authorities do not know it
        site("mail.test", q, "")
    ))
    .await;
    let all = B64.encode("\0me\0x");
    let mut c = secure(p).await;
    c.hear().await;
    assert!(c.ask(&format!("AUTH PLAIN {all}")).await.starts_with("235"));
    assert_eq!(c.ask("NOOP").await, "tls NOOP");
    let mut c = secure(q).await;
    c.hear().await;
    assert!(c.ask(&format!("AUTH PLAIN {all}")).await.starts_with("454"));
}

#[test]
fn what_a_config_can_not_say() {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap();
    let load = |global: &str, s: &str| {
        let src = format!("{{\n\tstorage {}\n{global}\n}}\n{s}", dir.path().display());
        nginr::config::build::load_str(&src, "test").map(|r| (r.listeners.len(), r.certs.acme))
    };
    let (ports, certs) =
        load("", "mail/mail.a.com mail/imap.a.com {\n\tproxy 10.0.0.5\n}").unwrap();
    // and port 80, for the certificate
    assert_eq!((ports, certs.len()), (4, 2));
    for (global, bad) in [
        ("", "mail/ {\n\tproxy a\n}"),
        ("", "mail/a.com:993 {\n\tproxy a\n}"),
        ("", "mail/*.a.com {\n\tproxy a\n}"),
        ("", "mail/a.com b.com {\n\tproxy a\n}"),
        ("", "mail/a.com {\n\tproxy a\n\ttls off\n}"),
        ("auto_https off", "mail/a.com {\n\tproxy a\n}"),
        ("", "mail/a.com {\n\timap tunnel/home/imap\n}"),
        ("", "mail/a.com {\n\tproxy a\n}\nmail/b.com {\n\tproxy b\n}"),
        ("", "mail/a.com {\n\tproxy a\n}\ntcp/:993 {\n\tproxy b:1\n}"),
        (
            "",
            "mail/a.com {\n\tproxy a\n}\nhttps://b.com:993 {\n\trespond ok\n}",
        ),
    ] {
        assert!(load(global, bad).is_err(), "{bad}");
    }
}
