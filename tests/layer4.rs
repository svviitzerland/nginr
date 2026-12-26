//! `udp/` sites, and `tcp/` sites that choose by the name in the TLS hello.

use nginr::server::Server;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

mod common;
use common::free_port;

struct Up(Arc<Server>);

impl Drop for Up {
    fn drop(&mut self) {
        self.0.trigger_shutdown();
    }
}

fn config(src: &str) -> String {
    let dir = tempfile::tempdir().unwrap().keep();
    format!("{{\n\tadmin off\n\tstorage {}\n}}\n{src}", dir.display())
}

async fn start(src: &str) -> Up {
    nginr::init_crypto();
    let rt = nginr::config::build::load_str(&config(src), "test").unwrap();
    let s = Server::new(rt, None);
    s.start().await.unwrap();
    Up(s)
}

/// Answers each packet with its name, who asked, and the packet.
async fn app(name: &'static str) -> (u16, Arc<AtomicUsize>) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = s.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    tokio::spawn(async move {
        let mut b = vec![0; 65536];
        while let Ok((n, from)) = s.recv_from(&mut b).await {
            count.fetch_add(1, SeqCst);
            let head = format!("{name} {} ", from.port());
            let all = [head.as_bytes(), &b[..n]].concat();
            let _ = s.send_to(&all, from).await;
        }
    });
    (port, seen)
}

async fn client(to: impl Into<SocketAddr>) -> UdpSocket {
    let to = to.into();
    let any = if to.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let c = UdpSocket::bind(any).await.unwrap();
    c.connect(to).await.unwrap();
    c
}

async fn answer(c: &UdpSocket) -> Option<Vec<u8>> {
    let mut b = vec![0; 65536];
    let n = timeout(Duration::from_millis(1500), c.recv(&mut b)).await;
    let n = n.ok()?.ok()?;
    b.truncate(n);
    Some(b)
}

async fn ask(c: &UdpSocket, what: &[u8]) -> Option<String> {
    c.send(what).await.unwrap();
    Some(String::from_utf8_lossy(&answer(c).await?).into_owned())
}

fn v4(p: u16) -> SocketAddr {
    ([127, 0, 0, 1], p).into()
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_there_and_back() {
    let (a, _) = app("a").await;
    let p = free_port();
    let _s = start(&format!("udp/:{p} {{\n\tproxy 127.0.0.1:{a}\n}}\n")).await;
    // the answer comes from the address that was asked, or a connected socket drops it
    for to in [v4(p), SocketAddr::new("::1".parse().unwrap(), p)] {
        let c = client(to).await;
        let first = ask(&c, b"one").await.unwrap();
        assert!(
            first.starts_with("a ") && first.ends_with(" one"),
            "{first}"
        );
        // the same client keeps its place at the app
        let head = first.strip_suffix("one").unwrap();
        assert_eq!(ask(&c, b"two").await.unwrap(), format!("{head}two"));
        assert_eq!(ask(&c, b"").await.unwrap(), head);
        let other = client(to).await;
        assert!(!ask(&other, b"x").await.unwrap().starts_with(head));
    }
    // larger than a packet on the way may be. A Mac sends 9 KB at once at most
    let c = client(v4(p)).await;
    for n in [1500, 4096, 9000] {
        let all = vec![b'x'; n];
        c.send(&all).await.unwrap();
        assert!(
            answer(&c).await.expect("a large one").ends_with(&all),
            "{n}"
        );
    }
    // many at once, none twice
    let all = (0..200).map(|i| async move {
        let c = client(v4(p)).await;
        let what = format!("n{i}");
        assert!(
            ask(&c, what.as_bytes())
                .await
                .unwrap()
                .ends_with(&format!(" {what}"))
        );
    });
    futures_util::future::join_all(all).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_goes_to_the_next_app() {
    let (b, _) = app("b").await;
    let dead = free_port();
    let p = free_port();
    let _s = start(&format!(
        "udp/127.0.0.1:{p} {{\n\tproxy 127.0.0.1:{dead} 127.0.0.1:{b} {{\n\t\tlb_policy first\n\t}}\n}}\n"
    ))
    .await;
    let c = client(v4(p)).await;
    // that nobody listens there shows with the first packet, and clients ask again
    let _ = ask(&c, b"1").await;
    assert!(ask(&c, b"2").await.unwrap().starts_with("b "));
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_limits() {
    let (a, seen) = app("a").await;
    let (p, q, r) = (free_port(), free_port(), free_port());
    let s = start(&format!(
        "udp/:{p} {{\n\tproxy 127.0.0.1:{a} {{\n\t\tidle_timeout 400ms\n\t\tmax_sessions 2\n\t}}\n}}\n\
         udp/:{q} {{\n\tproxy 127.0.0.1:{a}\n\tdeny all\n}}\n\
         udp/:{r} {{\n\tproxy 127.0.0.1:{a} {{\n\t\tresponses 1\n\t}}\n}}\n"
    ))
    .await;
    // nobody is let in
    assert!(ask(&client(v4(q)).await, b"x").await.is_none());
    assert_eq!(seen.load(SeqCst), 0);
    // one answer each: the next packet comes from a new place
    let c = client(v4(r)).await;
    let one = ask(&c, b"x").await.unwrap();
    sleep(Duration::from_millis(50)).await;
    assert_ne!(one, ask(&c, b"x").await.unwrap());
    // two at a time, and room again once they are quiet
    let (c1, c2, c3) = (
        client(v4(p)).await,
        client(v4(p)).await,
        client(v4(p)).await,
    );
    assert!(ask(&c1, b"x").await.is_some());
    assert!(ask(&c2, b"x").await.is_some());
    c3.send(b"x").await.unwrap();
    assert!(
        timeout(Duration::from_millis(200), c3.recv(&mut [0; 9]))
            .await
            .is_err()
    );
    sleep(Duration::from_millis(700)).await;
    assert!(ask(&c3, b"x").await.is_some());
    // gone with the next config, and there with the one after
    let http = free_port();
    s.0.load(
        &config(&format!("http://:{http} {{\n\trespond ok\n}}\n")),
        "t",
    )
    .await
    .unwrap();
    sleep(Duration::from_millis(100)).await;
    UdpSocket::bind(("0.0.0.0", p))
        .await
        .expect("the port is free");
    s.0.load(
        &config(&format!("udp/:{p} {{\n\tproxy 127.0.0.1:{a}\n}}\n")),
        "t",
    )
    .await
    .unwrap();
    assert!(ask(&client(v4(p)).await, b"x").await.is_some());
}

#[test]
fn what_does_not_go_together() {
    nginr::init_crypto();
    let load = |s: &str| nginr::config::build::load_str(&config(s), "t").map(|_| ());
    // the same number is another port
    load("tcp/:53 {\nproxy a:53\n}\nudp/:53 {\nproxy a:53\n}").unwrap();
    for bad in [
        "tcp/:53, udp/:53 {\nproxy a:53\n}",
        "udp/:53, http://a.com {\nproxy a:53\n}",
        "udp/:53 {\nproxy a:53\n}\nudp/:53 {\nproxy b:53\n}",
        "udp/:53 {\nproxy a:53 {\nproxy_protocol v2\n}\n}",
        "udp/:53 {\nrespond ok\n}",
        "udp/:53 {\n}",
    ] {
        assert!(load(bad).is_err(), "{bad}");
    }
    let h3 = "{\nadmin off\nservers {\nprotocols h1 h2 h3\n}\n}\nhttps://a.test:844 {\ntls internal\nrespond ok\n}";
    for (port, good) in [(844, false), (845, true)] {
        let r =
            nginr::config::build::load_str(&format!("{h3}\nudp/:{port} {{\nproxy a:1\n}}\n"), "t");
        assert_eq!(r.is_ok(), good, "{port} {:?}", r.err());
    }
}

/// Says its name and then everything it hears.
async fn echo(name: &'static str, first: bool) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0; 4096];
                if !first && s.peek(&mut b).await.is_err() {
                    return;
                }
                let _ = s.write_all(name.as_bytes()).await;
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// A TLS client's first bytes.
fn hello(name: &str) -> Vec<u8> {
    let c = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let name = name.to_string().try_into().unwrap();
    let mut c = rustls::ClientConnection::new(Arc::new(c), name).unwrap();
    let mut out = Vec::new();
    c.write_tls(&mut out).unwrap();
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_by_name() {
    let (a, w, r) = (
        echo("A", false).await,
        echo("W", false).await,
        echo("R", true).await,
    );
    let (p, strict) = (free_port(), free_port());
    let named = format!(
        "\tsni a.example.com {{\n\t\tproxy 127.0.0.1:{a}\n\t}}\n\tsni *.example.com {{\n\t\tproxy 127.0.0.1:{w}\n\t}}\n"
    );
    let _s = start(&format!(
        "tcp/:{p} {{\n{named}\tproxy 127.0.0.1:{r}\n}}\ntcp/:{strict} {{\n{named}}}\n"
    ))
    .await;
    // what the client said, whole, in one piece or in many
    let talk = async |port: u16, say: &[u8], piece: usize| {
        let mut s = TcpStream::connect(v4(port)).await.unwrap();
        s.set_nodelay(true).unwrap();
        for part in say.chunks(piece) {
            s.write_all(part).await.unwrap();
            if piece < say.len() {
                sleep(Duration::from_millis(5)).await;
            }
        }
        let mut b = vec![0; say.len() + 1];
        let all = timeout(Duration::from_secs(8), s.read_exact(&mut b)).await;
        all.unwrap().ok()?;
        assert_eq!(&b[1..], say);
        Some(b[0] as char)
    };
    for piece in [usize::MAX / 2, 100] {
        assert_eq!(talk(p, &hello("a.example.com"), piece).await, Some('A'));
        assert_eq!(talk(p, &hello("b.example.com"), piece).await, Some('W'));
        assert_eq!(talk(p, &hello("other.org"), piece).await, Some('R'));
    }
    assert_eq!(talk(p, &hello("127.0.0.1"), 9999).await, Some('R'));
    assert_eq!(talk(p, b"GET / HTTP/1.1\r\n\r\n", 99).await, Some('R'));
    // garbage that begins like TLS
    assert_eq!(talk(p, &[22, 3, 1, 0, 4, 9, 9, 9, 9], 99).await, Some('R'));
    // the server speaks first
    assert_eq!(talk(p, b"", 1).await, Some('R'));
    // without one for the rest nobody else gets in
    assert_eq!(talk(strict, &hello("a.example.com"), 9999).await, Some('A'));
    assert_eq!(talk(strict, &hello("other.org"), 9999).await, None);
}

/// HTTPS of our own and connections that pass through unread, on one port.
#[tokio::test(flavor = "multi_thread")]
async fn https_beside_other_names() {
    let (inner, port) = (free_port(), free_port());
    let _inner = start(&format!(
        "https://far.test:{inner} {{\n\ttls internal\n\trespond \"far {{host}}\"\n}}\n"
    ))
    .await;
    let https = format!("https://near.test:{port} {{\n\ttls internal\n\trespond near\n}}\n");
    let tcp = format!(
        "tcp/:{port} {{\n\tsni far.test {{\n\t\tproxy 127.0.0.1:{inner}\n\t}}\n\tsni old.near.test {{\n\t\tclose\n\t}}\n}}\n"
    );
    // everything for the others would leave nothing for HTTPS
    let all = format!("tcp/:{port} {{\n\tproxy 127.0.0.1:{inner}\n}}\n");
    for bad in [
        format!("{https}{all}"),
        format!("{all}{https}"),
        format!("{tcp}{https}{tcp}"),
    ] {
        assert!(nginr::config::build::load_str(&config(&bad), "test").is_err());
    }
    for src in [format!("{https}{tcp}"), format!("{tcp}{https}")] {
        let _up = start(&src).await;
        for (host, want) in [("far.test", "far far.test"), ("near.test", "near")] {
            let c = reqwest::Client::builder()
                .no_proxy()
                .danger_accept_invalid_certs(true)
                .resolve(host, ([127, 0, 0, 1], port).into())
                .build()
                .unwrap();
            for _ in 0..3 {
                let r = c.get(format!("https://{host}:{port}/")).send().await;
                assert_eq!(r.unwrap().text().await.unwrap(), want);
            }
        }
        // a name that nobody has, or that is closed, does not get the certificate of another
        for no in ["no.test", "old.near.test"] {
            let c = reqwest::Client::builder()
                .no_proxy()
                .danger_accept_invalid_certs(true)
                .resolve(no, ([127, 0, 0, 1], port).into())
                .build()
                .unwrap();
            let r = c.get(format!("https://{no}:{port}/")).send().await;
            assert!(r.is_err());
        }
        // the hello comes in pieces
        let slow = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = slow.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((c, _)) = slow.accept().await {
                let up = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                up.set_nodelay(true).unwrap();
                let ((mut cr, mut cw), (mut ur, mut uw)) = (c.into_split(), up.into_split());
                tokio::spawn(async move { tokio::io::copy(&mut ur, &mut cw).await });
                tokio::spawn(async move {
                    let mut b = [0; 100];
                    while let Ok(n @ 1..) = cr.read(&mut b).await {
                        uw.write_all(&b[..n]).await.unwrap();
                        sleep(Duration::from_millis(4)).await;
                    }
                });
            }
        });
        for (host, want) in [("far.test", "far far.test"), ("near.test", "near")] {
            let c = reqwest::Client::builder()
                .no_proxy()
                .danger_accept_invalid_certs(true)
                .resolve(host, at)
                .build()
                .unwrap();
            let r = c.get(format!("https://{host}:{}/", at.port())).send().await;
            assert_eq!(r.unwrap().text().await.unwrap(), want);
        }
        // one that is none
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut b = Vec::new();
        let _ = timeout(Duration::from_secs(5), s.read_to_end(&mut b))
            .await
            .unwrap();
        drop(_up);
        sleep(Duration::from_millis(300)).await;
    }
}

/// Sessions from before a reload follow the new rules, and an app may answer as often as it
/// was asked.
#[tokio::test(flavor = "multi_thread")]
async fn udp_after_a_reload() {
    let (a, seen) = app("a").await;
    let p = free_port();
    let site = |more: &str| {
        config(&format!(
            "udp/:{p} {{\n\tproxy 127.0.0.1:{a} {{\n\t\tresponses 1\n\t}}\n{more}}}\n"
        ))
    };
    let s = start(&format!(
        "udp/:{p} {{\n\tproxy 127.0.0.1:{a} {{\n\t\tresponses 1\n\t}}\n}}\n"
    ))
    .await;
    // three questions at once are three answers
    let c = client(v4(p)).await;
    for _ in 0..3 {
        c.send(b"x").await.unwrap();
    }
    for i in 0..3 {
        assert!(answer(&c).await.is_some(), "answer {i}");
    }
    let c = client(v4(p)).await;
    c.send(b"x").await.unwrap();
    assert!(answer(&c).await.is_some());
    s.0.load(&site("\tdeny all\n"), "t").await.unwrap();
    sleep(Duration::from_millis(200)).await;
    let before = seen.load(SeqCst);
    assert!(ask(&c, b"x").await.is_none());
    assert_eq!(seen.load(SeqCst), before);
}
