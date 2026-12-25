//! Countries: who is let in, what the app is told, and where the database comes from.

mod common;

use common::free_port;
use nginr::server::Server;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A small database: the first byte of an IPv4 address decides the country.
fn mmdb(field: &str, nets: &[(u8, &str)]) -> Vec<u8> {
    fn text(s: &str) -> Vec<u8> {
        [&[0x40 | s.len() as u8], s.as_bytes()].concat()
    }
    fn map(kv: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![0xe0 | kv.len() as u8];
        for (k, v) in kv {
            out.extend(text(k));
            out.extend(v);
        }
        out
    }
    let mut nodes = vec![[None::<u32>; 2]];
    let mut leaves = Vec::new();
    let mut data = Vec::new();
    for (net, code) in nets {
        let mut at = 0;
        for bit in (0..8).rev() {
            let side = (net >> bit & 1) as usize;
            if bit == 0 {
                leaves.push((at, side, data.len() as u32));
            } else {
                at = match nodes[at][side] {
                    Some(n) => n as usize,
                    None => {
                        nodes.push([None; 2]);
                        let n = nodes.len() - 1;
                        nodes[at][side] = Some(n as u32);
                        n
                    }
                };
            }
        }
        data.extend(match field {
            "country" => map(&[("country", map(&[("iso_code", text(code))]))]),
            f => map(&[(f, text(code))]),
        });
    }
    let count = nodes.len() as u32;
    for (at, side, offset) in leaves {
        nodes[at][side] = Some(count + 16 + offset);
    }
    let mut out = Vec::new();
    for r in nodes.iter().flatten() {
        out.extend(&r.unwrap_or(count).to_be_bytes()[1..]);
    }
    out.extend([0; 16]);
    out.extend(data);
    out.extend(b"\xab\xcd\xefMaxMind.com");
    let int = |n: u32| [&[0xc4], &n.to_be_bytes()[..]].concat();
    let short = |n: u16| [&[0xa2], &n.to_be_bytes()[..]].concat();
    let epoch = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    out.extend(map(&[
        ("binary_format_major_version", short(2)),
        ("binary_format_minor_version", short(0)),
        ("build_epoch", [&[8, 2], &epoch.to_be_bytes()[..]].concat()),
        ("database_type", text("Test")),
        ("description", map(&[("en", text("x"))])),
        ("ip_version", short(4)),
        ("languages", vec![0, 4]),
        ("node_count", int(count)),
        ("record_size", short(24)),
    ]));
    out
}

const NETS: &[(u8, &str)] = &[(1, "ID"), (2, "RU"), (3, "SG")];

fn load(dir: &Path, geoip: &str, sites: &str) -> Result<nginr::config::build::Runtime, String> {
    nginr::init_crypto();
    let dir = dir.display();
    let text = format!(
        "{{\n\tadmin off\n\t{geoip}\n\tstorage {dir}\n\tservers {{\n\t\ttrusted_proxies static 127.0.0.1\n\t}}\n}}\n{sites}"
    );
    nginr::config::build::load_str(&text, "Nginrfile")
}

async fn start(dir: &Path, geoip: &str, sites: &str) -> Arc<Server> {
    let s = Server::new(load(dir, geoip, sites).unwrap(), None);
    s.start().await.unwrap();
    s
}

fn file(dir: &Path) -> String {
    let p = dir.join("c.mmdb");
    std::fs::write(&p, mmdb("country", NETS)).unwrap();
    format!("geoip {}", p.display())
}

/// The whole answer to a client at `ip`, which our peer speaks for.
async fn ask(port: u16, ip: &str) -> String {
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let r = format!(
        "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nX-Forwarded-For: {ip}\r\nX-Country: XX\r\n\r\n"
    );
    c.write_all(r.as_bytes()).await.unwrap();
    let mut out = String::new();
    c.read_to_string(&mut out).await.unwrap();
    out
}

async fn status(port: u16, ip: &str) -> String {
    ask(port, ip).await[9..12].to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn countries_are_let_in_or_not() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b, c, d) = (free_port(), free_port(), free_port(), free_port());
    let sites = format!(
        ":{a} {{\n\tdeny country ru\n\trespond hi\n}}\n\
         :{b} {{\n\tallow private_ranges country ID SG\n\tdeny all\n\trespond hi\n}}\n\
         :{c} {{\n\tdeny 1.0.0.1 country unknown\n\trespond hi\n}}\n\
         :{d} {{\n\t@away not country ID\n\trespond @away no 403\n\trespond hi\n}}\n"
    );
    let _s = start(dir.path(), &file(dir.path()), &sites).await;
    // Indonesia, Russia, Singapore, nobody knows, a local network
    let from = ["1.2.3.4", "2.2.3.4", "3.2.3.4", "9.9.9.9", "10.0.0.1"];
    for (port, want) in [
        (a, ["200", "403", "200", "200", "200"]),
        (b, ["200", "403", "200", "403", "200"]),
        (c, ["200", "200", "200", "403", "200"]),
        (d, ["200", "403", "403", "403", "200"]),
    ] {
        for (ip, want) in from.iter().zip(want) {
            assert_eq!(status(port, ip).await, want, "{ip} on {port}");
        }
    }
    assert_eq!(status(c, "1.0.0.1").await, "403");
    assert_eq!(status(a, "::ffff:2.2.3.4").await, "403");
}

#[tokio::test(flavor = "multi_thread")]
async fn each_country_gets_its_page() {
    let dir = tempfile::tempdir().unwrap();
    let (p, q, up) = (free_port(), free_port(), free_port());
    let sites = format!(
        ":{p} {{\n\tcache {{\n\t\tttl 1m\n\t}}\n\t@id country ID\n\thandle @id {{\n\t\trespond halo\n\t}}\n\thandle {{\n\t\trespond hello\n\t}}\n}}\n\
         :{q} {{\n\treverse_proxy 127.0.0.1:{up} {{\n\t\theader_up X-Country {{country}}\n\t}}\n}}\n\
         :{up} {{\n\trespond \"from [{{header.X-Country}}]\"\n}}\n"
    );
    let _s = start(dir.path(), &file(dir.path()), &sites).await;
    for _ in 0..2 {
        assert!(ask(p, "3.2.3.4").await.ends_with("hello"));
        assert!(ask(p, "1.2.3.4").await.ends_with("halo"));
    }
    // what the client says about itself never gets through
    assert!(ask(q, "1.2.3.4").await.ends_with("from [ID]"));
    assert!(ask(q, "9.9.9.9").await.ends_with("from []"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_download_is_checked_and_kept() {
    let gz = |b: &[u8]| {
        let mut c = std::process::Command::new("gzip")
            .arg("-c")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(b).unwrap();
        c.wait_with_output().unwrap().stdout
    };
    let web = tempfile::tempdir().unwrap();
    std::fs::write(web.path().join("a"), gz(&mmdb("country_code", NETS))).unwrap();
    std::fs::write(web.path().join("b"), "<html>not found</html>").unwrap();
    let (files, p) = (free_port(), free_port());
    let _w = start(
        web.path(),
        "",
        &format!(
            ":{files} {{\n\troot * {}\n\tfile_server\n}}\n",
            web.path().display()
        ),
    )
    .await;
    let site = format!(":{p} {{\n\tdeny country RU\n\trespond hi\n}}\n");
    let from = |f: &str| format!("geoip http://127.0.0.1:{files}/{f}");

    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), &from("a"), &site).await;
    for i in 0.. {
        if status(p, "2.2.3.4").await == "403" {
            break;
        }
        assert!(i < 100, "the database did not arrive");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(status(p, "1.2.3.4").await, "200");
    // the next start does not need the network
    std::fs::remove_file(web.path().join("a")).unwrap();
    s.apply(load(dir.path(), &from("a"), &site).unwrap())
        .await
        .unwrap();
    assert_eq!(status(p, "2.2.3.4").await, "403");
    // something else than a database is not used, and not stored
    let dir = tempfile::tempdir().unwrap();
    s.apply(load(dir.path(), &from("b"), &site).unwrap())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(status(p, "2.2.3.4").await, "200");
    assert!(!dir.path().join("geoip").exists());
}

/// It works from memory where nothing can be stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_without_a_place() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("db"), mmdb("country", NETS)).unwrap();
    // a file where the directory should be
    std::fs::write(dir.path().join("geoip"), "").unwrap();
    let (files, p) = (free_port(), free_port());
    let web = format!(
        ":{files} {{\n\troot * {}\n\tfile_server\n}}\n",
        dir.path().display()
    );
    let _w = start(dir.path(), "", &web).await;
    let site = format!(":{p} {{\n\tdeny country RU\n\trespond hi\n}}\n");
    let _s = start(
        dir.path(),
        &format!("geoip http://127.0.0.1:{files}/db"),
        &site,
    )
    .await;
    for i in 0.. {
        if status(p, "2.2.3.4").await == "403" {
            break;
        }
        assert!(i < 100, "the database is not used");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Several conditions in a `not`: who is nowhere is let through because of the country, but
/// the path counts as ever.
#[tokio::test(flavor = "multi_thread")]
async fn not_with_more_than_a_country() {
    let dir = tempfile::tempdir().unwrap();
    let p = free_port();
    let rule = |path: &str| {
        format!(
            "@x{path} {{\n\t\tnot {{\n\t\t\tcountry ID\n\t\t\tpath /{path}\n\t\t}}\n\t}}\n\theader @x{path} X-{path} yes\n\t"
        )
    };
    let site = format!(":{p} {{\n\t{}{}respond hi\n}}\n", rule(""), rule("other"));
    let _s = start(dir.path(), &file(dir.path()), &site).await;
    for (ip, root, other) in [
        ("1.2.3.4", false, true),
        ("2.2.3.4", true, true),
        ("10.0.0.1", false, true),
    ] {
        let a = ask(p, ip).await.to_ascii_lowercase();
        assert_eq!(a.contains("\r\nx-: yes"), root, "{ip}");
        assert_eq!(a.contains("\r\nx-other: yes"), other, "{ip}");
    }
}

#[test]
fn mistakes_are_explained() {
    let dir = tempfile::tempdir().unwrap();
    let why = |geoip: &str, line: &str| {
        load(
            dir.path(),
            geoip,
            &format!(":80 {{\n\t{line}\n\trespond hi\n}}\n"),
        )
        .err()
        .unwrap_or_default()
    };
    for line in [
        "deny country RU",
        "@x country RU",
        "@x not country RU",
        "@x {\n\t\tcountry RU\n\t}",
        "@x {\n\t\tnot country RU\n\t}",
        "header X-C {country}",
        "header X-C {http.request.geoip.country_code}",
    ] {
        assert!(why("", line).contains("`geoip`"), "{line}");
        assert_eq!(why(&file(dir.path()), line), "", "{line}");
    }
    let tcp = |geoip: &str| {
        let site = "tcp/:5000 {\n\tproxy 127.0.0.1:1\n\tdeny country RU\n}\n";
        load(dir.path(), geoip, site).err().unwrap_or_default()
    };
    assert!(tcp("").contains("`geoip`"));
    assert_eq!(tcp(&file(dir.path())), "");
    assert_eq!(why("", "header country x"), "");
    assert_eq!(why("", "header X-C \\{country}"), "");
    assert!(why(&file(dir.path()), "deny country UK").contains("GB"));
    let asn = dir.path().join("asn.mmdb");
    std::fs::write(&asn, mmdb("asn", NETS)).unwrap();
    assert!(why(&format!("geoip {}", asn.display()), "").contains("no countries"));
}

/// A TCP server knows only the address of the connection, here from the PROXY header.
#[tokio::test(flavor = "multi_thread")]
async fn tcp_servers_ask_too() {
    let dir = tempfile::tempdir().unwrap();
    let (p, up) = (free_port(), free_port());
    let l = tokio::net::TcpListener::bind(("127.0.0.1", up))
        .await
        .unwrap();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let _ = c.write_all(b"hi").await;
        }
    });
    let geoip = format!("{}\n\tproxy_protocol 127.0.0.1", file(dir.path()));
    let site = format!("tcp/:{p} {{\n\tproxy 127.0.0.1:{up}\n\tdeny country RU\n}}\n");
    let _s = start(dir.path(), &geoip, &site).await;
    for (ip, want) in [("1.2.3.4", "hi"), ("2.2.3.4", ""), ("9.9.9.9", "hi")] {
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", p))
            .await
            .unwrap();
        let head = format!("PROXY TCP4 {ip} 127.0.0.1 1000 {p}\r\n");
        c.write_all(head.as_bytes()).await.unwrap();
        let mut got = String::new();
        let _ = c.read_to_string(&mut got).await;
        assert_eq!(got, want, "{ip}");
    }
}
