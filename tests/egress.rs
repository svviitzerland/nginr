//! The proxy for the way out, as a program with curl sees it.

mod common;
use common::{Start, free_port, nginr};
use std::path::Path;
use std::process::{Child, Command};
use std::time::Duration;

struct Up(Child);
impl Drop for Up {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &Path, name: &str, port: u16, config: &str) -> Up {
    let file = dir.join(format!("{name}.conf"));
    let storage = dir.join(name);
    let global = format!("{{\n\tadmin off\n\tstorage {}\n}}\n", storage.display());
    std::fs::write(&file, global + config).unwrap();
    let log = std::fs::File::create(dir.join(format!("{name}.log"))).unwrap();
    let mut c = nginr();
    c.arg("run").arg("--config").arg(&file);
    let up = Up(c.stdout(log.try_clone().unwrap()).stderr(log).start());
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return up;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let log = std::fs::read_to_string(dir.join(format!("{name}.log"))).unwrap();
    panic!("{name} does not start:\n{log}");
}

/// What curl prints, with the status of the answer and that of CONNECT at the end.
fn curl(proxy: u16, args: &[&str]) -> String {
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "10", "--noproxy", ""])
        .args(["-w", " %{http_code} %{http_connect}"])
        .args(["--proxy", &format!("http://127.0.0.1:{proxy}")])
        .args(args)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr)
}

#[test]
fn the_way_out() {
    let dir = tempfile::tempdir().unwrap();
    let (tls, http, other) = (free_port(), free_port(), free_port());
    let (open, shut) = (free_port(), free_port());
    let says = "\trespond \"{host} {uri} key={header.x-key} up={header.proxy-connection}\"\n";
    let _site = start(
        dir.path(),
        "site",
        http,
        &format!(
            "https://localhost:{tls} https://other.test:{tls} {{\n\ttls internal\n{says}}}\nhttp://localhost:{http} http://localhost:{other} {{\n{says}}}\n"
        ),
    );
    let root = dir.path().join("site/pki/authorities/local/root.crt");
    let root = root.to_str().unwrap();
    let _out = start(
        dir.path(),
        "out",
        open,
        &format!(
            "egress/127.0.0.1:{open} {{\n\tallow localhost:{http} localtest.invalid\n\theader localhost:{tls} X-Key s3cret\n\tprivate 127.0.0.0/8 ::1\n\tca {root}\n\tlog\n}}\negress/127.0.0.1:{shut} {{\n\tallow localhost:{http} localhost:{tls} 127.0.0.1:{http}\n}}\n"
        ),
    );

    // plain HTTP, and what is not on the list
    let r = curl(open, &[&format!("http://localhost:{http}/a?b=1")]);
    assert!(
        r.starts_with("localhost") && r.contains("/a?b=1 key= up=") && r.contains(" 200 "),
        "{r}"
    );
    let r = curl(open, &[&format!("http://localhost:{other}/")]);
    assert!(r.contains("not on the list") && r.contains(" 403 "), "{r}");

    // a tunnel, which nobody looks into
    let to = format!("http://localhost:{http}/t");
    let r = curl(open, &["--proxytunnel", &to]);
    assert!(r.contains("/t key=") && r.contains(" 200 200"), "{r}");
    let r = curl(
        open,
        &["--proxytunnel", &format!("http://localhost:{other}/")],
    );
    assert!(r.contains(" 000 403"), "{r}");

    // the key is added on the way, whatever the program says itself
    let ca = dir.path().join("ca.crt");
    let pem = Command::new("curl")
        .args([
            "-sS",
            "--noproxy",
            "*",
            &format!("http://127.0.0.1:{open}/ca.crt"),
        ])
        .output()
        .unwrap();
    assert!(pem.stdout.starts_with(b"-----BEGIN CERTIFICATE"), "{pem:?}");
    std::fs::write(&ca, pem.stdout).unwrap();
    let ca = ca.to_str().unwrap();
    let to = format!("https://localhost:{tls}/k");
    let r = curl(open, &["--cacert", ca, "-H", "X-Key: mine", &to, &to]);
    assert_eq!(r.matches("/k key=s3cret up=").count(), 2, "{r}");
    // only with the authority of the proxy, and only for that host
    assert!(curl(open, &["--cacert", root, &to]).contains(" 000 200"));
    let r = curl(open, &["--cacert", ca, "-H", "Host: other.test", &to]);
    assert!(r.contains(" 421 ") && !r.contains("s3cret"), "{r}");
    // never without TLS
    let r = curl(open, &[&format!("http://localhost:{tls}/")]);
    assert!(
        r.contains("only goes over https") && r.contains(" 403 "),
        "{r}"
    );

    // private addresses, by name and by number, stay out of reach unless they are allowed
    for host in ["localhost", "127.0.0.1"] {
        let r = curl(shut, &[&format!("http://{host}:{http}/")]);
        assert!(
            r.contains("leads to a private address") && r.contains(" 403 "),
            "{r}"
        );
    }
    // without a key there is no authority to trust
    let r = curl(
        shut,
        &["--noproxy", "*", &format!("http://127.0.0.1:{shut}/ca.crt")],
    );
    assert!(r.contains(" 400 "), "{r}");

    let log = std::fs::read_to_string(dir.path().join("out.log")).unwrap();
    assert!(
        log.contains("egress: allowed") && log.contains("not on the list"),
        "{log}"
    );
    assert!(!log.contains("s3cret"), "{log}");
}
