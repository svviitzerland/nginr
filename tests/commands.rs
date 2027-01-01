//! The commands of the program and the admin API, as somebody uses them.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::{Start, free_port};

/// Ends with the test.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(args: &[&str], home: &Path) -> Running {
    let mut c = common::nginr();
    c.args(args).env("NGINR_DATA", home).stdin(Stdio::null());
    Running(c.stdout(Stdio::null()).stderr(Stdio::null()).start())
}

/// The exit code and all that was printed.
fn run(args: &[&str], stdin: &str, home: &Path) -> (i32, String, String) {
    let mut c = common::nginr();
    c.args(args).env("NGINR_DATA", home).stdin(Stdio::piped());
    let mut c = c.stdout(Stdio::piped()).stderr(Stdio::piped()).start();
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
    let o = c.wait_with_output().unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (
        o.status.code().unwrap_or(-1),
        text(&o.stdout),
        text(&o.stderr),
    )
}

fn ask(port: u16, method: &str, path: &str, more: &str, body: &str) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let r = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n{more}\r\n{body}",
        body.len()
    );
    s.write_all(r.as_bytes()).ok()?;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let out = String::from_utf8_lossy(&out).into_owned();
    Some((out.get(9..12)?.parse().ok()?, out))
}

fn get(port: u16, path: &str) -> (u16, String) {
    let t = Instant::now();
    loop {
        if let Some(r) = ask(port, "GET", path, "", "") {
            return r;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "nobody on {port}");
        std::thread::sleep(Duration::from_millis(30));
    }
}

#[test]
fn files_and_a_proxy_without_a_config() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("my files");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("a.txt"), "hello").unwrap();
    let root = root.to_str().unwrap();
    let (files, hidden, proxy) = (free_port(), free_port(), free_port());
    let at = |p: u16| format!(":{p}");
    let _a = start(
        &[
            "file-server",
            "--root",
            root,
            "--listen",
            &at(files),
            "--browse",
        ],
        dir.path(),
    );
    let _b = start(
        &["file-server", "--root", root, "--listen", &at(hidden)],
        dir.path(),
    );
    assert!(get(files, "/a.txt").1.ends_with("hello"));
    assert!(get(files, "/").1.contains("a.txt"));
    assert_eq!(get(hidden, "/").0, 404);
    let to = format!("localhost:{files}");
    let _c = start(
        &[
            "reverse-proxy",
            "--from",
            &at(proxy),
            "--to",
            &to,
            "--change-host-header",
            "--access-log",
        ],
        dir.path(),
    );
    assert!(get(proxy, "/a.txt").1.ends_with("hello"));
}

#[test]
fn a_password() {
    let dir = tempfile::tempdir().unwrap();
    for (args, stdin) in [
        (
            &["hash-password", "--cost", "4", "--plaintext", "se cret"][..],
            "",
        ),
        (&["hash-password", "--cost", "4"][..], "se cret\n"),
        (&["hash-password", "--cost", "4"][..], "se cret\r\n"),
    ] {
        let (code, out, _) = run(args, stdin, dir.path());
        assert_eq!(code, 0);
        assert!(bcrypt::verify("se cret", out.trim()).unwrap(), "{out}");
    }
    // a hash of nothing lets everybody in who knows the name
    for stdin in ["", "\n"] {
        let (code, out, _) = run(&["hash-password", "--cost", "4"], stdin, dir.path());
        assert!(code != 0 && out.is_empty(), "{out}");
    }
}

#[test]
fn a_config_is_formatted() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("Nginrfile");
    let path = f.to_str().unwrap();
    let ugly = "# hi\nhttp://a.test {\nrespond /x \"a  {b\" 201 # why\n   @m {\npath /a\n}\n}\n";
    let nice =
        "# hi\nhttp://a.test {\n\trespond /x \"a  {b\" 201 # why\n\t@m {\n\t\tpath /a\n\t}\n}\n";
    std::fs::write(&f, ugly).unwrap();
    assert_eq!(run(&["fmt", path], "", dir.path()).1, nice);
    assert_eq!(std::fs::read_to_string(&f).unwrap(), ugly);
    assert_eq!(run(&["fmt", "--overwrite", path], "", dir.path()).0, 0);
    assert_eq!(std::fs::read_to_string(&f).unwrap(), nice);
    // one that is not right stays as it is
    std::fs::write(&f, "http://a.test {\n").unwrap();
    assert_ne!(run(&["fmt", "--overwrite", path], "", dir.path()).0, 0);
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "http://a.test {\n");
}

#[test]
fn a_config_of_nginx_becomes_ours() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("page.txt"), "from a file").unwrap();
    let port = free_port();
    let conf = dir.path().join("nginx.conf");
    std::fs::write(
        &conf,
        format!(
            "events {{}}\nhttp {{\n server {{\n  listen {port};\n  server_name localhost;\n  root {};\n  location /old {{ return 301 /new; }}\n  location = /hi {{ return 200 \"hello\"; }}\n }}\n}}\n",
            dir.path().display()
        ),
    )
    .unwrap();
    let conf = conf.to_str().unwrap();
    let ours = dir.path().join("Nginrfile");
    let ours = ours.to_str().unwrap();
    let (code, text, _) = run(&["adapt", "--nginx", conf], "", dir.path());
    assert_eq!(code, 0);
    assert_eq!(
        run(&["adapt", "--nginx", conf, "--out", ours], "", dir.path()).0,
        0
    );
    assert_eq!(std::fs::read_to_string(ours).unwrap().trim(), text.trim());
    assert_eq!(run(&["validate", "--config", ours], "", dir.path()).0, 0);
    // without the admin API, whose port may be taken
    std::fs::write(ours, format!("{{\n\tadmin off\n}}\n{text}")).unwrap();
    let _n = start(&["run", "--config", ours], dir.path());
    assert!(get(port, "/page.txt").1.ends_with("from a file"));
    assert!(get(port, "/hi").1.ends_with("hello"));
    let (code, r) = get(port, "/old/x");
    assert!(
        code == 301 && r.to_lowercase().contains("location: "),
        "{r}"
    );
    assert_ne!(run(&["adapt", "--nginx", "/none"], "", dir.path()).0, 0);
}

#[test]
fn a_doctor_finds_what_is_wrong() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("Nginrfile");
    let path = f.to_str().unwrap();
    let app = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let up = app.local_addr().unwrap().port();
    let check = |to: u16| {
        let src = format!(
            "{{\n\tadmin off\n\tstorage {}\n}}\nhttp://localhost:{} {{\n\treverse_proxy 127.0.0.1:{to}\n}}\n",
            dir.path().display(),
            free_port()
        );
        std::fs::write(&f, src).unwrap();
        run(&["doctor", "--config", path], "", dir.path())
    };
    let (code, out, err) = check(up);
    assert_eq!(code, 0, "{out}{err}");
    let dead = free_port();
    let (code, out, err) = check(dead);
    assert!(
        code != 0 && format!("{out}{err}").contains(&dead.to_string()),
        "{code} {out}{err}"
    );
}

#[test]
fn what_the_admin_api_answers() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("Nginrfile");
    let (site, admin, dead) = (free_port(), free_port(), free_port());
    let conf = |text: &str| {
        format!(
            "{{\n\tadmin localhost:{admin}\n\tstorage {}\n}}\nhttp://localhost:{site} {{\n\thandle /app {{\n\t\treverse_proxy 127.0.0.1:{dead}\n\t}}\n\thandle /kept {{\n\t\tcache {{\n\t\t\tttl 1h\n\t\t}}\n\t\trespond {{uuid}}\n\t}}\n\trespond {text}\n}}\n",
            dir.path().display()
        )
    };
    std::fs::write(&f, conf("one")).unwrap();
    let address = format!("localhost:{admin}");
    let path = f.to_str().unwrap();
    assert_ne!(run(&["health", "--address", &address], "", dir.path()).0, 0);
    let mut n = start(&["run", "--config", path], dir.path());
    assert!(get(site, "/").1.ends_with("one"));
    assert_eq!(get(admin, "/health").0, 200);
    assert_eq!(run(&["health", "--address", &address], "", dir.path()).0, 0);
    assert_eq!(get(site, "/app").0, 502);
    let (code, r) = get(admin, "/upstreams");
    assert!(code == 200 && r.contains(&dead.to_string()), "{r}");
    assert!(
        get(admin, "/reverse_proxy/upstreams")
            .1
            .contains(&dead.to_string())
    );
    let (code, r) = get(admin, "/metrics");
    assert!(
        code == 200 && r.contains("nginr_") && r.contains("# TYPE"),
        "{r}"
    );
    assert!(get(admin, "/status").1.contains("<!DOCTYPE html>"));
    for path in ["/certificates", "/bans", "/config.json"] {
        let (code, r) = get(admin, path);
        let body = r.split_once("\r\n\r\n").unwrap().1;
        assert!(code == 200, "{path}: {r}");
        serde_json::from_str::<serde_json::Value>(body).expect(path);
    }
    assert_eq!(get(admin, "/none").0, 404);
    // a new config, one that is wrong, and one from a file
    let post = |path: &str, body: &str| ask(admin, "POST", path, "", body).unwrap();
    assert_eq!(post("/load", &conf("two")).0, 200);
    assert!(get(site, "/").1.ends_with("two"));
    let (code, r) = post("/load", "http://a.test {\n\tnonsense\n}\n");
    assert!(code == 400 && r.contains("nonsense"), "{r}");
    assert!(get(site, "/").1.ends_with("two"));
    std::fs::write(&f, conf("three")).unwrap();
    assert_eq!(post("/reload", "").0, 200);
    assert!(get(site, "/").1.ends_with("three"));
    assert!(get(admin, "/config").1.contains("three"));
    // the same page until somebody empties the cache
    let page = || {
        get(site, "/kept")
            .1
            .split_once("\r\n\r\n")
            .unwrap()
            .1
            .to_string()
    };
    let first = page();
    assert_eq!(page(), first);
    assert_eq!(post("/cache/purge", "").0, 200);
    let second = page();
    assert_ne!(second, first);
    assert_eq!(ask(admin, "DELETE", "/cache", "", "").unwrap().0, 200);
    assert_ne!(page(), second);
    // a page in a browser has no business here
    for more in [
        "Origin: http://evil.test\r\n",
        "X-Forwarded-For: 1.2.3.4\r\n",
    ] {
        assert_eq!(ask(admin, "POST", "/stop", more, "").unwrap().0, 403);
    }
    assert_eq!(get(admin, "/health").0, 200);
    assert_eq!(run(&["stop", "--address", &address], "", dir.path()).0, 0);
    let t = Instant::now();
    while n.0.try_wait().unwrap().is_none() {
        assert!(t.elapsed() < Duration::from_secs(10), "it does not stop");
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// A site that only lets certain clients in must not lose that on the way.
#[test]
fn client_certificates_come_along_from_nginx() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("nginx.conf");
    for (verify, want, warned) in [
        (
            "ssl_verify_client on; ssl_client_certificate /ca.pem;",
            "mode require_and_verify",
            false,
        ),
        (
            "ssl_verify_client optional; ssl_client_certificate /ca.pem;",
            "mode verify_if_given",
            false,
        ),
        (
            "ssl_verify_client optional_no_ca; ssl_client_certificate /ca.pem;",
            "mode require_and_verify",
            true,
        ),
        ("ssl_verify_client on;", "mode require_and_verify", true),
    ] {
        for (outside, inside) in [("", verify), (verify, "")] {
            std::fs::write(
                &conf,
                format!("http {{ {outside} server {{ listen 443 ssl; server_name a.test; ssl_certificate /c; ssl_certificate_key /k; {inside} location / {{ proxy_set_header X-Dn $ssl_client_s_dn; proxy_pass http://127.0.0.1:1; }} }} }}"),
            )
            .unwrap();
            let args = ["adapt", "--nginx", conf.to_str().unwrap()];
            let (code, out, err) = run(&args, "", dir.path());
            assert_eq!(code, 0, "{err}");
            assert!(out.contains("client_auth {") && out.contains(want), "{out}");
            assert!(
                out.contains("{tls_client_subject}") && !out.contains("TODO"),
                "{out}"
            );
            assert_eq!(err.contains("ssl_verify_client"), warned, "{err}");
        }
    }
}

/// What a config warns about is said before the server runs, and by `validate`.
#[test]
fn a_config_says_what_is_odd() {
    let dir = tempfile::tempdir().unwrap();
    let p = free_port();
    let file = dir.path().join("Nginrfile");
    let site = format!("http://localhost:{p} {{\n\trespond a\n}}\n");
    std::fs::write(&file, format!("{{\n\tadmin off\n}}\n{site}{site}")).unwrap();
    let file = file.to_str().unwrap();
    let (code, _, err) = run(&["validate", "--config", file], "", dir.path());
    assert!(code == 0 && err.contains("another site has"), "{err}");

    let mut c = common::nginr();
    c.args(["run", "--config", file])
        .env("NGINR_DATA", dir.path());
    c.stdin(Stdio::null()).stdout(Stdio::null());
    let mut server = Running(c.stderr(Stdio::piped()).start());
    let mut said = String::new();
    let err = server.0.stderr.take().unwrap();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(err), &mut said).unwrap();
    assert!(said.contains("another site has"), "{said}");
}

/// Every kind of site by command, from a start without any file.
#[test]
fn sites_from_an_empty_start() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let www = d.join("www");
    std::fs::create_dir(&www).unwrap();
    std::fs::write(www.join("index.html"), "the page").unwrap();
    std::fs::write(www.join("a.txt"), "a file").unwrap();
    let app = |name: &'static str| {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let to = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let mut b = [0; 4096];
                let n = s.read(&mut b).unwrap_or(0);
                let head = String::from_utf8_lossy(&b[..n]).into_owned();
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                let text = format!("{name} {path}");
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
            }
        });
        to
    };
    let (one, two, admin) = (app("one"), app("two"), free_port());
    // a file is there because the usual admin port may be taken here, and it has no site
    let file = d.join("Nginrfile");
    std::fs::write(&file, format!("{{\n\tadmin localhost:{admin}\n}}\n")).unwrap();
    let _n = start(&["run", "--config", file.to_str().unwrap()], d);
    let end = Instant::now() + Duration::from_secs(20);
    while ask(admin, "GET", "/health", "", "").is_none() {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(50));
    }
    let at = format!("localhost:{admin}");
    let cmd = |args: &[&str]| run(&[args, &["--address", &at]].concat(), "", d);
    let get = |port: u16, path: &str| {
        let (status, all) = get(port, path);
        let body = all.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        (status, body.to_string())
    };
    let ok = |args: &[&str]| {
        let port = free_port();
        let site = format!("http://localhost:{port}");
        let all: Vec<&str> = args
            .iter()
            .map(|a| if *a == "SITE" { &*site } else { a })
            .collect();
        let r = cmd(&all);
        assert_eq!(r.0, 0, "{args:?} {r:?}");
        (port, site)
    };
    let www = www.to_str().unwrap();

    let (p, folder) = ok(&["site", "add", "SITE", www]);
    assert_eq!(get(p, "/a.txt"), (200, "a file".into()));
    assert_eq!(get(p, "/about").0, 404);
    // the same address again changes the site
    let again = cmd(&["site", "add", &folder, &one, "--rate", "50r/s"]);
    assert_eq!(again.0, 0, "{again:?}");
    assert_eq!(get(p, "/a.txt").1, "one /a.txt");
    assert!(!format!("{again:?}").contains("no longer"), "{again:?}");
    let open = cmd(&["site", "add", &folder, www]);
    assert_eq!(open.0, 0);
    assert!(
        format!("{open:?}").contains("no longer has --rate."),
        "{open:?}"
    );
    assert_eq!(get(p, "/a.txt"), (200, "a file".into()));
    let (p, _) = ok(&["site", "add", "SITE", www, "--spa", "--path", "/api", &one]);
    assert_eq!(get(p, "/about"), (200, "the page".into()));
    assert_eq!(get(p, "/api/users"), (200, "one /users".into()));
    let (p, _) = ok(&[
        "site", "add", "SITE", &one, "--path", "/x", &one, "--path", "/x/y", &two,
    ]);
    assert_eq!(get(p, "/z").1, "one /z");
    assert_eq!(get(p, "/x/z").1, "one /z");
    assert_eq!(get(p, "/x/y/z").1, "two /z");
    let (p, _) = ok(&[
        "site",
        "add",
        "SITE",
        &one,
        &two,
        "--balance",
        "round_robin",
        "--health",
        "/health",
    ]);
    // each worker thread has turns of its own, so two requests alone say nothing
    let both: std::collections::BTreeSet<_> = (0..40).map(|_| get(p, "/").1).collect();
    assert_eq!(both.iter().collect::<Vec<_>>(), ["one /", "two /"]);
    ok(&["site", "add", "SITE", www, "--php=127.0.0.1:9000"]);
    let (p, ai) = ok(&["ai", "open", "SITE"]);
    assert_eq!(get(p, "/v1/models").0, 401);
    assert_ne!(cmd(&["site", "add", &ai, &one]).0, 0);
    assert_eq!(get(p, "/v1/models").0, 401);
    assert_eq!(cmd(&["ai", "open", &ai, "--remove"]).0, 0);

    for bad in [
        &["site", "add", "http://b.localhost", "/no/such/folder"][..],
        &["site", "add", "http://b.localhost", &one, "--spa"],
        &[
            "site",
            "add",
            "http://b.localhost",
            www,
            "--spa",
            "--php=a:1",
        ],
        &[
            "site",
            "add",
            "http://b.localhost",
            &one,
            "--path",
            "api",
            &two,
        ],
        &[
            "site",
            "add",
            "http://b.localhost",
            &one,
            "--path",
            "/api",
            "/etc",
        ],
        &["site", "add", "http://b.localhost", &one, "--path", "/api"],
        &["site", "add", "http://b.localhost", &one, "--health", "x y"],
        &[
            "site",
            "add",
            "http://b.localhost",
            &one,
            &two,
            "--balance",
            "best",
        ],
        &[
            "site",
            "add",
            "http://b.localhost",
            "https://a.test",
            "--redirect",
            "--path",
            "/a",
            &one,
        ],
    ] {
        assert_ne!(cmd(bad).0, 0, "{bad:?}");
    }
    let (_, out, _) = cmd(&["site", "list"]);
    assert!(out.contains(&folder) && out.contains(www), "{out}");
}
