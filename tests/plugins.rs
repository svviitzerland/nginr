//! Plugins: what they can do, what they can not, and how they get here.

use nginr::plugins::Plugin;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

const ABOUT: &str = r#"{"api":1,"name":"demo","version":"1.0.0","about":"A test","hosts":["api.example.com"],"args":["api token"],"wait":5}"#;

/// A plugin that sends `req` and answers what it got, after running `before`.
fn wasm(about: &str, req: &str, before: &str) -> Vec<u8> {
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let text = format!(
        r#"(module
            (import "nginr" "fetch" (func $fetch (param i32 i32) (result i64)))
            (memory (export "memory") 2)
            (global $top (mut i32) (i32.const 65536))
            (func (export "alloc") (param i32) (result i32)
                (global.get $top)
                (global.set $top (i32.add (global.get $top) (local.get 0))))
            (func (export "present") (param i32 i32) (result i64)
                {before}
                (call $fetch (i32.const 0) (i32.const {})))
            (func (export "cleanup") (param i32 i32) (result i64) (i64.const 0))
            (data (i32.const 0) "{}")
            (@custom "nginr" "{}"))"#,
        req.len(),
        quote(req),
        quote(about)
    );
    wat::parse_str(text).unwrap()
}

fn get(url: &str) -> String {
    json!({"method": "GET", "url": url, "headers": {"x-a": "b"}}).to_string()
}

async fn call(wasm: &[u8], base: Option<String>) -> Result<Value, String> {
    nginr::init_crypto();
    let p = Arc::new(Plugin::load(wasm)?);
    p.call("present", json!({"args": ["secret-token"]}), base)
        .await
}

/// Answers everything with `answer` and keeps what was asked.
fn server(answer: Vec<u8>) -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut b = [0; 8192];
            let n = c.read(&mut b).unwrap_or(0);
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&b[..n]).into_owned());
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                answer.len()
            );
            let _ = c.write_all(head.as_bytes());
            let _ = c.write_all(&answer);
        }
    });
    (port, seen)
}

#[tokio::test]
async fn it_reaches_its_own_host_only() {
    let (port, seen) = server(b"{}".to_vec());
    let base = Some(format!("http://127.0.0.1:{port}/"));
    let ok = wasm(ABOUT, &get("https://api.example.com/a?b=c"), "");
    call(&ok, base.clone()).await.unwrap();
    let first = seen.lock().unwrap()[0].to_ascii_lowercase();
    assert!(first.starts_with("get /a?b=c http/1.1\r\n") && first.contains("x-a: b"));

    for url in [
        "http://api.example.com/",
        "https://example.com/",
        "https://api.example.com.evil.net/",
        "https://api.example.com:8443/",
        "https://api.example.com@evil.net/",
        "https://evil.net@api.example.com/",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/",
        "file:///etc/passwd",
        "/a",
        "",
    ] {
        let e = call(&wasm(ABOUT, &get(url), ""), base.clone()).await;
        assert!(e.is_err(), "{url}");
    }
    let host = json!({"url": "https://api.example.com/", "headers": {"Host": "evil.net"}});
    let e = call(&wasm(ABOUT, &host.to_string(), ""), base).await;
    assert!(e.unwrap_err().contains("itself"));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn it_can_not_hang_or_eat_memory() {
    let req = get("https://other.example.com/");
    let spin = call(&wasm(ABOUT, &req, "(loop $l (br $l))"), None).await;
    assert!(spin.unwrap_err().contains("too long"));
    // 64 MB
    let grow = "(if (i32.eq (memory.grow (i32.const 1024)) (i32.const -1)) (then unreachable))";
    let grow = call(&wasm(ABOUT, &req, grow), None).await;
    assert!(grow.unwrap_err().contains("crashed"));
    let ask = format!(
        "(loop $l (drop (call $fetch (i32.const 0) (i32.const {}))) (br $l))",
        req.len()
    );
    let ask = call(&wasm(ABOUT, &req, &ask), None).await;
    assert!(ask.unwrap_err().contains("too much"));
    // a request that is not in its memory
    let out = "(drop (call $fetch (i32.const -8) (i32.const 100)))";
    assert!(call(&wasm(ABOUT, &req, out), None).await.is_err());
}

#[tokio::test]
async fn secrets_stay_out_of_the_log() {
    let e = call(&wasm(ABOUT, &get("https://secret-token.net/"), ""), None).await;
    let e = e.unwrap_err();
    assert!(e.contains("***") && !e.contains("secret-token"), "{e}");
}

#[test]
fn what_is_no_plugin_is_refused() {
    let with = |a: &str, b: &str| {
        let about = ABOUT.replace(a, b);
        assert_ne!(about, ABOUT);
        Plugin::load(&wasm(&about, "", "")).err().unwrap()
    };
    assert!(with("\"api\":1", "\"api\":2").contains("another version"));
    with("\"demo\"", "\"../demo\"");
    with("\"demo\"", "\"\"");
    with("\"api.example.com\"", "");
    with("api.example.com", "*");
    with("api.example.com", "127.0.0.1");
    with("api.example.com", "localhost");
    with("A test", "\\u001b[31m");
    assert!(Plugin::load(b"hello").is_err());
    let empty = wat::parse_str("(module)").unwrap();
    assert!(Plugin::load(&empty).is_err());
    let more = "(module (import \"wasi_snapshot_preview1\" \"fd_write\" (func)) (@custom \"nginr\" \"X\"))";
    let more = more.replace('X', &ABOUT.replace('"', "\\\""));
    let e = Plugin::load(&wat::parse_str(more).unwrap()).err().unwrap();
    assert!(e.contains("fd_write"), "{e}");
}

fn run(data: &Path, list: &Path, args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_nginr"))
        .args(args)
        .env("NGINR_DATA", data)
        .env("NGINR_PLUGINS", list)
        .output()
        .unwrap();
    let text = [o.stdout, o.stderr].concat();
    (o.status.success(), String::from_utf8(text).unwrap())
}

#[test]
fn add_use_and_remove() {
    let dir = tempfile::tempdir().unwrap();
    let (data, list) = (dir.path().join("data"), dir.path().join("index.json"));
    let w = wasm(ABOUT, "", "");
    let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &w);
    let sum: String = sum.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let (port, _) = server(w.clone());
    let publish = |name: &str, sum: &str, url: &str| {
        let l = json!({"plugins": [{"name": name, "version": "1.0.0", "about": "A test", "url": url, "sha256": sum}]});
        std::fs::write(&list, l.to_string()).unwrap();
    };
    let url = format!("http://127.0.0.1:{port}/demo.wasm");
    let conf = dir.path().join("Nginrfile");
    let site = |dns: &str| {
        let t = format!("*.example.com {{\n\ttls {{\n\t\tdns {dns}\n\t}}\n\trespond hi\n}}\n");
        std::fs::write(&conf, t).unwrap();
        run(
            &data,
            &list,
            &["validate", "--config", conf.to_str().unwrap()],
        )
    };
    let (ok, why) = site("demo token");
    assert!(!ok && why.contains("`nginr add demo`"), "{why}");

    // a file that is not the reviewed one
    publish("demo", &"0".repeat(64), &url);
    let (ok, why) = run(&data, &list, &["add", "demo"]);
    assert!(!ok && why.contains("Nothing was installed"), "{why}");
    // one that says it is another
    publish("other", &sum, &url);
    assert!(!run(&data, &list, &["add", "other"]).0);
    // no way to get it safely
    publish("demo", &sum, "http://192.0.2.1/demo.wasm");
    let (ok, why) = run(&data, &list, &["add", "demo"]);
    assert!(!ok && why.contains("not https"), "{why}");
    assert!(!data.join("plugins").exists());

    publish("demo", &sum, &url);
    let (ok, out) = run(&data, &list, &["add", "demo", "waf"]);
    assert!(ok, "{out}");
    for part in ["api.example.com", "dns demo <api token>", "waf is built in"] {
        assert!(out.contains(part), "{out}");
    }
    assert!(site("demo token").0);
    let (ok, why) = site("demo");
    assert!(!ok && why.contains("dns demo <api token>"), "{why}");
    assert!(run(&data, &list, &["plugins"]).1.contains("✓ demo"));

    assert!(run(&data, &list, &["remove", "demo"]).0);
    assert!(!run(&data, &list, &["remove", "demo"]).0);
    assert!(!run(&data, &list, &["remove", "../plugins/demo"]).0);
    assert!(!site("demo token").0);
    // a file of your own
    let own = dir.path().join("mine.wasm");
    std::fs::write(&own, &w).unwrap();
    let (ok, out) = run(&data, &list, &["add", own.to_str().unwrap()]);
    assert!(ok && out.contains("nobody has reviewed"), "{out}");
    assert!(site("demo token").0);
}

/// The way of a record, with a plugin from outside: `PLUGIN=x.wasm ARGS=a,b BASE=http://…`.
#[tokio::test]
#[ignore = "needs a plugin and a server, see docs/plugins.md"]
async fn a_real_plugin() {
    nginr::init_crypto();
    let var = |k: &str| std::env::var(k).unwrap();
    let p = Arc::new(Plugin::load(&std::fs::read(var("PLUGIN")).unwrap()).unwrap());
    let args: Vec<String> = var("ARGS").split(',').map(str::to_string).collect();
    let base = std::env::var("BASE").ok();
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let name = std::env::var("NAME").unwrap_or("_acme-challenge.example.com".into());
    let mut task = json!({"name": name, "value": "nginr-test", "args": args, "now": now});
    let state = p.call("present", task.clone(), base.clone()).await.unwrap();
    task["state"] = state;
    p.call("cleanup", task, base).await.unwrap();
}
