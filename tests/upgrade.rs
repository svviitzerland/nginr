//! `nginr upgrade` with the real binary: the new process has to take over everything,
//! the admin API included, or the next reload and upgrade have nobody to talk to.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

mod common;
use common::free_port;

/// Copied by a process of its own. A file that this one has open for writing is passed on to
/// whatever another test starts at that moment, and Linux does not run it until that is over.
fn install(bin: &std::path::Path) {
    let cp = Command::new("cp")
        .arg(env!("CARGO_BIN_EXE_nginr"))
        .arg(bin)
        .status();
    assert!(cp.unwrap().success());
}

/// Leaves no server behind when a test fails: whoever has the admin API is told to stop.
struct Stop(String);

impl Drop for Stop {
    fn drop(&mut self) {
        let _ = Command::new(env!("CARGO_BIN_EXE_nginr"))
            .args(["stop", "--address", &self.0])
            .output();
    }
}

fn get(port: u16) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

#[test]
fn upgrade_twice() {
    let d = tempfile::tempdir().unwrap();
    let (admin, site) = (free_port(), free_port());
    let conf = d.path().join("Nginrfile");
    std::fs::write(
        &conf,
        format!(
            "{{\n\tadmin localhost:{admin}\n\tstorage {}\n}}\n:{site} {{\n\trespond hello\n}}\n",
            d.path().display()
        ),
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_nginr");
    let address = format!("localhost:{admin}");
    let _stop = Stop(address.clone());
    let ctl = |cmd: &str| {
        Command::new(bin)
            .args([cmd, "--address", &address])
            .output()
            .unwrap()
    };
    let wait = |up: bool| {
        for _ in 0..100 {
            if ctl("health").status.success() == up {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("admin API up: expected {up}");
    };
    let mut first = Command::new(bin)
        .arg("run")
        .arg("--config")
        .arg(&conf)
        .spawn()
        .unwrap();
    wait(true);
    let out = ctl("upgrade");
    assert!(out.status.success());
    // the first process is our child: it has to end by itself
    assert!(first.wait().unwrap().success());
    wait(true);
    assert!(get(site).ends_with("hello"));
    assert!(ctl("upgrade").status.success());
    std::thread::sleep(Duration::from_millis(500));
    wait(true);
    assert!(get(site).ends_with("hello"));
    assert!(ctl("stop").status.success());
    wait(false);
}

/// The program file is replaced, which is what an upgrade is for. Whoever is connected stays
/// connected for longer than a stop would allow, and a stop afterwards ends both processes.
#[test]
fn upgrade_keeps_tunnels() {
    tunnel_through(1);
}

#[test]
fn another_upgrade_keeps_them_too() {
    tunnel_through(2);
}

/// All of a head, however many pieces it comes in.
fn head(s: &mut TcpStream) -> Vec<u8> {
    let (mut all, mut b) = (Vec::new(), [0]);
    while !all.ends_with(b"\r\n\r\n") && matches!(s.read(&mut b), Ok(1)) {
        all.push(b[0]);
    }
    all
}

fn tunnel_through(upgrades: usize) {
    let d = tempfile::tempdir().unwrap();
    let app = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let up = app.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in app.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
                let mut b = [0; 4096];
                head(&mut s);
                let _ = s.write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n",
                );
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 || s.write_all(&b[..n]).is_err() {
                        return;
                    }
                }
            });
        }
    });
    let (admin, site) = (free_port(), free_port());
    let conf = d.path().join("Nginrfile");
    std::fs::write(
        &conf,
        format!(
            "{{\n\tadmin localhost:{admin}\n\tgrace_period 1s\n\tstorage {}\n}}\n:{site} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n",
            d.path().display()
        ),
    )
    .unwrap();
    let bin = d.path().join("nginr");
    install(&bin);
    let address = format!("localhost:{admin}");
    let _stop = Stop(address.clone());
    let ctl = |cmd: &str| {
        Command::new(env!("CARGO_BIN_EXE_nginr"))
            .args([cmd, "--address", &address])
            .output()
            .unwrap()
    };
    let wait = |up: bool| {
        for _ in 0..200 {
            if ctl("health").status.success() == up {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("admin API up: expected {up}");
    };
    let mut first = Command::new(&bin)
        .arg("run")
        .arg("--config")
        .arg(&conf)
        .spawn()
        .unwrap();
    wait(true);
    let mut c = TcpStream::connect(("127.0.0.1", site)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    c.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
        .unwrap();
    let mut b = [0; 10];
    assert!(head(&mut c).starts_with(b"HTTP/1.1 101"));

    // a config that does not work: the command says so and nothing has changed
    let good = std::fs::read_to_string(&conf).unwrap();
    std::fs::write(&conf, "broken {{{").unwrap();
    let out = ctl("upgrade");
    assert!(!out.status.success(), "{out:?}");
    std::fs::write(&conf, good).unwrap();
    std::fs::remove_file(&bin).unwrap();
    install(&bin);
    for _ in 0..upgrades {
        wait(true);
        let out = ctl("upgrade");
        assert!(out.status.success(), "{out:?}");
        std::thread::sleep(Duration::from_secs(3));
        let over = first.try_wait().unwrap();
        assert!(over.is_none(), "ended with a tunnel open");
        c.write_all(b"still here").unwrap();
        c.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"still here");
    }
    if upgrades > 1 {
        // nothing is left to wait for
        drop(c);
    }

    wait(true);
    assert!(ctl("stop").status.success());
    for _ in 0..100 {
        if let Some(st) = first.try_wait().unwrap() {
            assert!(st.success());
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = first.kill();
    panic!("the first process did not end");
}
