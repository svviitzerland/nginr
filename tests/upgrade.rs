//! `nginr upgrade` with the real binary: the new process has to take over everything,
//! the admin API included, or the next reload and upgrade have nobody to talk to.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

mod common;
use common::free_port;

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
