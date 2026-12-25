//! Where Linux puts the program in memory is random. On ARM servers some places make the
//! processor run it slower, by up to 7% with HTTPS, for as long as the process lives. In
//! steps of 2 MB the part of the address that matters is always the same.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let is = |k: &str, v: &str| std::env::var(k).is_ok_and(|x| x == v);
    if is("CARGO_CFG_TARGET_OS", "linux") && is("CARGO_CFG_TARGET_ARCH", "aarch64") {
        println!("cargo:rustc-link-arg-bins=-Wl,-z,max-page-size=0x200000");
    }
}
