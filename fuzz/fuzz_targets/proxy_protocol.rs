//! The PROXY protocol header. An address that was read can be written and read again.
#![no_main]
use nginr::server::proxy_protocol::{header, read};
use std::sync::LazyLock;
use tokio::runtime::{Builder, Runtime};

static RT: LazyLock<Runtime> = LazyLock::new(|| Builder::new_current_thread().build().unwrap());

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    if let Ok(Some(a)) = RT.block_on(read(&mut rest)) {
        for v2 in [false, true] {
            let h = header(v2, a, a);
            let mut h = &h[..];
            assert_eq!(RT.block_on(read(&mut h)).unwrap(), Some(a));
            assert!(h.is_empty());
        }
    }
});
