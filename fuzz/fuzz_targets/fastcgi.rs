//! Records from a FastCGI server.
#![no_main]
use std::sync::LazyLock;
use tokio::runtime::{Builder, Runtime};

static RT: LazyLock<Runtime> =
    LazyLock::new(|| Builder::new_current_thread().enable_all().build().unwrap());

libfuzzer_sys::fuzz_target!(|data: &[u8]| RT.block_on(nginr::proxy::fastcgi::fuzz(data)));
