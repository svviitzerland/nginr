//! The HTTP/1 request head parser.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| nginr::fast::fuzz_head(data));
