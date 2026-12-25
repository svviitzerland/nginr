//! HTTP/2 header compression.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| nginr::fast::hpack::fuzz(data));
