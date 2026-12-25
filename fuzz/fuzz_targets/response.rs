//! What an upstream answers: the head the relay writes from it, and a chunked body.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    nginr::proxy::fast::fuzz_response(data);
    nginr::proxy::fast::fuzz_chunked(data);
});
