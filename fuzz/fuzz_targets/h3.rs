#![no_main]
use libfuzzer_sys::fuzz_target;

// The frames of HTTP/3 and the header blocks in them.
fuzz_target!(|data: &[u8]| {
    nginr::fast::h3::fuzz(data);
    nginr::fast::qpack::fuzz(data);
});
