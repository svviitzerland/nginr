//! Whole HTTP/2 connections, from the first frame after the preface.
#![no_main]
mod conn;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut all = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec();
    all.extend_from_slice(data);
    let (out, _) = conn::run(&all, usize::MAX, true);
    // what comes back is a row of whole frames
    let mut at = 0;
    while at < out.len() {
        assert!(at + 9 <= out.len(), "half a frame header");
        let n = u32::from_be_bytes([0, out[at], out[at + 1], out[at + 2]]) as usize;
        assert!(at + 9 + n <= out.len(), "half a frame");
        at += 9 + n;
    }
});
