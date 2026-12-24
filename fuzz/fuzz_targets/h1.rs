//! Whole HTTP/1 connections. The answer may not depend on how the bytes were cut up.
#![no_main]
mod conn;

/// Dates move on between two runs.
fn undated(b: &[u8]) -> Vec<&[u8]> {
    b.split(|b| *b == b'\n')
        .filter(|l| !l.starts_with(b"Date: "))
        .collect()
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&piece, data)) = data.split_first() else {
        return;
    };
    let (a, left_a) = conn::run(data, usize::MAX, false);
    let (b, left_b) = conn::run(data, piece as usize, false);
    assert_eq!(undated(&a), undated(&b));
    assert_eq!(left_a, left_b);
});
