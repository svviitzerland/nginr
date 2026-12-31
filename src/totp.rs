//! Codes of an authenticator app (TOTP, RFC 6238): six digits, a new one every 30 seconds.

use aws_lc_rs::hmac;

const LETTERS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
pub const STEP: u64 = 30;

/// A new secret as such an app takes it.
pub fn create() -> Result<String, String> {
    let mut b = [0u8; 20];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| "no random numbers")?;
    Ok(encode(&b))
}

/// Base32 without `=`. Full groups of five bytes only, which 20 bytes are.
fn encode(b: &[u8]) -> String {
    let group = |g: &[u8]| {
        let n = g.iter().fold(0u64, |n, b| n << 8 | *b as u64);
        (0..8)
            .rev()
            .map(move |i| LETTERS[(n >> (5 * i)) as usize & 31] as char)
    };
    b.chunks_exact(5).flat_map(group).collect()
}

fn decode(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut n, mut bits) = (Vec::new(), 0u32, 0);
    for c in s.bytes() {
        let v = LETTERS.iter().position(|l| *l == c)?;
        n = n << 5 | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
            n &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn code(key: &hmac::Key, step: u64) -> String {
    let t = hmac::sign(key, &step.to_be_bytes());
    let t = t.as_ref();
    let at = (t[19] & 15) as usize;
    let n = u32::from_be_bytes([t[at] & 127, t[at + 1], t[at + 2], t[at + 3]]);
    format!("{:06}", n % 1_000_000)
}

/// The step `given` belongs to, at `now` in seconds since 1970. A clock may be off by one
/// step. A step up to `last` was used already and does not count again.
pub fn check(secret: &str, given: &str, now: u64, last: u64) -> Option<u64> {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &decode(secret)?);
    let given: String = given.chars().filter(|c| !c.is_whitespace()).collect();
    let now = now / STEP;
    let mut found = None;
    for step in now.saturating_sub(1)..=now + 1 {
        let same = aws_lc_rs::constant_time::verify_slices_are_equal(
            code(&key, step).as_bytes(),
            given.as_bytes(),
        );
        if same.is_ok() && step > last {
            found = Some(step);
        }
    }
    found
}

/// What the app shows at `now`.
pub fn show(secret: &str, now: u64) -> Option<String> {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &decode(secret)?);
    Some(code(&key, now / STEP))
}

/// What the QR code says.
pub fn uri(name: &str, secret: &str) -> String {
    let name = percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC);
    format!("otpauth://totp/nginr:{name}?secret={secret}&issuer=nginr")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_in_the_rfc() {
        let secret = encode(b"12345678901234567890");
        assert_eq!(encode(b"fooba"), "MZXW6YTB"); // RFC 4648
        assert_eq!(decode(&secret).unwrap(), b"12345678901234567890");
        // the last six of the eight digits in RFC 6238, appendix B
        for (now, want) in [
            (59, "287082"),
            (1111111109, "081804"),
            (1234567890, "005924"),
            (20000000000, "353130"),
        ] {
            assert_eq!(check(&secret, want, now, 0), Some(now / 30), "{now}");
            assert_eq!(check(&secret, want, now + 30, 0), Some(now / 30));
            assert_eq!(check(&secret, want, now + 60, 0), None);
            assert_eq!(check(&secret, want, now, now / 30), None, "used");
        }
        let spaced = check(&secret, "287 082", 59, 0);
        assert_eq!(spaced, Some(1));
        for bad in ["", "28708", "2870820", "abcdef"] {
            assert_eq!(check(&secret, bad, 59, 0), None);
        }
    }
}
