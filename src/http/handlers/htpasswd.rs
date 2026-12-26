//! Password hashes as `htpasswd` and `openssl passwd` make them, so that the users of
//! somebody who moves here can come along. bcrypt is the one to use for new ones.

use aws_lc_rs::digest::{self, Algorithm, SHA256, SHA512};
use base64::Engine;

/// More than anybody types. These hashes take longer the longer the password is.
const LONGEST: usize = 256;
const ALPHABET: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Whether this is a hash that `verify` can check.
pub fn known(hash: &str) -> bool {
    let salted = |rest: &str| rest.rsplit_once('$').is_some_and(|(_, h)| !h.is_empty());
    match hash.split_once('$') {
        Some(("", rest)) => {
            ["2a$", "2b$", "2x$", "2y$"]
                .iter()
                .any(|k| rest.starts_with(k))
                || ["apr1$", "1$", "5$", "6$"]
                    .iter()
                    .any(|k| rest.strip_prefix(k).is_some_and(salted))
        }
        _ => hash.starts_with("{SHA}"),
    }
}

/// How long a check takes, only good to compare two of them.
pub fn effort(hash: &str) -> u64 {
    let mut parts = hash.split('$').skip(1);
    let (kind, next) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    match kind {
        "" => 0,
        "apr1" | "1" => 1,
        "5" | "6" => match next.strip_prefix("rounds=") {
            Some(n) => n.parse::<u64>().unwrap_or(5000) / 500,
            None => 10,
        },
        _ => 100 << next.parse::<u32>().unwrap_or(10).clamp(4, 31),
    }
}

pub fn verify(pass: &str, hash: &str) -> bool {
    if hash.starts_with("$2") {
        return bcrypt::verify(pass, hash).unwrap_or(false);
    }
    let made = match pass.len() > LONGEST {
        true => None,
        false => make(pass.as_bytes(), hash),
    };
    made.is_some_and(|m| {
        aws_lc_rs::constant_time::verify_slices_are_equal(m.as_bytes(), hash.as_bytes()).is_ok()
    })
}

/// The whole hash of `pass`, with the kind and the salt of `like`.
fn make(pass: &[u8], like: &str) -> Option<String> {
    if like.starts_with("{SHA}") {
        let sum = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, pass);
        let sum = base64::engine::general_purpose::STANDARD.encode(sum);
        return Some(format!("{{SHA}}{sum}"));
    }
    let (kind, rest) = like.strip_prefix('$')?.split_once('$')?;
    let (salt, _) = rest.rsplit_once('$')?;
    match kind {
        "apr1" | "1" => {
            let salt = &salt.as_bytes()[..salt.len().min(8)];
            let sum = md5_crypt(pass, salt, format!("${kind}$").as_bytes());
            Some(format!("${kind}${}${sum}", std::str::from_utf8(salt).ok()?))
        }
        "5" => sha_crypt(&SHA256, pass, salt).map(|h| format!("$5${h}")),
        "6" => sha_crypt(&SHA512, pass, salt).map(|h| format!("$6${h}")),
        _ => None,
    }
}

/// Three bytes as four letters, the lowest bits first.
fn letters(out: &mut String, bytes: [u8; 3], n: usize) {
    let mut v = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
    for _ in 0..n {
        out.push(ALPHABET[(v & 63) as usize] as char);
        v >>= 6;
    }
}

fn md5_crypt(pass: &[u8], salt: &[u8], magic: &[u8]) -> String {
    let inner = md5::compute([pass, salt, pass].concat());
    let mut all = [pass, magic, salt].concat();
    all.extend(inner.iter().cycle().take(pass.len()));
    let mut n = pass.len();
    while n > 0 {
        all.push(if n & 1 == 1 { 0 } else { pass[0] });
        n >>= 1;
    }
    let mut sum = md5::compute(&all).0;
    for i in 0..1000 {
        all.clear();
        all.extend(if i % 2 == 1 { pass } else { &sum });
        if i % 3 != 0 {
            all.extend(salt);
        }
        if i % 7 != 0 {
            all.extend(pass);
        }
        all.extend(if i % 2 == 1 { &sum } else { pass });
        sum = md5::compute(&all).0;
    }
    let mut out = String::new();
    for [a, b, c] in [[0, 6, 12], [1, 7, 13], [2, 8, 14], [3, 9, 15], [4, 10, 5]] {
        letters(&mut out, [sum[a], sum[b], sum[c]], 4);
    }
    letters(&mut out, [0, 0, sum[11]], 2);
    out
}

/// `salt` can say how many rounds, `rounds=9000$salt`.
fn sha_crypt(of: &'static Algorithm, pass: &[u8], salt: &str) -> Option<String> {
    let (rounds, name) = match salt.strip_prefix("rounds=") {
        Some(r) => r.split_once('$')?,
        None => ("", salt),
    };
    let told = !rounds.is_empty();
    let rounds = match told {
        true => rounds.parse::<u32>().ok()?.clamp(1000, 999_999_999),
        false => 5000,
    };
    let salt = &name.as_bytes()[..name.len().min(16)];
    let sum = |parts: &[&[u8]]| {
        let mut c = digest::Context::new(of);
        parts.iter().for_each(|p| c.update(p));
        c.finish()
    };
    let fill = |from: &[u8], n: usize| from.iter().copied().cycle().take(n).collect::<Vec<u8>>();

    let b = sum(&[pass, salt, pass]);
    let mut a = [pass, salt].concat();
    a.extend(fill(b.as_ref(), pass.len()));
    let mut n = pass.len();
    while n > 0 {
        a.extend(if n & 1 == 1 { b.as_ref() } else { pass });
        n >>= 1;
    }
    let mut a = sum(&[&a]);
    let p = fill(sum(&[&pass.repeat(pass.len())]).as_ref(), pass.len());
    let s = fill(
        sum(&[&salt.repeat(16 + a.as_ref()[0] as usize)]).as_ref(),
        salt.len(),
    );
    for i in 0..rounds {
        let none: &[u8] = &[];
        a = sum(&[
            if i % 2 == 1 { &p } else { a.as_ref() },
            if i % 3 != 0 { &s } else { none },
            if i % 7 != 0 { &p } else { none },
            if i % 2 == 1 { a.as_ref() } else { &p },
        ]);
    }

    let a = a.as_ref();
    let mut out = match told {
        true => format!("rounds={rounds}$"),
        false => String::new(),
    };
    out += std::str::from_utf8(salt).ok()?;
    out.push('$');
    // each group starts at another third
    let (third, turn) = match a.len() {
        32 => (10, 2),
        _ => (21, 1),
    };
    for i in 0..third {
        let at = |k: usize| a[i + third * ((k + turn * i) % 3)];
        letters(&mut out, [at(0), at(1), at(2)], 4);
    }
    match a.len() {
        32 => letters(&mut out, [0, a[31], a[30]], 3),
        _ => letters(&mut out, [0, 0, a[63]], 2),
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_openssl_makes_them() {
        for (pass, hash) in [
            ("test", "$apr1$8KJSf31p$312FIBNd7FZJpbN5f/jis/"),
            ("test", "$1$ab$GR5WgfqnahyU5qOIirFwN0"),
            (
                "test",
                "$5$saltsalt$q6kNPzk9GPb3dpYKO2TUS45z2kiVxsUVz7eWVJcih.0",
            ),
            (
                "test",
                "$6$0123456789abcdef$vNATSYYTivQfXwPTUT4q.sRFLs/sgxDXaPipzRlX3WOO4r1NcR.Og5OoU2Cd2agm1WA3pCJ30JU4EKMxpZaDy/",
            ),
            ("a", "$apr1$8KJSf31p$DdgoxJDxCanGO9PBKZ72T."),
            ("a", "$1$ab$NM4FR4Dl/CzoTSJTd3YJ3."),
            (
                "a",
                "$5$saltsalt$Mtm6KOxb.PwaKES1sp80SDYOu1T0RdwsBVakhLiqA64",
            ),
            (
                "a",
                "$6$0123456789abcdef$qn2kMgR/Cs9pZI2hZfok3cbi0oHyRjH7NUyfGhPKp6EBvlZWbL3JMmASYlyEBxhP4jB3zti0119AKDkHdAVHI0",
            ),
            ("", "$apr1$8KJSf31p$Ao.sDKJqXKRpLWeHnvoDk1"),
            ("", "$1$ab$rn6aQS/o7141mj179E/zA."),
            (
                "pass word with ünicode",
                "$apr1$8KJSf31p$e90NidMWmTb.zbLVKg6qM.",
            ),
            ("pass word with ünicode", "$1$ab$ZC72JKwSe81j3S4jcp2Ug1"),
            (
                "pass word with ünicode",
                "$5$saltsalt$KBiMaQZGbDefBxbr2aIcUJ2RUo2fv5K0UEdTnnuXdT0",
            ),
            (
                "pass word with ünicode",
                "$6$0123456789abcdef$PzsoBD7R4l4dY18iBa1uKJg9mc756RFk9IabZqcGiZY7gPr/nREacr5zDUu.PV3SOwRe7OgLo9Q6ASK/XMpfX1",
            ),
            (
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "$apr1$8KJSf31p$OJjVM6RmfTFyQ.Ccz/4yK0",
            ),
            (
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "$1$ab$xYxcg6Ku8Fq4wHdUunBv1.",
            ),
            (
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "$5$saltsalt$fSdtAAr549Wx1h7lL66XTpgqF.cls5UHCOgn4sOxZf6",
            ),
            (
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "$6$0123456789abcdef$r.WKz9Zdhlwekw/UyTW6q4PAxAW.u5FxW4z3fqHeN9nQyIvCxGuXjJKP5hViHouec.zpNMalGUgH9zznbtuBL/",
            ),
            (
                "0123456789abcdef0123456789abcdef",
                "$apr1$8KJSf31p$e4ZF0VHu/evjMiYzLpEpI.",
            ),
            (
                "0123456789abcdef0123456789abcdef",
                "$1$ab$2ofKIuzNSZHyKhenhrjqO0",
            ),
            (
                "0123456789abcdef0123456789abcdef",
                "$5$saltsalt$UhI6q1NR5XzmPrc0H0.FoDb6RTslY9MOjyzQ8QkWoQ6",
            ),
            (
                "0123456789abcdef0123456789abcdef",
                "$6$0123456789abcdef$OK/FLDRBojeJSmwZhnZA87u7vz9xD2h82Gs5buDQX4ouJtrsUDCereXzAMWZuV69g3qD40hUqwNjFbu5Ody1a/",
            ),
            ("test", "{SHA}qUqP5cyxm6YcTAhz05Hph5gvu9M="),
            (
                "test",
                "$5$saltsalt$q6kNPzk9GPb3dpYKO2TUS45z2kiVxsUVz7eWVJcih.0",
            ),
            (
                "a",
                "$5$saltsalt$Mtm6KOxb.PwaKES1sp80SDYOu1T0RdwsBVakhLiqA64",
            ),
            (
                "pass word with ünicode",
                "$5$saltsalt$KBiMaQZGbDefBxbr2aIcUJ2RUo2fv5K0UEdTnnuXdT0",
            ),
            (
                "0123456789abcdef0123456789abcdef",
                "$5$saltsalt$UhI6q1NR5XzmPrc0H0.FoDb6RTslY9MOjyzQ8QkWoQ6",
            ),
            (
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "$5$saltsalt$fSdtAAr549Wx1h7lL66XTpgqF.cls5UHCOgn4sOxZf6",
            ),
            (
                "test",
                "$6$0123456789abcdef$vNATSYYTivQfXwPTUT4q.sRFLs/sgxDXaPipzRlX3WOO4r1NcR.Og5OoU2Cd2agm1WA3pCJ30JU4EKMxpZaDy/",
            ),
            (
                "a",
                "$6$0123456789abcdef$qn2kMgR/Cs9pZI2hZfok3cbi0oHyRjH7NUyfGhPKp6EBvlZWbL3JMmASYlyEBxhP4jB3zti0119AKDkHdAVHI0",
            ),
            (
                "pass word with ünicode",
                "$6$0123456789abcdef$PzsoBD7R4l4dY18iBa1uKJg9mc756RFk9IabZqcGiZY7gPr/nREacr5zDUu.PV3SOwRe7OgLo9Q6ASK/XMpfX1",
            ),
            (
                "0123456789abcdef0123456789abcdef",
                "$6$0123456789abcdef$OK/FLDRBojeJSmwZhnZA87u7vz9xD2h82Gs5buDQX4ouJtrsUDCereXzAMWZuV69g3qD40hUqwNjFbu5Ody1a/",
            ),
            (
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "$6$0123456789abcdef$r.WKz9Zdhlwekw/UyTW6q4PAxAW.u5FxW4z3fqHeN9nQyIvCxGuXjJKP5hViHouec.zpNMalGUgH9zznbtuBL/",
            ),
            ("test", "$5$a$XUEyXVPvO2gvfDaIJCcYNx6fsJHR8SBvtXXEySeiqJB"),
            ("a", "$5$a$.s5Z346gLKcvN0gGfs.GETSyHGB3qrQSAqfZ28vBhR3"),
            (
                "pass word with ünicode",
                "$5$a$eyYDEhMkMF6x7IRSX/hP8GdbuxQXhlWPvIKv0duSjP4",
            ),
            (
                "0123456789abcdef0123456789abcdef",
                "$5$a$9REliS8F3lqPCS47BgtvRZmKVau55xVxp8xY3M44vi3",
            ),
            (
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "$5$a$kItaUTIBDLrntZERW/F36APHAf6KCwS8CaXd9J8zuFB",
            ),
            (
                "test",
                "$6$b$xpFRroCtPPgRP7vB7dqWoiSXLLxwl1NG7mKDf.PaYT/Bs1gn/yfw/1I1qWEGeKWd16ydbqceu7dt90R7QWH86/",
            ),
            (
                "a",
                "$6$b$gGrypGsRGH2Oyy7L7rke3Ap0GG5p/DwKrFOwpBXEy0ZV9TFmIGVMQjcmf4ZUJ2VERdPyNfcAl5Fo0lxKW.2Vx/",
            ),
            (
                "pass word with ünicode",
                "$6$b$z4dk0iWlM7ZU7kZXRK.4fVJTsjPLI9vL.mT3A41XaIA2zdNfJJWU.E/gIEPXobZHh4g3vP3MbCSDLmAj5DqkJ.",
            ),
            (
                "0123456789abcdef0123456789abcdef",
                "$6$b$RCrTlfe/0RVZ3WX7lcxACcDJPx8VULEIQT.VJhEqMDLVoc1eSgI0gCdY56PZgiMfZeBvQzA.Q8o2v.6yzPWHA/",
            ),
            (
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "$6$b$nZKOxY9RbYzG9J/Ur.uCQC4prdFR2bn/cVMAt4NHP1S3Qy/bR6OnGd6SB.0EP3IQLpjfAufo0mVPJwkdbFscO.",
            ),
            (
                "Hello world!",
                "$5$rounds=10000$saltstring$zY4WhW6dya5uGVNotd0y2Lk.E4rItnX94Q0R1OCQl40",
            ),
            (
                "Hello world!",
                "$6$rounds=1400$anotherlong$Tzm4.oGwHn03ng9j.Hu0ZU5icjz.zUx8jlEowS61O9XdygD027lEjVftqbbcGSwq2y3C3/3ZfQKUVJl5jxiIH/",
            ),
        ] {
            assert!(known(hash), "{hash}");
            assert!(
                verify(pass, hash),
                "{pass} {hash} {:?}",
                make(pass.as_bytes(), hash)
            );
            assert!(!verify(&format!("{pass}x"), hash));
            assert!(!verify("", hash) || pass.is_empty());
        }
        for no in ["", "test", "$apr1$x", "$7$a$b", "$apr1$x$", "rl0uE8lEhYTzs"] {
            assert!(!known(no), "{no}");
            assert!(!verify("test", no), "{no}");
        }
        assert!(!verify(&"x".repeat(5000), "$6$ab$x"));
    }
}
