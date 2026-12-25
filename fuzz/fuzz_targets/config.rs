//! The Nginrfile: reading it, laying it out again and building a server from it.
#![no_main]
use nginr::config::lexer::{Kind, format_source, tokenize};

/// Directives that read or write files, talk to other programs, or are slow on purpose.
const LEFT_OUT: [&str; 12] = [
    "import",
    "log",
    "storage",
    "crowdsec",
    "docker",
    "challenge",
    "waf",
    "ban",
    "rate_limit",
    "tls",
    "auth",
    "$",
];

fn words(src: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for t in tokenize(src, "fuzz").unwrap() {
        match t.kind {
            Kind::Word => out.push((t.text, t.quoted)),
            // blank lines may go
            Kind::Newline if out.last().is_none_or(|l| l.0 == "\n") => {}
            Kind::Newline => out.push(("\n".into(), false)),
            Kind::Eof => {}
        }
    }
    while out.last().is_some_and(|l| l.0 == "\n" && !l.1) {
        out.pop();
    }
    out
}

libfuzzer_sys::fuzz_target!(|src: &str| {
    if let Ok(f) = format_source(src, "fuzz") {
        assert_eq!(words(src), words(&f), "formatting changed the meaning");
        assert_eq!(
            format_source(&f, "fuzz").unwrap(),
            f,
            "formatting is not stable"
        );
    }
    if !LEFT_OUT.iter().any(|w| src.contains(w)) {
        let _ = nginr::config::build::load_str(src, "fuzz");
    }
});
