//! The nginx.conf converter. What it writes must be a config this server can read.
#![no_main]
libfuzzer_sys::fuzz_target!(|src: &str| {
    if src.contains("import") || src.contains("{$") {
        return;
    }
    if let Ok(c) = nginr::nginx_import::convert(src) {
        let r = nginr::config::parser::parse_str(&c.nginrfile, "fuzz", std::path::Path::new("."));
        if let Err(e) = r {
            panic!("{e}\n{}", c.nginrfile);
        }
    }
});
