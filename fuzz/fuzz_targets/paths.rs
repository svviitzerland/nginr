//! Paths, host names, addresses, durations and sizes.
#![no_main]
use nginr::http::{canonical_path, encode_path, strip_port, valid_host};
use nginr::util::{Cidr, IpSet, client_ip, parse_duration, parse_size};

libfuzzer_sys::fuzz_target!(|s: &str| {
    if s.starts_with('/') {
        let p = canonical_path(s);
        assert!(p.starts_with('/'));
        assert!(!p.contains("//"));
        assert!(!p.split('/').any(|x| x == ".." || x == "."), "{p}");
        // the encoded form means the same path
        assert_eq!(canonical_path(&encode_path(&p)), p);
    }
    nginr::http::handlers::file_server::fuzz(s);
    if valid_host(strip_port(s).as_bytes()) {
        assert!(!strip_port(s).contains(['/', '\\', '%', ' ']) && !strip_port(s).contains(".."));
    }
    if let Some(d) = parse_duration(s) {
        // it is added to clocks
        let _ = std::time::Instant::now() + d;
        let _ = std::time::SystemTime::now() + d;
    }
    let _ = parse_size(s);
    let nets: Vec<Cidr> = s.split_whitespace().filter_map(Cidr::parse).collect();
    let set = IpSet::new(&nets);
    for ip in ["10.1.2.3", "::1", "::ffff:192.168.1.1", "2001:db8::1"] {
        let ip = ip.parse().unwrap();
        assert_eq!(
            set.contains(ip),
            nets.iter().any(|c| c.contains(ip)),
            "{ip}"
        );
        client_ip(&nets, ip, [s.as_bytes()].into_iter());
    }
});
