//! TLS: SNI certificate store, local CA for internal names, and ACME automation.

pub mod acme;
pub mod client_auth;
pub mod dns;
pub mod internal;
pub mod ondemand;

use crate::config::build::Runtime;
use arc_swap::ArcSwap;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, LazyLock};

/// Stands for every name that has no certificate of its own.
pub const ANY: &str = "*";

#[derive(Default, Clone)]
struct Certs {
    exact: HashMap<String, Arc<CertifiedKey>>,
    wildcard: HashMap<String, Arc<CertifiedKey>>, // key: "example.com" for *.example.com
    /// For clients that send no name, or one we do not have: the name it belongs to.
    default: Option<(String, Arc<CertifiedKey>)>,
}

/// Process-wide SNI store. Certificates can be swapped in at any time (ACME renewals)
/// without touching listeners or dropping connections.
pub struct CertStore {
    certs: ArcSwap<Certs>,
}

pub static STORE: LazyLock<Arc<CertStore>> = LazyLock::new(|| {
    Arc::new(CertStore {
        certs: ArcSwap::from_pointee(Certs::default()),
    })
});

/// The names of the config whose certificate is not from the local authority.
static OUTSIDE: LazyLock<parking_lot::Mutex<std::collections::BTreeSet<String>>> =
    LazyLock::new(Default::default);

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CertStore")
    }
}

impl Certs {
    fn insert(&mut self, name: &str, ck: &Arc<CertifiedKey>) {
        let n = name.to_ascii_lowercase();
        if self.default.as_ref().is_none_or(|(d, _)| *d == n) {
            self.default = Some((n.clone(), ck.clone()));
        }
        if let Some(base) = n.strip_prefix("*.") {
            self.wildcard.insert(base.to_string(), ck.clone());
        } else {
            self.exact.insert(n, ck.clone());
        }
    }

    fn remove(&mut self, name: &str) {
        let n = name.to_ascii_lowercase();
        if self.default.as_ref().is_some_and(|(d, _)| *d == n) {
            self.default = None;
        }
        match n.strip_prefix("*.") {
            Some(base) => self.wildcard.remove(base),
            None => self.exact.remove(&n),
        };
    }
}

/// The certificates of a config that is about to be used. Whatever can go wrong with them
/// has gone wrong before this exists, and nothing has changed until it is put to use.
pub struct Prepared {
    ready: Vec<(String, Arc<CertifiedKey>)>,
    /// Names the config before it had and this one has not.
    gone: Vec<String>,
    internal: Vec<String>,
    outside: std::collections::BTreeSet<String>,
    /// Those the local authority has just signed.
    signed: HashSet<String>,
    first: Option<String>,
}

fn names(c: &crate::config::build::CertPlan) -> impl Iterator<Item = &String> {
    let manual = c.manual.iter().flat_map(|m| &m.0);
    manual.chain(&c.acme).chain(&c.internal)
}

/// Whether the certificates that are files can be used.
pub fn check(rt: &Runtime) -> Result<(), String> {
    let mut files = rt.certs.manual.iter();
    files.try_for_each(|(_, cert, key)| load_manual(cert, key).map(drop))
}

/// Load the certificates `rt` needs. `old` is the config in use so far.
pub fn prepare(rt: &Runtime, old: Option<&Runtime>) -> Result<Prepared, String> {
    let certs = &rt.certs;
    let needs_internal = !certs.internal.is_empty() || !certs.acme.is_empty();
    if needs_internal || rt.listeners.values().any(|l| l.tls || l.signs()) {
        internal::init(&rt.global.storage)?;
    }
    let mut ready = Vec::new();
    for (names, cert, key) in &certs.manual {
        let ck = load_manual(cert, key)?;
        ready.extend(names.iter().map(|n| (n.clone(), ck.clone())));
    }
    let acme = acme::AcmeCfg::of(rt);
    for d in &certs.acme {
        if let Some((ck, _)) = acme::stored(&acme, d) {
            ready.push((d.clone(), ck));
        }
    }
    let covered = |n: &String| {
        let wild = n.split_once('.').map(|(_, base)| format!("*.{base}"));
        ready
            .iter()
            .any(|(have, _)| have == n || Some(have) == wild.as_ref())
    };
    let mut signed = Vec::new();
    for n in &certs.internal {
        if !internal::is_fresh(n) && !covered(n) {
            signed.push((n.clone(), internal::issue(std::slice::from_ref(n))?));
        }
    }
    let now: HashSet<&String> = names(certs).collect();
    let gone = old.map_or(Vec::new(), |o| {
        let gone = names(&o.certs).filter(|n| !now.contains(n));
        gone.cloned().collect()
    });
    Ok(Prepared {
        signed: signed.iter().map(|(n, _)| n.clone()).collect(),
        ready: ready.into_iter().chain(signed).collect(),
        gone,
        internal: certs.internal.clone(),
        outside: (certs.manual.iter().flat_map(|m| &m.0).chain(&certs.acme))
            .map(|n| n.to_ascii_lowercase())
            .collect(),
        first: names(certs)
            .find(|n| *n == ANY)
            .or(names(certs).next())
            .cloned(),
    })
}

impl Prepared {
    pub fn commit(self) {
        STORE.certs.rcu(|cur| {
            let mut c = (**cur).clone();
            self.gone.iter().for_each(|n| c.remove(n));
            self.ready.iter().for_each(|(n, ck)| c.insert(n, ck));
            c
        });
        let others = self.ready.iter().map(|(n, _)| n).chain(&self.gone);
        internal::signed(others, &self.signed);
        internal::set_on_demand(&self.internal);
        *OUTSIDE.lock() = self.outside;
        if let Some(n) = &self.first {
            STORE.set_default(n);
        }
    }
}

impl CertStore {
    pub fn insert(&self, names: &[String], ck: Arc<CertifiedKey>) {
        let strange = names.iter().any(|n| ondemand::is(n));
        self.certs.rcu(|cur| {
            let mut c = (**cur).clone();
            names.iter().for_each(|n| c.insert(n, &ck));
            // unless the config has made this name the default one
            let chosen = |(d, _): &(String, _)| names.iter().any(|n| n.eq_ignore_ascii_case(d));
            if strange && !cur.default.as_ref().is_some_and(chosen) {
                c.default = cur.default.clone();
            }
            c
        });
    }

    fn has_exact(&self, name: &str) -> bool {
        let c = self.certs.load();
        match name.strip_prefix("*.") {
            Some(base) => c.wildcard.contains_key(base),
            None => c.exact.contains_key(name),
        }
    }

    /// Make a name of the current config the default one.
    pub fn set_default(&self, name: &str) {
        let name = name.to_ascii_lowercase();
        if let Some(ck) = self.lookup(&name) {
            self.certs.rcu(|cur| {
                let mut c = (**cur).clone();
                c.default = Some((name.clone(), ck.clone()));
                c
            });
        }
    }

    fn default_cert(&self) -> Option<Arc<CertifiedKey>> {
        self.certs.load().default.as_ref().map(|(_, ck)| ck.clone())
    }

    pub fn has(&self, name: &str) -> bool {
        self.lookup(name).is_some()
    }

    fn lookup(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        let c = self.certs.load();
        let name = name.to_ascii_lowercase();
        if let Some(k) = c.exact.get(&name) {
            return Some(k.clone());
        }
        if let Some((_, base)) = name.split_once('.')
            && let Some(k) = c.wildcard.get(base)
        {
            return Some(k.clone());
        }
        None
    }

    /// From when until when the certificates of the config are good, in seconds since 1970.
    /// Without those of the local authority, which are short and never a matter for anybody.
    pub fn lives(&self) -> Vec<(String, i64, i64)> {
        let c = self.certs.load();
        let mut out = Vec::new();
        for n in OUTSIDE.lock().iter() {
            let ck = match n.strip_prefix("*.") {
                Some(base) => c.wildcard.get(base),
                None => c.exact.get(n),
            };
            let Some(der) = ck.and_then(|c| c.cert.first()) else {
                continue;
            };
            if let Ok((_, x)) = x509_parser::parse_x509_certificate(der) {
                let v = x.validity();
                out.push((n.clone(), v.not_before.timestamp(), v.not_after.timestamp()));
            }
        }
        out
    }

    pub fn names(&self) -> Vec<String> {
        let c = self.certs.load();
        let mut v: Vec<String> = c.exact.keys().cloned().collect();
        v.extend(c.wildcard.keys().map(|k| format!("*.{k}")));
        v.sort();
        v
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match hello.server_name() {
            Some(n) => self.lookup(n).or_else(|| self.lookup(ANY)).or_else(|| {
                // Unknown name on an internal-CA host: mint one on the fly (local dev convenience)
                if internal::allowed_on_demand(n) {
                    internal::on_demand(n)
                } else {
                    self.default_cert()
                }
            }),
            None => self.default_cert(),
        }
    }
}

static TLS_H2: LazyLock<Arc<rustls::ServerConfig>> =
    LazyLock::new(|| build_server_config(true, None));
static TLS_H1: LazyLock<Arc<rustls::ServerConfig>> =
    LazyLock::new(|| build_server_config(false, None));

/// Shared server config (one session cache for resumption across all connections).
pub fn server_config(h2: bool) -> Arc<rustls::ServerConfig> {
    if h2 { TLS_H2.clone() } else { TLS_H1.clone() }
}

/// TLS for what is not HTTP: with this certificate, or with the one that the name has.
pub fn plain_config(cert: Option<Arc<CertifiedKey>>) -> Arc<rustls::ServerConfig> {
    let mut c = rustls::ServerConfig::clone(&TLS_H1);
    c.alpn_protocols = Vec::new();
    if let Some(ck) = cert {
        c.cert_resolver = Arc::new(rustls::sign::SingleCertAndKey::from(ck));
        // a session of another site must not be taken up here
        c.session_storage = rustls::server::ServerSessionMemoryCache::new(1024);
        if let Ok(t) = rustls::crypto::aws_lc_rs::Ticketer::new() {
            c.ticketer = t;
        }
    }
    Arc::new(c)
}

/// Gives the certificate of one name to everybody who asks for none that is here. Mail
/// programs often say no name at all.
#[derive(Debug)]
struct Named(String);

impl ResolvesServerCert for Named {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let asked = hello.server_name().and_then(|n| STORE.lookup(n));
        asked.or_else(|| STORE.lookup(&self.0))
    }
}

/// TLS for what is not HTTP, on a port that belongs to `name`.
pub fn named_config(name: &str) -> Arc<rustls::ServerConfig> {
    let mut c = rustls::ServerConfig::clone(&TLS_H1);
    c.alpn_protocols = Vec::new();
    c.cert_resolver = Arc::new(Named(name.to_string()));
    Arc::new(c)
}

/// TLS for QUIC: TLS 1.3 only, and without early data, which could be replayed.
pub fn quic_config() -> Arc<rustls::ServerConfig> {
    static QUIC: LazyLock<Arc<rustls::ServerConfig>> = LazyLock::new(|| {
        let mut c = rustls::ServerConfig::clone(&TLS_H2);
        c.alpn_protocols = vec![b"h3".to_vec()];
        Arc::new(c)
    });
    QUIC.clone()
}

fn build_server_config(
    h2: bool,
    clients: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
) -> Arc<rustls::ServerConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // Post-quantum hybrid first, then X25519 and P-256. rustls ranks secp384r1 above
    // X25519 no matter the provider order, so a client without ML-KEM would get a
    // HelloRetryRequest round trip plus slow P-384 math. Every client that offers P-384 also
    // offers X25519 or P-256, so leaving it out loses no one.
    {
        use rustls::crypto::aws_lc_rs::kx_group as kx;
        provider.kx_groups = vec![kx::X25519MLKEM768, kx::X25519, kx::SECP256R1];
    }
    let provider = Arc::new(provider);
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS versions");
    let checked = clients.is_some();
    let mut cfg = match clients {
        Some(v) => builder.with_client_cert_verifier(v),
        None => builder.with_no_client_auth(),
    }
    .with_cert_resolver(STORE.clone());
    cfg.alpn_protocols = if h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    cfg.max_early_data_size = 0;
    if checked {
        // Every connection shows its certificate again, so that one that has expired or
        // whose authority is gone does not go on with an old session.
        cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        cfg.send_tls13_tickets = 0;
        return Arc::new(cfg);
    }
    cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(64 * 1024);
    // Stateless resumption with rotating ticket keys: resumed handshakes skip the key
    // exchange and touch no shared cache.
    match rustls::crypto::aws_lc_rs::Ticketer::new() {
        Ok(t) => cfg.ticketer = t,
        Err(e) => tracing::warn!("TLS session tickets disabled: {e}"),
    }
    Arc::new(cfg)
}

pub fn certified_key_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<CertifiedKey>, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("parsing certificate: {e}"))?;
    if certs.is_empty() {
        return Err("no certificates found in PEM".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| format!("parsing key: {e}"))?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let signing = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| format!("unsupported key: {e}"))?;
    let ck = CertifiedKey::new(certs, signing);
    if let Err(e @ rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch)) =
        ck.keys_match()
    {
        return Err(format!("the key does not belong to the certificate ({e})"));
    }
    Ok(Arc::new(ck))
}

pub fn load_manual(cert: &Path, key: &Path) -> Result<Arc<CertifiedKey>, String> {
    let c = std::fs::read(cert).map_err(|e| format!("reading {}: {e}", cert.display()))?;
    let k = std::fs::read(key).map_err(|e| format!("reading {}: {e}", key.display()))?;
    certified_key_from_pem(&c, &k)
        .map_err(|e| format!("{} with {}: {e}", cert.display(), key.display()))
}

/// The names a certificate is for.
pub fn names_in(cert: &rustls::pki_types::CertificateDer) -> Option<Vec<String>> {
    let (_, c) = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
    let all = c.subject_alternative_name().ok()??;
    let all = all.value.general_names.iter().filter_map(|n| match n {
        x509_parser::extensions::GeneralName::DNSName(d) => Some(d.to_ascii_lowercase()),
        _ => None,
    });
    Some(all.collect())
}

/// Seconds until the leaf certificate in `pem` expires (negative if expired).
pub fn seconds_until_expiry(pem: &[u8]) -> Option<i64> {
    use rustls::pki_types::pem::PemObject;
    let der = rustls::pki_types::CertificateDer::pem_slice_iter(pem)
        .next()?
        .ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
    let not_after = cert.validity().not_after.timestamp();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    Some(not_after - now)
}
