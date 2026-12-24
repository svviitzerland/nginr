//! TLS: SNI certificate store, local CA for internal names, and ACME automation.

pub mod acme;
pub mod dns;
pub mod internal;

use arc_swap::ArcSwap;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, LazyLock};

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

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CertStore")
    }
}

impl CertStore {
    pub fn insert(&self, names: &[String], ck: Arc<CertifiedKey>) {
        self.certs.rcu(|cur| {
            let mut c = (**cur).clone();
            for n in names {
                let n = n.to_ascii_lowercase();
                if c.default.as_ref().is_none_or(|(d, _)| *d == n) {
                    c.default = Some((n.clone(), ck.clone()));
                }
                if let Some(base) = n.strip_prefix("*.") {
                    c.wildcard.insert(base.to_string(), ck.clone());
                } else {
                    c.exact.insert(n, ck.clone());
                }
            }
            c
        });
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
            Some(n) => self.lookup(n).or_else(|| {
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

static TLS_H2: LazyLock<Arc<rustls::ServerConfig>> = LazyLock::new(|| build_server_config(true));
static TLS_H1: LazyLock<Arc<rustls::ServerConfig>> = LazyLock::new(|| build_server_config(false));

/// Shared server config (one session cache for resumption across all connections).
pub fn server_config(h2: bool) -> Arc<rustls::ServerConfig> {
    if h2 { TLS_H2.clone() } else { TLS_H1.clone() }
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

fn build_server_config(h2: bool) -> Arc<rustls::ServerConfig> {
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
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS versions")
        .with_no_client_auth()
        .with_cert_resolver(STORE.clone());
    cfg.alpn_protocols = if h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    cfg.max_early_data_size = 0;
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
    Ok(Arc::new(CertifiedKey::new(certs, signing)))
}

pub fn load_manual(cert: &Path, key: &Path) -> Result<Arc<CertifiedKey>, String> {
    let c = std::fs::read(cert).map_err(|e| format!("reading {}: {e}", cert.display()))?;
    let k = std::fs::read(key).map_err(|e| format!("reading {}: {e}", key.display()))?;
    certified_key_from_pem(&c, &k)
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
