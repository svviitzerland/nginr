//! Sites that only answer to clients with a certificate (mTLS):
//!
//! ```text
//! tls cert.pem key.pem {
//!     client_auth {
//!         mode require_and_verify
//!         trust_pool file ca.pem
//!     }
//! }
//! ```
//!
//! The name in the handshake chooses the site and with it the authorities. The name in a
//! request can be another one, so a site checks once more that the connection it came over
//! was let in by its own rules.

use crate::config::parser::Node;
use aws_lc_rs::digest;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use std::sync::Arc;

/// Who a site lets in.
pub struct ClientAuth {
    id: [u8; 32],
    /// Without HTTP/2, and with it.
    configs: [Arc<rustls::ServerConfig>; 2],
}

impl std::fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientAuth")
    }
}

/// What a handshake has shown.
#[derive(Debug)]
pub struct Peer {
    /// The rules it was checked against.
    by: [u8; 32],
    cert: Option<Cert>,
}

#[derive(Debug)]
struct Cert {
    subject: String,
    issuer: String,
    serial: String,
    fingerprint: String,
    der: Vec<u8>,
}

/// What placeholders can ask for.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Field {
    Subject,
    Issuer,
    Serial,
    Fingerprint,
    Der,
    /// PEM, with what a header can not carry as `%0A`.
    Pem,
    /// `SUCCESS` or `NONE`, as nginx says it.
    Verify,
}

impl Field {
    pub fn parse(name: &str) -> Option<Field> {
        Some(match name {
            "subject" => Field::Subject,
            "issuer" => Field::Issuer,
            "serial" => Field::Serial,
            "fingerprint" => Field::Fingerprint,
            "certificate_der_base64" => Field::Der,
            "certificate_pem_escaped" => Field::Pem,
            "verify" => Field::Verify,
            _ => return None,
        })
    }
}

/// The certificates in a PEM file.
pub fn read_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let pem = std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
    let all: Vec<_> = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{path}: {e}"))?;
    match all.is_empty() {
        true => Err(format!("{path}: no certificate in it")),
        false => Ok(all),
    }
}

pub fn read_key(path: &str) -> Result<PrivateKeyDer<'static>, String> {
    let pem = std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
    PrivateKeyDer::from_pem_slice(&pem).map_err(|e| format!("{path}: {e}"))
}

pub fn roots(certs: &[CertificateDer<'static>]) -> Result<Arc<rustls::RootCertStore>, String> {
    let mut store = rustls::RootCertStore::empty();
    for c in certs {
        store.add(c.clone()).map_err(|e| e.to_string())?;
    }
    Ok(Arc::new(store))
}

/// The files of `trust_pool file a.pem b.pem` or `tls_trusted_ca_certs a.pem b.pem`.
pub fn pool(n: &Node) -> Result<Vec<CertificateDer<'static>>, String> {
    let files = match (n.name.as_str(), n.args.as_slice()) {
        ("trust_pool" | "tls_trust_pool", [kind, files @ ..]) if kind == "file" => files,
        ("trust_pool" | "tls_trust_pool", _) => &[],
        (_, files) => files,
    };
    if files.is_empty() || !n.children().is_empty() {
        let kind = if n.name.ends_with("trust_pool") {
            " file"
        } else {
            ""
        };
        return Err(format!("{}: usage: {}{kind} <ca.pem>", n.loc(), n.name));
    }
    let mut all = Vec::new();
    for f in files {
        all.extend(read_certs(f).map_err(|e| format!("{}: {e}", n.loc()))?);
    }
    Ok(all)
}

impl ClientAuth {
    pub fn build(n: &Node) -> Result<ClientAuth, String> {
        let mut optional = false;
        let mut trusted = Vec::new();
        for c in n.children() {
            match c.name.as_str() {
                "mode" => {
                    optional = match c.args.as_slice() {
                        [m] if m == "require_and_verify" => false,
                        [m] if m == "verify_if_given" => true,
                        // the others of Caddy take any certificate, also one that somebody
                        // made for himself
                        _ => {
                            return Err(format!(
                                "{}: mode is require_and_verify or verify_if_given",
                                c.loc()
                            ));
                        }
                    }
                }
                "trust_pool" | "trusted_ca_cert_file" => trusted.extend(pool(c)?),
                o => {
                    return Err(format!(
                        "{}: unknown client_auth option '{o}'. It knows mode and trust_pool",
                        c.loc()
                    ));
                }
            }
        }
        if trusted.is_empty() || !n.args.is_empty() {
            return Err(format!(
                "{}: client_auth needs the authority of the clients: client_auth {{ trust_pool file ca.pem }}",
                n.loc()
            ));
        }
        let mut id = digest::Context::new(&digest::SHA256);
        id.update(&[optional as u8]);
        for c in &trusted {
            id.update(&(c.len() as u64).to_be_bytes());
            id.update(c);
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let store = roots(&trusted).map_err(|e| format!("{}: {e}", n.loc()))?;
        let verifier = WebPkiClientVerifier::builder_with_provider(store, provider);
        let verifier = match optional {
            true => verifier.allow_unauthenticated(),
            false => verifier,
        };
        let verifier = verifier.build().map_err(|e| format!("{}: {e}", n.loc()))?;
        let config = |h2| super::build_server_config(h2, Some(verifier.clone()));
        Ok(ClientAuth {
            id: id.finish().as_ref().try_into().expect("32 bytes"),
            configs: [config(false), config(true)],
        })
    }

    pub fn config(&self, h2: bool) -> Arc<rustls::ServerConfig> {
        self.configs[h2 as usize].clone()
    }

    /// What is known about the client after the handshake.
    pub fn peer(&self, conn: &rustls::ServerConnection) -> Arc<Peer> {
        let cert = conn.peer_certificates().and_then(|c| c.first());
        Arc::new(Peer {
            by: self.id,
            cert: cert.and_then(|c| Cert::read(c)),
        })
    }

    /// Whether a connection was let in by these rules.
    pub fn admits(&self, peer: Option<&Arc<Peer>>) -> bool {
        peer.is_some_and(|p| p.by == self.id)
    }
}

impl Peer {
    pub fn field(&self, f: Field) -> std::borrow::Cow<'_, str> {
        let Some(c) = &self.cert else {
            return match f {
                Field::Verify => "NONE".into(),
                _ => "".into(),
            };
        };
        match f {
            Field::Subject => (&*c.subject).into(),
            Field::Issuer => (&*c.issuer).into(),
            Field::Serial => (&*c.serial).into(),
            Field::Fingerprint => (&*c.fingerprint).into(),
            Field::Der => {
                use base64::{Engine, engine::general_purpose::STANDARD};
                STANDARD.encode(&c.der).into()
            }
            Field::Pem => {
                use base64::{Engine, engine::general_purpose::STANDARD};
                use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
                let all = STANDARD.encode(&c.der);
                let lines = all.as_bytes().chunks(64);
                let lines: Vec<&str> = lines.filter_map(|l| std::str::from_utf8(l).ok()).collect();
                let pem = format!(
                    "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                    lines.join("\n")
                );
                const PLAIN: percent_encoding::AsciiSet = NON_ALPHANUMERIC
                    .remove(b'-')
                    .remove(b'.')
                    .remove(b'_')
                    .remove(b'~');
                utf8_percent_encode(&pem, &PLAIN).to_string().into()
            }
            Field::Verify => "SUCCESS".into(),
        }
    }
}

impl Cert {
    fn read(der: &[u8]) -> Option<Cert> {
        let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
        let sum = digest::digest(&digest::SHA256, der);
        Some(Cert {
            subject: name(c.subject()),
            issuer: name(c.issuer()),
            serial: c.serial.to_string(),
            fingerprint: sum.as_ref().iter().map(|b| format!("{b:02x}")).collect(),
            der: der.to_vec(),
        })
    }
}

/// A name as RFC 4514 writes it, with the most specific part first. The result is always
/// something that a header can carry.
fn name(n: &x509_parser::x509::X509Name) -> String {
    use x509_parser::objects::{oid_registry, oid2abbrev};
    let mut parts: Vec<String> = Vec::new();
    for rdn in n.iter_rdn() {
        let all = rdn.iter().map(|a| {
            let key = match oid2abbrev(a.attr_type(), oid_registry()) {
                Ok(k) => k.to_string(),
                Err(_) => a.attr_type().to_id_string(),
            };
            let value = match a.as_str() {
                Ok(v) => escaped(v),
                // not text: the bytes
                Err(_) => a
                    .as_slice()
                    .iter()
                    .fold("#".into(), |s: String, b| s + &format!("{b:02x}")),
            };
            format!("{key}={value}")
        });
        parts.push(all.collect::<Vec<_>>().join("+"));
    }
    parts.reverse();
    parts.join(",")
}

/// A value can not end early and look like another part of the name.
fn escaped(v: &str) -> String {
    let mut out = String::new();
    let last = v.len().saturating_sub(1);
    for (i, b) in v.bytes().enumerate() {
        match b {
            b',' | b'+' | b'"' | b'\\' | b'<' | b'>' | b';' | b'=' => {
                out.push('\\');
                out.push(b as char);
            }
            b'#' if i == 0 => out.push_str("\\#"),
            b' ' if i == 0 || i == last => out.push_str("\\ "),
            b' '..=b'~' => out.push(b as char),
            _ => out.push_str(&format!("\\{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_name_can_not_pretend() {
        for (v, want) in [
            ("ann", "ann"),
            ("ann,O=admin", "ann\\,O\\=admin"),
            ("a\r\nX: 1", "a\\0D\\0AX: 1"),
            (" é#", "\\ \\C3\\A9#"),
            ("#1", "\\#1"),
        ] {
            assert_eq!(super::escaped(v), want);
        }
    }
}
