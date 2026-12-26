//! A local certificate authority for `localhost`, `*.test`, IPs and other internal names —
//! HTTPS in development with zero setup (`nginr trust` installs the root).

use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime};

struct Ca {
    cert_pem: String,
    key_pem: String,
}

impl Ca {
    fn issuer(&self) -> Result<Issuer<'static, KeyPair>, String> {
        let key = KeyPair::from_pem(&self.key_pem).map_err(|e| e.to_string())?;
        Issuer::from_ca_cert_pem(&self.cert_pem, key).map_err(|e| e.to_string())
    }
}

/// What is in the file, None if there is none. A file that can not be read is an error, so
/// that nobody takes it for a missing one and puts another in its place.
fn existing(file: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(file) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("reading {}: {e}", file.display())),
    }
}

pub(crate) fn expired(pem: &[u8]) -> bool {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let Ok(der) = CertificateDer::from_pem_slice(pem) else {
        return false;
    };
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let now = now.map_or(0, |d| d.as_secs() as i64);
    x509_parser::parse_x509_certificate(&der)
        .is_ok_and(|(_, c)| c.validity().not_after.timestamp() < now)
}

static CA: LazyLock<Mutex<Option<Ca>>> = LazyLock::new(|| Mutex::new(None));
static ON_DEMAND: LazyLock<Mutex<Vec<String>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// Below the storage, with the key as `root.key` beside it.
pub const ROOT: &str = "pki/authorities/local/root.crt";

pub fn root_path(storage: &Path) -> PathBuf {
    storage.join(ROOT)
}

/// Load or create the root CA in `storage`.
pub fn init(storage: &Path) -> Result<PathBuf, String> {
    let dir = storage.join("pki/authorities/local");
    let crt = dir.join("root.crt");
    let key = dir.join("root.key");
    let mut ca = CA.lock();
    if let (Some(c), Some(k)) = (existing(&crt)?, existing(&key)?) {
        let old = Ca {
            cert_pem: String::from_utf8_lossy(&c).into_owned(),
            key_pem: String::from_utf8_lossy(&k).into_owned(),
        };
        let usable = old.issuer().map(|_| ()).and_then(|()| match expired(&c) {
            true => Err("it has expired".into()),
            false => Ok(()),
        });
        let Err(e) = usable else {
            if ca.as_ref().is_some_and(|ca| ca.cert_pem != old.cert_pem) {
                // what the one before has signed is not trusted any more
                ON_THE_FLY.lock().clear();
                let mut c = CONFIGURED.lock();
                c.values_mut().for_each(|at| *at = SystemTime::UNIX_EPOCH);
            }
            *ca = Some(old);
            return Ok(crt);
        };
        for p in [&crt, &key] {
            std::fs::rename(p, p.with_added_extension("broken"))
                .map_err(|e| format!("{}: {e}", p.display()))?;
        }
        tracing::error!(
            "the local certificate authority in {} can not be used ({e}). It is kept as \
             *.broken and a new one takes its place, which `nginr trust` has to be run for",
            dir.display()
        );
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let kp = KeyPair::generate().map_err(|e| e.to_string())?;
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "nginr Local Authority - Root");
    dn.push(DnType::OrganizationName, "nginr");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.not_before = days_from_now(-1);
    params.not_after = days_from_now(3650);
    let cert = params.self_signed(&kp).map_err(|e| e.to_string())?;
    let (c, k) = (cert.pem(), kp.serialize_pem());
    write_atomic(&crt, &c, 0o644)?;
    write_private(&key, &k)?;
    *ca = Some(Ca {
        cert_pem: c,
        key_pem: k,
    });
    tracing::info!(root = %crt.display(), "created local certificate authority (run `nginr trust` to trust it)");
    Ok(crt)
}

/// The random secret in `file`, made at the first use. Also tells whether it could be kept.
pub(crate) fn secret(file: &Path) -> (String, Result<(), String>) {
    let old = match existing(file) {
        Ok(b) => String::from_utf8_lossy(&b.unwrap_or_default()).into_owned(),
        Err(e) => return (random(), Err(e)),
    };
    if old.trim().len() == 64 {
        return (old.trim().to_string(), Ok(()));
    }
    let s = random();
    if let Some(d) = file.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let saved = write_private(file, &s);
    (s, saved)
}

/// Write a secret that only this user may read, from the moment the file exists. Replacing
/// it is atomic: a crash leaves the old file or the new one.
pub(crate) fn write_private(p: &Path, s: &str) -> Result<(), String> {
    write_atomic(p, s, 0o600)
}

fn random() -> String {
    let mut b = [0u8; 32];
    aws_lc_rs::rand::fill(&mut b).expect("system random numbers");
    b.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn write_atomic(p: &Path, s: impl AsRef<[u8]>, mode: u32) -> Result<(), String> {
    use std::io::Write;
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    // a name of its own: during an upgrade two processes may write the same file
    let mut tmp = p.as_os_str().to_owned();
    tmp.push(format!(
        ".{}-{}-{:08x}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        fastrand::u32(..)
    ));
    let tmp = PathBuf::from(tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let run = || {
        let mut f = o.open(&tmp)?;
        f.write_all(s.as_ref())?;
        f.sync_all()?;
        std::fs::rename(&tmp, p)
    };
    run().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("writing {}: {e}", p.display())
    })
}

pub fn set_on_demand(names: &[String]) {
    *ON_DEMAND.lock() = names.to_vec();
}

/// SNI names we will mint internal certs for on the fly: configured internal names and
/// their subdomains, plus anything under .localhost where `localhost` is served. A public
/// site mints nothing: every name would be work and memory that a stranger asks for.
pub fn allowed_on_demand(name: &str) -> bool {
    if CA.lock().is_none() {
        return false;
    }
    let n = name.to_ascii_lowercase();
    let names = ON_DEMAND.lock();
    if n.ends_with(".localhost") && names.iter().any(|d| d == "localhost") {
        return true;
    }
    names.iter().any(|d| {
        if let Some(base) = d.strip_prefix("*.") {
            n.ends_with(&format!(".{base}"))
                && n.matches('.').count() == base.matches('.').count() + 1
        } else {
            *d == n
        }
    })
}

/// How long a certificate is used. It is valid for 30 days.
const RENEW_AFTER: Duration = Duration::from_secs(20 * 86400);
/// Certificates minted for names that clients came up with.
const MINTED: usize = 256;

type Issued = (Arc<CertifiedKey>, SystemTime);
static ON_THE_FLY: LazyLock<Mutex<HashMap<String, Issued>>> = LazyLock::new(Default::default);
static CONFIGURED: LazyLock<Mutex<HashMap<String, SystemTime>>> = LazyLock::new(Default::default);

fn old(at: SystemTime, now: SystemTime) -> bool {
    // a clock that was set back counts as old too
    now.duration_since(at).map_or(true, |d| d >= RENEW_AFTER)
}

/// The certificate that programs have to trust.
pub fn root() -> Option<String> {
    CA.lock().as_ref().map(|c| c.cert_pem.clone())
}

/// The certificate for a name that is not in the config, kept for the next connection.
pub fn on_demand(name: &str) -> Option<Arc<CertifiedKey>> {
    let name = name.to_ascii_lowercase();
    let now = SystemTime::now();
    if let Some((ck, at)) = ON_THE_FLY.lock().get(&name)
        && !old(*at, now)
    {
        return Some(ck.clone());
    }
    let ck = issue(std::slice::from_ref(&name)).ok()?;
    let mut m = ON_THE_FLY.lock();
    if m.len() >= MINTED {
        m.clear();
    }
    m.insert(name, (ck.clone(), now));
    Some(ck)
}

/// Whether the name has a certificate of ours that is not about to end.
pub(super) fn is_fresh(name: &str) -> bool {
    let at = CONFIGURED.lock().get(name).copied();
    at.is_some_and(|at| !old(at, SystemTime::now())) && super::STORE.has_exact(name)
}

/// Take note of which of these names have a certificate of ours from now on.
pub(super) fn signed<'a>(
    names: impl Iterator<Item = &'a String>,
    ours: &std::collections::HashSet<String>,
) {
    let mut c = CONFIGURED.lock();
    for n in names {
        match ours.contains(n) {
            true => c.insert(n.clone(), SystemTime::now()),
            false => c.remove(n),
        };
    }
}

/// Make sure the names of the config have a certificate that is not about to end.
pub fn ensure(names: &[String]) -> Result<(), String> {
    ensure_at(names, SystemTime::now())
}

fn ensure_at(names: &[String], now: SystemTime) -> Result<(), String> {
    for n in names {
        let ours = CONFIGURED.lock().get(n).copied();
        let fine = match ours {
            Some(at) => !old(at, now),
            // from a file or an ACME authority
            None => super::STORE.has(n),
        };
        if !fine || !super::STORE.has(n) {
            super::STORE.insert(std::slice::from_ref(n), issue(std::slice::from_ref(n))?);
            CONFIGURED.lock().insert(n.clone(), now);
        }
    }
    Ok(())
}

/// Issue a short-lived leaf certificate signed by the local CA.
pub fn issue(names: &[String]) -> Result<Arc<CertifiedKey>, String> {
    let guard = CA.lock();
    let ca = guard.as_ref().ok_or("local CA not initialised")?;
    let issuer = ca.issuer()?;
    let kp = KeyPair::generate().map_err(|e| e.to_string())?;
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
    for n in names {
        let bare = n.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else {
            params.subject_alt_names.push(SanType::DnsName(
                n.clone()
                    .try_into()
                    .map_err(|e: rcgen::Error| e.to_string())?,
            ));
        }
    }
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        names.first().cloned().unwrap_or_default(),
    );
    params.distinguished_name = dn;
    params.not_before = days_from_now(-1);
    params.not_after = days_from_now(30);
    // macOS refuses a certificate that does not say it is for a server
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let cert = params.signed_by(&kp, &issuer).map_err(|e| e.to_string())?;
    let chain = format!("{}{}", cert.pem(), ca.cert_pem);
    super::certified_key_from_pem(chain.as_bytes(), kp.serialize_pem().as_bytes())
}

/// Install the root into the OS trust store (best effort; prints the command otherwise).
pub fn trust(storage: &Path) -> Result<(), String> {
    let root = init(storage)?;
    let r = root.display().to_string();
    let cmd: Vec<String> = if cfg!(target_os = "macos") {
        vec![
            "sudo".into(),
            "security".into(),
            "add-trusted-cert".into(),
            "-d".into(),
            "-r".into(),
            "trustRoot".into(),
            "-k".into(),
            "/Library/Keychains/System.keychain".into(),
            r.clone(),
        ]
    } else if Path::new("/usr/local/share/ca-certificates").exists() {
        vec![
            "sh".into(),
            "-c".into(),
            format!(
                "sudo cp '{r}' /usr/local/share/ca-certificates/nginr-root.crt && sudo update-ca-certificates"
            ),
        ]
    } else if Path::new("/etc/pki/ca-trust/source/anchors").exists() {
        vec![
            "sh".into(),
            "-c".into(),
            format!(
                "sudo cp '{r}' /etc/pki/ca-trust/source/anchors/nginr-root.crt && sudo update-ca-trust"
            ),
        ]
    } else {
        println!("Install this root certificate into your trust store manually:\n  {r}");
        return Ok(());
    };
    println!("Installing nginr root CA: {}", cmd.join(" "));
    let st = std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .status()
        .map_err(|e| e.to_string())?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("command failed: {st}"))
    }
}

fn days_from_now(days: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc() + time::Duration::days(days)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made while the clock of the machine stood at the year 2000.
    #[test]
    fn an_expired_authority_is_replaced() {
        crate::init_crypto();
        let d = tempfile::tempdir().unwrap();
        let crt = init(d.path()).unwrap();
        assert!(!expired(&std::fs::read(&crt).unwrap()));
        let key = std::fs::read_to_string(crt.with_file_name("root.key")).unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.not_before = rcgen::date_time_ymd(2000, 1, 1);
        p.not_after = rcgen::date_time_ymd(2009, 12, 29);
        let old = p.self_signed(&KeyPair::from_pem(&key).unwrap()).unwrap();
        std::fs::write(&crt, old.pem()).unwrap();
        init(d.path()).unwrap();
        assert!(!expired(&std::fs::read(&crt).unwrap()));
        let kept = std::fs::read(crt.with_file_name("root.crt.broken")).unwrap();
        assert_eq!(kept, old.pem().into_bytes());
    }

    #[test]
    fn an_authority_is_replaced_only_if_it_is_broken() {
        crate::init_crypto();
        let d = tempfile::tempdir().unwrap();
        let crt = init(d.path()).unwrap();
        let key = crt.with_file_name("root.key");
        let first = std::fs::read(&crt).unwrap();
        init(d.path()).unwrap();
        assert_eq!(std::fs::read(&crt).unwrap(), first);
        std::fs::write(&key, "half").unwrap();
        init(d.path()).unwrap();
        assert_ne!(std::fs::read(&crt).unwrap(), first);
        let kept = crt.with_file_name("root.crt.broken");
        assert_eq!(std::fs::read(kept).unwrap(), first);
        // can not be read, which says nothing about what is in it
        std::fs::remove_file(&key).unwrap();
        std::fs::create_dir(&key).unwrap();
        let now = std::fs::read(&crt).unwrap();
        assert!(init(d.path()).is_err());
        assert_eq!(std::fs::read(&crt).unwrap(), now);
    }

    #[test]
    fn certificates_are_renewed_and_bounded() {
        crate::init_crypto();
        let d = tempfile::tempdir().unwrap();
        init(d.path()).unwrap();
        let name = ["renew.test".to_string()];
        let serial = || {
            let ck = super::super::STORE.lookup("renew.test").unwrap();
            ck.cert[0].to_vec()
        };
        ensure(&name).unwrap();
        let first = serial();
        ensure(&name).unwrap();
        assert_eq!(first, serial());
        ensure_at(&name, SystemTime::now() + RENEW_AFTER).unwrap();
        assert_ne!(first, serial());

        set_on_demand(&["app.test".into()]);
        assert!(!allowed_on_demand("a.localhost"));
        set_on_demand(&["localhost".into()]);
        assert!(allowed_on_demand("a.localhost"));
        for i in 0..MINTED + 10 {
            on_demand(&format!("n{i}.localhost")).unwrap();
        }
        assert!(ON_THE_FLY.lock().len() <= MINTED);
        assert!(!super::super::STORE.has("n1.localhost"));
    }
}
