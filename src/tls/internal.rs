//! A local certificate authority for `localhost`, `*.test`, IPs and other internal names —
//! HTTPS in development with zero setup (`nginr trust` installs the root).

use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::sign::CertifiedKey;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

struct Ca {
    cert_pem: String,
    key_pem: String,
}

static CA: LazyLock<Mutex<Option<Ca>>> = LazyLock::new(|| Mutex::new(None));
static ON_DEMAND: LazyLock<Mutex<Vec<String>>> = LazyLock::new(|| Mutex::new(Vec::new()));

pub fn root_path(storage: &Path) -> PathBuf {
    storage.join("pki/authorities/local/root.crt")
}

/// Load or create the root CA in `storage`.
pub fn init(storage: &Path) -> Result<PathBuf, String> {
    let dir = storage.join("pki/authorities/local");
    let crt = dir.join("root.crt");
    let key = dir.join("root.key");
    let mut ca = CA.lock();
    if let (Ok(c), Ok(k)) = (std::fs::read_to_string(&crt), std::fs::read_to_string(&key)) {
        *ca = Some(Ca {
            cert_pem: c,
            key_pem: k,
        });
        return Ok(crt);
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
    std::fs::write(&crt, &c).map_err(|e| e.to_string())?;
    write_private(&key, &k)?;
    *ca = Some(Ca {
        cert_pem: c,
        key_pem: k,
    });
    tracing::info!(root = %crt.display(), "created local certificate authority (run `nginr trust` to trust it)");
    Ok(crt)
}

/// Write a secret that only this user may read, from the moment the file exists. Replacing
/// it is atomic: a crash leaves the old file or the new one.
pub(super) fn write_private(p: &Path, s: &str) -> Result<(), String> {
    write_atomic(p, s, 0o600)
}

pub(super) fn write_atomic(p: &Path, s: &str, mode: u32) -> Result<(), String> {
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
        f.write_all(s.as_bytes())?;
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
/// their subdomains, plus anything under .localhost.
pub fn allowed_on_demand(name: &str) -> bool {
    if CA.lock().is_none() {
        return false;
    }
    let n = name.to_ascii_lowercase();
    if n == "localhost" || n.ends_with(".localhost") {
        return true;
    }
    ON_DEMAND.lock().iter().any(|d| {
        if let Some(base) = d.strip_prefix("*.") {
            n.ends_with(&format!(".{base}"))
                && n.matches('.').count() == base.matches('.').count() + 1
        } else {
            *d == n
        }
    })
}

/// Issue a short-lived leaf certificate signed by the local CA.
pub fn issue(names: &[String]) -> Result<Arc<CertifiedKey>, String> {
    let guard = CA.lock();
    let ca = guard.as_ref().ok_or("local CA not initialised")?;
    let ca_key = KeyPair::from_pem(&ca.key_pem).map_err(|e| e.to_string())?;
    let issuer = Issuer::from_ca_cert_pem(&ca.cert_pem, ca_key).map_err(|e| e.to_string())?;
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
