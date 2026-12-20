//! Automatic HTTPS via ACME (Let's Encrypt by default) using HTTP-01 challenges.
//! Certificates and the account are persisted under the storage directory and renewed
//! automatically 30 days before expiry. Renewals hot-swap into the SNI store.

use super::STORE;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

/// token → key authorization, served at /.well-known/acme-challenge/<token>
pub static CHALLENGES: LazyLock<RwLock<HashMap<String, String>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

pub fn challenge_response(path: &str) -> Option<String> {
    let token = path.strip_prefix("/.well-known/acme-challenge/")?;
    CHALLENGES.read().get(token).cloned()
}

const RENEW_BEFORE: i64 = 30 * 86400;

#[derive(Clone)]
pub struct AcmeCfg {
    pub ca: String,
    pub email: Option<String>,
    pub storage: PathBuf,
}

fn ca_dir(cfg: &AcmeCfg) -> PathBuf {
    let host = cfg
        .ca
        .split("://")
        .nth(1)
        .unwrap_or(&cfg.ca)
        .split('/')
        .next()
        .unwrap_or("ca")
        .replace(':', "-");
    cfg.storage.join("certificates").join(host)
}

fn cert_paths(cfg: &AcmeCfg, domain: &str) -> (PathBuf, PathBuf) {
    let d = ca_dir(cfg).join(domain.replace('*', "wildcard_"));
    (
        d.join(format!("{domain}.crt")),
        d.join(format!("{domain}.key")),
    )
}

/// Load a stored certificate if it is not due for renewal. Returns true when loaded.
pub fn load_cached(cfg: &AcmeCfg, domain: &str) -> bool {
    let (c, k) = cert_paths(cfg, domain);
    let (Ok(cp), Ok(kp)) = (std::fs::read(&c), std::fs::read(&k)) else {
        return false;
    };
    match super::seconds_until_expiry(&cp) {
        Some(left) if left > 0 => {
            if let Ok(ck) = super::certified_key_from_pem(&cp, &kp) {
                STORE.insert(&[domain.to_string()], ck);
                return left > RENEW_BEFORE;
            }
            false
        }
        _ => false,
    }
}

async fn account(cfg: &AcmeCfg) -> Result<Account, String> {
    let path = ca_dir(cfg).join("account.json");
    if let Ok(s) = std::fs::read_to_string(&path)
        && let Ok(creds) = serde_json::from_str::<AccountCredentials>(&s)
        && let Ok(a) = Account::builder()
            .map_err(|e| e.to_string())?
            .from_credentials(creds)
            .await
    {
        return Ok(a);
    }
    let contact: Vec<String> = cfg.email.iter().map(|e| format!("mailto:{e}")).collect();
    let contact_refs: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (acct, creds) = Account::builder()
        .map_err(|e| e.to_string())?
        .create(
            &NewAccount {
                contact: &contact_refs,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            cfg.ca.clone(),
            None,
        )
        .await
        .map_err(|e| format!("creating ACME account: {e}"))?;
    std::fs::create_dir_all(ca_dir(cfg)).map_err(|e| e.to_string())?;
    let s = serde_json::to_string_pretty(&creds).map_err(|e| e.to_string())?;
    std::fs::write(&path, s).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(acct)
}

pub async fn obtain(cfg: &AcmeCfg, domain: &str) -> Result<(), String> {
    tracing::info!(%domain, ca = %cfg.ca, "obtaining certificate");
    let acct = account(cfg).await?;
    let ids = [Identifier::Dns(domain.to_string())];
    let mut order = acct
        .new_order(&NewOrder::new(&ids))
        .await
        .map_err(|e| format!("new order: {e}"))?;
    let mut tokens = Vec::new();
    {
        let mut auths = order.authorizations();
        while let Some(a) = auths.next().await {
            let mut a = a.map_err(|e| e.to_string())?;
            match a.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                s => return Err(format!("authorization in unexpected state {s:?}")),
            }
            let mut ch = a
                .challenge(ChallengeType::Http01)
                .ok_or("CA offered no http-01 challenge")?;
            let token = ch.token.clone();
            CHALLENGES
                .write()
                .insert(token.clone(), ch.key_authorization().as_str().to_string());
            tokens.push(token);
            ch.set_ready()
                .await
                .map_err(|e| format!("set_ready: {e}"))?;
        }
    }
    let result = async {
        let status = order
            .poll_ready(&RetryPolicy::default())
            .await
            .map_err(|e| e.to_string())?;
        if status != OrderStatus::Ready {
            return Err(format!(
                "order not ready: {status:?} (is port 80 reachable from the internet for {domain}?)"
            ));
        }
        // ECDSA P-256: fastest widely-supported handshake signature (P-384 costs ~2-3x more CPU).
        let kp = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
        let mut params =
            rcgen::CertificateParams::new(vec![domain.to_string()]).map_err(|e| e.to_string())?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = params.serialize_request(&kp).map_err(|e| e.to_string())?;
        order
            .finalize_csr(csr.der())
            .await
            .map_err(|e| format!("finalize: {e}"))?;
        let key_pem = kp.serialize_pem();
        let chain = order
            .poll_certificate(&RetryPolicy::default())
            .await
            .map_err(|e| format!("certificate: {e}"))?;
        Ok::<_, String>((chain, key_pem))
    }
    .await;
    {
        let mut c = CHALLENGES.write();
        for t in &tokens {
            c.remove(t);
        }
    }
    let (chain, key_pem) = result?;
    let ck = super::certified_key_from_pem(chain.as_bytes(), key_pem.as_bytes())?;
    let (cp, kp) = cert_paths(cfg, domain);
    if let Some(d) = cp.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    std::fs::write(&cp, &chain).map_err(|e| e.to_string())?;
    std::fs::write(&kp, &key_pem).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&kp, std::fs::Permissions::from_mode(0o600));
    }
    STORE.insert(&[domain.to_string()], ck);
    tracing::info!(%domain, "certificate obtained");
    Ok(())
}

/// Keep `domains` covered: obtain missing certs, renew those near expiry. Runs until cancelled.
pub async fn manage(cfg: AcmeCfg, domains: Vec<String>) {
    let mut backoff: HashMap<String, (std::time::Instant, Duration)> = HashMap::new();
    loop {
        for d in &domains {
            if load_cached(&cfg, d) {
                continue;
            }
            if let Some((at, wait)) = backoff.get(d)
                && at.elapsed() < *wait
            {
                continue;
            }
            match obtain(&cfg, d).await {
                Ok(()) => {
                    backoff.remove(d);
                }
                Err(e) => {
                    let next = backoff
                        .get(d)
                        .map(|(_, w)| (*w * 2).min(Duration::from_secs(6 * 3600)))
                        .unwrap_or(Duration::from_secs(60));
                    tracing::error!(domain = %d, "could not obtain certificate: {e}; retrying in {:?}", next);
                    backoff.insert(d.clone(), (std::time::Instant::now(), next));
                }
            }
        }
        let pending = domains.iter().any(|d| !STORE.has(d));
        tokio::time::sleep(if pending {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(12 * 3600)
        })
        .await;
    }
}

pub fn storage_root(p: &Path) -> PathBuf {
    p.to_path_buf()
}
