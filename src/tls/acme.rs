//! Automatic HTTPS via ACME (Let's Encrypt by default) using HTTP-01 or DNS-01 challenges.
//! Certificates and the account are persisted under the storage directory. They are renewed
//! when the CA asks for it (ARI), or once a third of their lifetime is left. Renewals
//! hot-swap into the SNI store.

use super::STORE;
use super::dns::Dns;
use crate::kubernetes::share;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, CertificateIdentifier, ChallengeType,
    Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use parking_lot::{Mutex, RwLock};
use rustls::sign::CertifiedKey;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime};

/// token → key authorization, served at /.well-known/acme-challenge/<token>
pub static CHALLENGES: LazyLock<RwLock<HashMap<String, String>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

pub fn challenge_response(path: &str) -> Option<String> {
    let token = path.strip_prefix("/.well-known/acme-challenge/")?;
    let own = CHALLENGES.read().get(token).cloned();
    own.or_else(|| share::answer(token))
}

#[derive(Clone)]
pub struct AcmeCfg {
    pub ca: String,
    pub email: Option<String>,
    pub storage: PathBuf,
    /// A CA of your own: the root its API is signed with.
    pub root: Option<PathBuf>,
    /// The names that are validated through DNS.
    pub dns: HashMap<String, Arc<Dns>>,
    /// The account with the CA that ours belongs to.
    pub eab: Option<Arc<Eab>>,
}

/// External account binding: what a CA with customers of its own gives out, as an id and a
/// key.
pub struct Eab {
    pub id: String,
    pub key: Vec<u8>,
}

impl std::fmt::Debug for Eab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Eab({})", self.id)
    }
}

impl AcmeCfg {
    pub fn of(rt: &crate::config::build::Runtime) -> AcmeCfg {
        AcmeCfg {
            ca: rt.global.acme_ca.clone(),
            email: rt.global.email.clone(),
            storage: rt.global.storage.clone(),
            root: rt.global.acme_ca_root.clone(),
            dns: rt.certs.dns.clone(),
            eab: rt.global.acme_eab.clone(),
        }
    }

    fn builder(&self) -> Result<instant_acme::AccountBuilder, String> {
        match &self.root {
            Some(p) => Account::builder_with_root(p),
            None => Account::builder(),
        }
        .map_err(|e| e.to_string())
    }
}

#[derive(Clone, Copy)]
struct Validity {
    not_before: i64,
    not_after: i64,
}

/// A certificate on disk that has not run out.
pub struct Stored {
    der: rustls::pki_types::CertificateDer<'static>,
    validity: Validity,
}

impl Stored {
    /// When it is time for a new one, and when it runs out.
    pub(super) fn times(&self) -> (i64, i64) {
        (default_time(self.validity), self.validity.not_after)
    }

    fn id(&self) -> Result<CertificateIdentifier<'static>, String> {
        CertificateIdentifier::try_from(&self.der).map(|i| i.into_owned())
    }
}

/// Where certificates and accounts are, below the storage.
pub const FOLDER: &str = "certificates";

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
    cfg.storage.join(FOLDER).join(host)
}

pub fn cert_paths(cfg: &AcmeCfg, domain: &str) -> (PathBuf, PathBuf) {
    let d = ca_dir(cfg).join(domain.replace('*', "wildcard_"));
    (
        d.join(format!("{domain}.crt")),
        d.join(format!("{domain}.key")),
    )
}

/// Until when a certificate is good.
pub fn until(pem: &[u8]) -> Option<i64> {
    use rustls::pki_types::pem::PemObject;
    let der = rustls::pki_types::CertificateDer::from_pem_slice(pem).ok()?;
    let (_, x) = x509_parser::parse_x509_certificate(&der).ok()?;
    Some(x.validity().not_after.timestamp())
}

/// Put a stored certificate to use, unless it has run out.
fn load_cached(cfg: &AcmeCfg, domain: &str) -> Option<Stored> {
    let (ck, s) = stored(cfg, domain)?;
    STORE.insert(&[domain.to_string()], ck);
    Some(s)
}

fn validity(der: &[u8]) -> Option<Validity> {
    let (_, x) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(Validity {
        not_before: x.validity().not_before.timestamp(),
        not_after: x.validity().not_after.timestamp(),
    })
}

/// A stored certificate that can be used.
pub fn stored(cfg: &AcmeCfg, domain: &str) -> Option<(Arc<CertifiedKey>, Stored)> {
    use rustls::pki_types::pem::PemObject;
    let (c, k) = cert_paths(cfg, domain);
    let (cp, kp) = (std::fs::read(&c).ok()?, std::fs::read(&k).ok()?);
    let der = rustls::pki_types::CertificateDer::from_pem_slice(&cp).ok()?;
    let validity = validity(&der)?;
    if validity.not_after <= now() {
        return None;
    }
    let ck = super::certified_key_from_pem(&cp, &kp)
        .inspect_err(|e| tracing::warn!(%domain, "{}: {e}", c.display()))
        .ok()?;
    Some((ck, Stored { der, validity }))
}

async fn account(cfg: &AcmeCfg) -> Result<Account, String> {
    // orders that begin together must not each make an account
    static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = ONE.lock().await;
    let path = ca_dir(cfg).join("account.json");
    if let Ok(s) = std::fs::read_to_string(&path)
        && let Ok(creds) = serde_json::from_str::<AccountCredentials>(&s)
        && let Ok(a) = cfg.builder()?.from_credentials(creds).await
    {
        return Ok(a);
    }
    let contact: Vec<String> = cfg.email.iter().map(|e| format!("mailto:{e}")).collect();
    let contact_refs: Vec<&str> = contact.iter().map(String::as_str).collect();
    let eab = cfg.eab.as_ref();
    let eab = eab.map(|e| instant_acme::ExternalAccountKey::new(e.id.clone(), &e.key));
    let (acct, creds) = cfg
        .builder()?
        .create(
            &NewAccount {
                contact: &contact_refs,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            cfg.ca.clone(),
            eab.as_ref(),
        )
        .await
        .map_err(|e| format!("creating ACME account: {e}"))?;
    std::fs::create_dir_all(ca_dir(cfg)).map_err(|e| e.to_string())?;
    let s = serde_json::to_string_pretty(&creds).map_err(|e| e.to_string())?;
    super::internal::write_private(&path, &s)?;
    let _ = share::keep(cfg, &[&path]).await;
    Ok(acct)
}

/// Whether there is room for a certificate at `path`.
fn writable(path: &Path) -> Result<(), String> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("creating {}: {e}", d.display()))?;
    }
    let test = path.with_extension("test");
    super::internal::write_atomic(&test, [0; 32 * 1024], 0o600)?;
    let _ = std::fs::remove_file(&test);
    Ok(())
}

/// The ACME client waits forever for an answer. One CA that takes a request and says
/// nothing would keep every other certificate from being renewed.
async fn within<T>(
    limit: Duration,
    what: &str,
    f: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let late = |_| Err(format!("{what}: the CA did not answer in time"));
    tokio::time::timeout(limit, f).await.unwrap_or_else(late)
}

const ANSWER: Duration = Duration::from_secs(60);
/// For the CA to check a challenge or to issue the certificate, asked again and again.
const ORDER: Duration = Duration::from_secs(300);

/// `replaces` tells the CA which certificate this one renews.
pub async fn obtain(
    cfg: &AcmeCfg,
    domain: &str,
    replaces: Option<CertificateIdentifier<'_>>,
) -> Result<(), String> {
    tracing::info!(%domain, ca = %cfg.ca, "obtaining certificate");
    let (cp, kp) = cert_paths(cfg, domain);
    // before the CA counts another certificate that would be lost with the next restart
    writable(&cp)?;
    let ids = [Identifier::Dns(domain.to_string())];
    let mut order = NewOrder::new(&ids);
    if let Some(r) = replaces {
        order = order.replaces(r);
    }
    let new = async {
        let acct = account(cfg).await?;
        match acct.new_order(&order).await {
            Err(instant_acme::Error::Api(p))
                if p.r#type
                    .as_ref()
                    .is_some_and(|t| t.ends_with(":accountDoesNotExist")) =>
            {
                tracing::warn!(ca = %cfg.ca, "the CA does not know our account, making a new one");
                let _ = std::fs::remove_file(ca_dir(cfg).join("account.json"));
                account(cfg).await?.new_order(&order).await
            }
            r => r,
        }
        .map_err(|e| format!("new order: {e}"))
    };
    let mut order = within(2 * ANSWER, "new order", new).await?;
    let dns = cfg.dns.get(domain).cloned();
    let mut tokens = Vec::new();
    let mut records = Vec::new();
    let result = issue(
        &mut order,
        domain,
        dns.as_deref(),
        &mut tokens,
        &mut records,
    )
    .await;
    {
        let mut c = CHALLENGES.write();
        for t in &tokens {
            c.remove(t);
        }
    }
    for t in &tokens {
        share::forget(t).await;
    }
    if let Some(d) = &dns {
        for r in records {
            if let Err(e) = d.cleanup(r).await {
                tracing::warn!(%domain, "removing the DNS record: {e}");
            }
        }
    }
    let (chain, key_pem) = result?;
    let ck = super::certified_key_from_pem(chain.as_bytes(), key_pem.as_bytes())?;
    // it works, whether it can be saved or not
    if let Some(v) = ck.cert.first().and_then(|c| validity(c)) {
        super::ondemand::note(domain, default_time(v), v.not_after);
    }
    STORE.insert(&[domain.to_string()], ck);
    let old_key = std::fs::read_to_string(&kp).ok();
    super::internal::write_private(&kp, &key_pem)?;
    if let Err(e) = super::internal::write_atomic(&cp, &chain, 0o644) {
        // the certificate on disk still belongs to the old key
        if let Some(k) = old_key {
            super::internal::write_private(&kp, &k)?;
        }
        return Err(e);
    }
    // if that fails, `left` gives it to the others later
    let _ = share::keep(cfg, &[&cp, &kp]).await;
    tracing::info!(%domain, "certificate obtained");
    Ok(())
}

/// Answer the challenges of an order and fetch its certificate. What has to be taken down
/// again afterwards is left in `tokens` and `records`, however this ends.
async fn issue(
    order: &mut Order,
    domain: &str,
    dns: Option<&Dns>,
    tokens: &mut Vec<String>,
    records: &mut Vec<super::dns::Record>,
) -> Result<(String, String), String> {
    let mut auths = order.authorizations();
    // Every step has its limit and not all of them together: `present` must not be cut off
    // between making a record and saying which. It has a limit of its own.
    loop {
        let next = async { auths.next().await.transpose().map_err(|e| e.to_string()) };
        let Some(mut a) = within(ANSWER, "authorization", next).await? else {
            break;
        };
        match a.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            s => return Err(format!("authorization in unexpected state {s:?}")),
        }
        let (kind, name) = match dns {
            Some(_) => (ChallengeType::Dns01, "dns-01"),
            None => (ChallengeType::Http01, "http-01"),
        };
        let mut ch = a
            .challenge(kind)
            .ok_or_else(|| format!("CA offered no {name} challenge"))?;
        match dns {
            Some(d) => {
                let base = domain.strip_prefix("*.").unwrap_or(domain);
                let value = ch.key_authorization().dns_value();
                records.push(
                    d.present(&format!("_acme-challenge.{base}"), &value)
                        .await?,
                );
                tokio::time::sleep(d.wait).await;
            }
            None => {
                let token = ch.token.clone();
                let answer = ch.key_authorization().as_str().to_string();
                CHALLENGES.write().insert(token.clone(), answer.clone());
                tokens.push(token.clone());
                // the CA may ask another one than us
                share::tell(&token, &answer).await?;
            }
        }
        let ready = async { ch.set_ready().await.map_err(|e| format!("set_ready: {e}")) };
        within(ANSWER, "challenge", ready).await?;
    }
    // a CA that is busy may take minutes
    let policy = RetryPolicy::new().backoff(1.2).timeout(ORDER);
    let ready = async { order.poll_ready(&policy).await.map_err(|e| e.to_string()) };
    let status = within(ORDER, "order", ready).await?;
    if status != OrderStatus::Ready {
        let hint = match dns {
            Some(_) => "did the TXT record reach the name servers? A longer `wait` may help",
            None => "is port 80 reachable from the internet for this name?",
        };
        return Err(format!("order not ready: {status:?} ({hint})"));
    }
    // ECDSA P-256: fastest widely-supported handshake signature (P-384 costs ~2-3x more CPU).
    let kp = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let mut params =
        rcgen::CertificateParams::new(vec![domain.to_string()]).map_err(|e| e.to_string())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params.serialize_request(&kp).map_err(|e| e.to_string())?;
    let finalize = async {
        let r = order.finalize_csr(csr.der()).await;
        r.map_err(|e| format!("finalize: {e}"))
    };
    within(ANSWER, "finalize", finalize).await?;
    let chain = async {
        let r = order.poll_certificate(&policy).await;
        r.map_err(|e| format!("certificate: {e}"))
    };
    let chain = within(ORDER, "certificate", chain).await?;
    Ok((chain, kp.serialize_pem()))
}

/// When a certificate is renewed.
struct Plan {
    /// Expiry of the certificate this is for.
    not_after: i64,
    at: i64,
    /// When to ask the CA again.
    ask: i64,
    window: Option<(i64, i64)>,
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Without word from the CA: once a third of the lifetime is left, whatever that is.
fn default_time(v: Validity) -> i64 {
    v.not_after - (v.not_after - v.not_before) / 3
}

/// A moment inside the window the CA suggests, but never so late that a few failures
/// would let the certificate run out.
fn pick(v: Validity, (start, end): (i64, i64)) -> i64 {
    let at = start + (fastrand::f64() * (end - start).max(0) as f64) as i64;
    at.min(v.not_after - (v.not_after - v.not_before) / 10)
}

/// Ask the CA when it wants a certificate renewed (ARI, RFC 9773). It may move the date
/// forward when it has to revoke.
async fn renewal(cfg: &AcmeCfg, cert: &Stored) -> Result<((i64, i64), i64), String> {
    if !ca_dir(cfg).join("account.json").exists() {
        return Err("no account yet".into());
    }
    let id = cert.id()?;
    let ask = async {
        let info = account(cfg).await?.renewal_info(&id).await;
        info.map_err(|e| e.to_string())
    };
    let (info, again) = within(ANSWER, "renewal", ask).await?;
    let w = info.suggested_window;
    let again = again.as_secs().clamp(3600, 86400) as i64;
    Ok(((w.start.unix_timestamp(), w.end.unix_timestamp()), again))
}

async fn plan(cfg: &AcmeCfg, domain: &str, cert: &Stored, old: Option<Plan>) -> Plan {
    let v = cert.validity;
    let old = old.filter(|p| p.not_after == v.not_after);
    let mut p = Plan {
        not_after: v.not_after,
        at: default_time(v),
        ask: now() + 6 * 3600,
        window: None,
    };
    match renewal(cfg, cert).await {
        Ok((window, again)) => {
            p.ask = now() + again;
            p.window = Some(window);
            // the same window keeps the moment that was picked in it
            p.at = match old {
                Some(o) if o.window == p.window => o.at,
                _ => pick(v, window),
            };
        }
        Err(e) => {
            tracing::debug!(%domain, "no renewal information: {e}");
            if let Some(o) = old {
                (p.at, p.window) = (o.at, o.window);
            }
        }
    }
    p
}

/// Domains whose order is on its way. It runs to its end even when the config changes.
static ORDERED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);
/// Failed domains, when that was and how long to wait. Kept when the config changes by
/// itself, because a CA soon stops talking to a client that fails too often.
static BACKOFF: LazyLock<Mutex<HashMap<String, (std::time::Instant, Duration)>>> =
    LazyLock::new(Default::default);
/// How often in a row a certificate could not be had, and why it was so the last time. Only
/// a success ends it.
static FAILED: LazyLock<Mutex<HashMap<String, (u32, String)>>> = LazyLock::new(Default::default);
static PLANS: LazyLock<Mutex<HashMap<String, Plan>>> = LazyLock::new(Default::default);

/// Try the domains that failed again right away.
pub fn try_again() {
    BACKOFF.lock().clear();
}

/// Those of `domains` that have failed more than once, and why.
pub fn failing(domains: &[String]) -> Vec<(String, String)> {
    let all = FAILED.lock();
    let why = |d: &String| all.get(d).filter(|f| f.0 > 1).map(|f| f.1.clone());
    let with = |d: &String| Some((d.clone(), why(d)?));
    domains.iter().filter_map(with).collect()
}

/// Obtain or renew one certificate and note how it went.
async fn order(
    cfg: Arc<AcmeCfg>,
    domain: String,
    replaces: Option<CertificateIdentifier<'static>>,
) {
    let named = replaces.is_some();
    let mut r = obtain(&cfg, &domain, replaces).await;
    if named && r.as_ref().is_err_and(|e| e.starts_with("new order")) {
        r = obtain(&cfg, &domain, None).await;
    }
    match r {
        Ok(()) => {
            BACKOFF.lock().remove(&domain);
            FAILED.lock().remove(&domain);
            PLANS.lock().remove(&domain);
        }
        Err(e) => {
            {
                let mut all = FAILED.lock();
                let f = all.entry(domain.clone()).or_default();
                *f = (f.0 + 1, e.clone());
            }
            let mut b = BACKOFF.lock();
            let wait = b
                .get(&domain)
                .map(|(_, w)| (*w * 2).min(Duration::from_secs(6 * 3600)))
                .unwrap_or(Duration::from_secs(60));
            tracing::error!(%domain, "could not obtain certificate: {e}; retrying in {wait:?}");
            b.insert(domain, (std::time::Instant::now(), wait));
        }
    }
}

/// Whether the last try has failed not long ago.
pub(super) fn waiting(domain: &str) -> bool {
    let all = BACKOFF.lock();
    all.get(domain).is_some_and(|(at, w)| at.elapsed() < *w)
}

/// Order one certificate now, unless that is on its way already.
pub(super) async fn order_one(cfg: AcmeCfg, domain: &str) {
    if ORDERED.lock().insert(domain.to_string()) {
        let _done = Done(domain.to_string());
        order(Arc::new(cfg), domain.to_string(), None).await;
    }
}

/// How many certificates are ordered at once. A name that leads nowhere can take minutes, and
/// the others should not have to wait for it.
const AT_ONCE: usize = 8;

/// Sleep until `next` by the clock on the wall. It can be wrong when a machine starts and
/// jump by years once it is set, which a plain sleep does not notice.
async fn sleep_until(next: i64) {
    loop {
        let left = next - now();
        if !(1..=6 * 3600).contains(&left) {
            return;
        }
        tokio::time::sleep(Duration::from_secs(left.min(60) as u64)).await;
    }
}

/// Keep `domains` covered: obtain missing certs, renew those near expiry. Runs until cancelled.
pub async fn manage(cfg: AcmeCfg, domains: Vec<String>) {
    let cfg = Arc::new(cfg);
    // names under one TXT record would undo each other's answer
    let turns = if cfg.dns.is_empty() { AT_ONCE } else { 1 };
    let turns = Arc::new(tokio::sync::Semaphore::new(turns));
    let _closes = Closes(turns.clone());
    loop {
        let mut orders = Vec::new();
        let mut next = now() + 6 * 3600;
        for d in &domains {
            let stored = load_cached(&cfg, d);
            let mut known = false;
            if let Some(cert) = &stored {
                let old = PLANS.lock().remove(d);
                let p = match old {
                    Some(p) if p.not_after == cert.validity.not_after && p.ask > now() => p,
                    old => plan(&cfg, d, cert, old).await,
                };
                let (at, ask) = (p.at, p.ask);
                // only a CA that has renewal information knows what `replaces` means
                known = p.window.is_some();
                PLANS.lock().insert(d.clone(), p);
                if at > now() {
                    // also if another one of the cluster got it
                    FAILED.lock().remove(d);
                    next = next.min(at).min(ask);
                    continue;
                }
            }
            if waiting(d) {
                next = next.min(now() + 60);
                continue;
            }
            if !share::ours() {
                // another one does it, and it comes to us from there
                next = next.min(now() + 3);
                continue;
            }
            next = next.min(now() + 60);
            if !ORDERED.lock().insert(d.clone()) {
                continue; // an earlier config asked for it already
            }
            let id = stored.as_ref().filter(|_| known).and_then(|c| c.id().ok());
            let (cfg, d) = (cfg.clone(), d.clone());
            let turns = turns.clone();
            orders.push(tokio::spawn(async move {
                let _done = Done(d.clone());
                let Ok(_turn) = turns.acquire().await else {
                    return;
                };
                order(cfg, d, id).await;
            }));
        }
        for o in orders {
            let _ = o.await;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        sleep_until(next).await;
    }
}

/// A new config starts over, so orders that have not begun are not made with the old one.
struct Closes(Arc<tokio::sync::Semaphore>);
impl Drop for Closes {
    fn drop(&mut self) {
        self.0.close();
    }
}

struct Done(String);
impl Drop for Done {
    fn drop(&mut self) {
        ORDERED.lock().remove(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_follows_the_lifetime() {
        const DAY: i64 = 86400;
        for days in [6, 45, 64, 90] {
            let v = Validity {
                not_before: 0,
                not_after: days * DAY,
            };
            assert_eq!(default_time(v), days * DAY - days * DAY / 3);
            // a window in the past means now
            assert_eq!(pick(v, (-10, -10)), -10);
            // one that ends too late is cut
            assert!(pick(v, (days * DAY, days * DAY)) <= days * DAY - days * DAY / 10);
            for _ in 0..50 {
                assert!((DAY..=2 * DAY).contains(&pick(v, (DAY, 2 * DAY))));
            }
        }
    }

    /// Takes connections and never says a word. The clock is not a real one: it jumps to
    /// the next timer as soon as there is nothing else to do.
    #[tokio::test(start_paused = true)]
    async fn a_silent_ca_is_given_up_on() {
        crate::init_crypto();
        let ca = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cfg = AcmeCfg {
            ca: format!("https://{}/directory", ca.local_addr().unwrap()),
            email: None,
            storage: dir.path().to_path_buf(),
            root: None,
            dns: Default::default(),
            eab: None,
        };
        let r = tokio::time::timeout(Duration::from_secs(3600), obtain(&cfg, "a.test", None));
        let e = r.await.expect("still waiting after an hour").unwrap_err();
        assert!(e.contains("did not answer in time"), "{e}");
    }
}
