//! Certificates for names that are not in the config, ordered when somebody comes with one.
//! For services whose customers bring domains of their own.
//!
//! A stranger can come with any name, and a CA counts what is asked of it. So an address of
//! the user is asked about every new name, and without a yes nothing is ordered. What is on
//! disk has had its yes, so it works while that address does not answer.

use super::STORE;
use super::acme::{self, AcmeCfg};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, watch};

/// How long a client waits for its certificate. Most give up before that, and the next one
/// finds it.
const PATIENCE: Duration = Duration::from_secs(90);
const ASK: Duration = Duration::from_secs(10);
/// A name that was refused is not asked about again for so long.
const NO: Duration = Duration::from_secs(10);
/// Names that are looked into at once.
const JOBS_MAX: usize = 256;
static ORDERS: Semaphore = Semaphore::const_new(8);

/// When it is renewed and when it runs out, in seconds since 1970.
#[derive(Clone, Copy)]
struct Life {
    renew: i64,
    until: i64,
}

static LIVES: LazyLock<Mutex<HashMap<String, Life>>> = LazyLock::new(Default::default);
static REFUSED: LazyLock<Mutex<HashMap<String, Instant>>> = LazyLock::new(Default::default);
type Jobs = HashMap<String, watch::Receiver<bool>>;
static JOBS: LazyLock<Mutex<Jobs>> = LazyLock::new(Default::default);

/// Whether this name came from a client. Then it must not become the certificate for those
/// who say no name, who would learn of a customer.
pub(super) fn is(name: &str) -> bool {
    JOBS.lock().contains_key(name) || LIVES.lock().contains_key(name)
}

/// The certificate of a name that came from a client, as soon as it is there. It may be one
/// that could not be saved.
pub(super) fn note(name: &str, renew: i64, until: i64) {
    if is(name) {
        LIVES.lock().insert(name.to_string(), Life { renew, until });
    }
}

/// None: there is no certificate that is good. Else whether it is time for a new one.
fn due(name: &str) -> Option<bool> {
    let life = LIVES.lock().get(name).copied();
    match life {
        Some(l) => (l.until > acme::now()).then(|| l.renew <= acme::now()),
        None => STORE.has(name).then_some(false),
    }
}

/// A CA signs names with a dot, and no addresses.
fn fits(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|l| (1..=63).contains(&l.len()))
        && name.parse::<std::net::IpAddr>().is_err()
        && !name.starts_with('[')
}

/// Have a certificate for `name`, a host name in small letters. False: there is none.
pub async fn ensure(rt: &crate::config::build::Runtime, name: &str) -> bool {
    let have = due(name);
    if have == Some(false) {
        return true;
    }
    let Some(ask) = &rt.global.on_demand_ask else {
        return have.is_some();
    };
    if !fits(name) {
        return false;
    }
    let refused = REFUSED.lock().get(name).is_some_and(|t| t.elapsed() < NO);
    if refused || acme::waiting(name) {
        return have.is_some();
    }
    let mut done = {
        let mut jobs = JOBS.lock();
        match jobs.get(name) {
            Some(j) => j.clone(),
            None if jobs.len() >= JOBS_MAX => return have.is_some(),
            None => {
                let (tx, rx) = watch::channel(false);
                jobs.insert(name.to_string(), rx.clone());
                let job = Job(name.to_string(), tx);
                let (cfg, ask) = (AcmeCfg::of(rt), ask.clone());
                // it goes on when the client leaves
                tokio::spawn(async move { run(cfg, ask, job, have.is_some()).await });
                rx
            }
        }
    };
    if have.is_some() {
        return true;
    }
    // an error: the job has ended without a certificate
    let wait = async { done.wait_for(|ok| *ok).await.is_ok() };
    tokio::time::timeout(PATIENCE, wait).await.unwrap_or(false)
}

/// Takes the name off the list, however the work ends.
struct Job(String, watch::Sender<bool>);
impl Drop for Job {
    fn drop(&mut self) {
        JOBS.lock().remove(&self.0);
    }
}

async fn run(cfg: AcmeCfg, ask: Arc<str>, job: Job, have: bool) {
    let name = job.0.as_str();
    if !have && from_disk(&cfg, name) {
        let _ = job.1.send(true);
        return;
    }
    if let Err(e) = allowed(&ask, name).await {
        tracing::info!(domain = %name, "no certificate on demand: {e}");
        let mut all = REFUSED.lock();
        if all.len() >= 10_000 {
            all.clear();
        }
        all.insert(name.to_string(), Instant::now());
        return;
    }
    {
        let Ok(_turn) = ORDERS.acquire().await else {
            return;
        };
        acme::order_one(cfg.clone(), name).await;
    }
    if from_disk(&cfg, name) || due(name).is_some() {
        let _ = job.1.send(true);
    }
}

fn from_disk(cfg: &AcmeCfg, name: &str) -> bool {
    let Some((ck, s)) = acme::stored(cfg, name) else {
        return false;
    };
    let (renew, until) = s.times();
    // a newer one that could not be saved stays
    if (LIVES.lock().get(name)).is_some_and(|l| l.until > until && STORE.has(name)) {
        return true;
    }
    LIVES.lock().insert(name.to_string(), Life { renew, until });
    STORE.insert(&[name.to_string()], ck);
    true
}

async fn allowed(ask: &str, name: &str) -> Result<(), String> {
    let sep = if ask.contains('?') { '&' } else { '?' };
    let url = format!("{ask}{sep}domain={name}");
    match crate::fetch::fetch(http::Method::GET, &url, &[], "", ASK).await {
        Ok((s, _)) if s.is_success() => Ok(()),
        Ok((s, _)) => Err(format!("the address in `ask` says {}", s.as_u16())),
        Err(e) => Err(format!("the address in `ask` can not be asked: {e}")),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn names_a_ca_would_sign() {
        for good in ["a.example.com", "xn--bcher-kva.example"] {
            assert!(super::fits(good), "{good}");
        }
        let long = format!("{}.com", "a".repeat(64));
        for bad in ["localhost", "192.0.2.1", "[::1]", "a..b", "a.", &long] {
            assert!(!super::fits(bad), "{bad}");
        }
    }
}
