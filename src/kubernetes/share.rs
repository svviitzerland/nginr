//! Certificates for several nginr in one cluster, without cert-manager and without a disk
//! they share. One of them orders, the one that holds the Lease. What it gets goes into
//! Secrets in the namespace of nginr, and so do the answers for the CA, since that may ask
//! any of them.

use super::{ACCOUNT, Cfg, Cluster, Kind, call};
use crate::apps::{self, By, api::whole, text};
use crate::tls::{
    acme::{self, AcmeCfg},
    internal,
};
use http::Method;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Component, Path};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

/// The label that says what a Secret of ours is for.
const LABEL: &str = "nginr/shared";
/// Which file it is.
const FILE: &str = "nginr/file";
/// Without a sign of life for so long somebody else orders.
const HELD: i64 = 30;
/// Every nginr hears of an answer long before that.
const SPREAD: Duration = Duration::from_secs(2);

#[derive(PartialEq, Clone, Copy)]
enum Turn {
    /// Not known yet.
    Open,
    Other,
    Ours(Instant),
    /// Nothing can be shared, so everybody orders for themselves.
    Alone,
}

struct Share {
    cfg: Cfg,
    ns: String,
    me: String,
    turn: Mutex<Turn>,
    answers: Mutex<HashMap<String, String>>,
}

/// Set once nginr is about to stop.
static LEFT: AtomicBool = AtomicBool::new(false);

/// It has become ours to order certificates.
pub(super) static TURN: tokio::sync::Notify = tokio::sync::Notify::const_new();
static SHARE: LazyLock<Mutex<Option<Arc<Share>>>> = LazyLock::new(Default::default);

fn now() -> Option<Arc<Share>> {
    SHARE.lock().clone()
}

/// The namespace nginr runs in.
pub(super) fn home() -> Option<String> {
    let ns = std::fs::read_to_string(Path::new(ACCOUNT).join("namespace")).ok()?;
    Some(ns.trim().to_string()).filter(|n| !n.is_empty())
}

/// Whether this one may order a certificate now. Always, where nothing is shared.
pub fn ours() -> bool {
    let Some(s) = now() else { return true };
    let turn = *s.turn.lock();
    // before the cluster has been read a certificate may be there that is not known yet
    apps::ready(By::Kubernetes)
        && match turn {
            Turn::Ours(since) => since.elapsed() < Duration::from_secs(HELD as u64 - 5),
            Turn::Alone => true,
            Turn::Open | Turn::Other => false,
        }
}

/// What another one wants the CA to hear.
pub fn answer(token: &str) -> Option<String> {
    now()?.answers.lock().get(token).cloned()
}

fn short(s: &str) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, s.as_bytes());
    d.as_ref()[..10]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Share {
    fn lease(&self) -> String {
        let ns = &self.ns;
        format!("/apis/coordination.k8s.io/v1/namespaces/{ns}/leases/nginr-certificates")
    }

    fn at(&self, name: &str) -> String {
        format!("{}/{name}", Kind::Secret.at(Some(&self.ns), ""))
    }

    async fn put(&self, kind: &str, name: &str, file: &str, data: Value) -> Result<(), String> {
        let is = match kind {
            "certificate" | "authority" => "kubernetes.io/tls",
            _ => "Opaque",
        };
        let v = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": is,
            "metadata": {
                "name": name,
                "namespace": self.ns,
                "labels": {LABEL: kind, "app.kubernetes.io/managed-by": "nginr"},
                "annotations": {FILE: file},
            },
            "stringData": data,
        });
        let at = format!("{}?fieldManager=nginr&force=true", self.at(name));
        whole(call(&self.cfg, Method::PATCH, &at, Some(v.to_string())).await?).await?;
        Ok(())
    }
}

/// Before the CA is told to ask.
pub async fn tell(token: &str, answer: &str) -> Result<(), String> {
    let Some(s) = now().filter(|s| *s.turn.lock() != Turn::Alone) else {
        return Ok(());
    };
    let name = format!("nginr-challenge-{}", short(token));
    let data = json!({"token": token, "answer": answer});
    s.put("challenge", &name, "", data).await?;
    tokio::time::sleep(SPREAD).await;
    Ok(())
}

pub async fn forget(token: &str) {
    if let Some(s) = now().filter(|s| *s.turn.lock() != Turn::Alone) {
        let at = s.at(&format!("nginr-challenge-{}", short(token)));
        if let Err(e) = call(&s.cfg, Method::DELETE, &at, None).await {
            tracing::warn!("kubernetes: an answer for the CA stays behind: {e}");
        }
    }
}

/// Give the others the files of a certificate, or of an account. False if that did not work.
pub async fn keep(cfg: &AcmeCfg, files: &[&Path]) -> bool {
    let Some(s) = now().filter(|s| *s.turn.lock() != Turn::Alone) else {
        return true;
    };
    let Some(file) = files
        .first()
        .and_then(|f| f.strip_prefix(&cfg.storage).ok())
        .and_then(Path::to_str)
    else {
        return true;
    };
    let read: Vec<String> = files
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .collect();
    let (kind, data) = match read.as_slice() {
        [cert, key] if file == internal::ROOT => {
            ("authority", json!({"tls.crt": cert, "tls.key": key}))
        }
        [cert, key] => ("certificate", json!({"tls.crt": cert, "tls.key": key})),
        [one] => ("account", json!({"account": one})),
        _ => return true,
    };
    let name = format!("nginr-{kind}-{}", short(file));
    let done = s.put(kind, &name, file, data).await;
    if let Err(e) = &done {
        tracing::error!("kubernetes: {file} can not be shared with the other replicas: {e}");
    }
    done.is_ok()
}

fn shared<'a>(c: &'a Cluster, s: &'a Share, kind: &'a str) -> impl Iterator<Item = &'a Value> {
    let ours = c.of(Kind::Secret).filter(|((ns, _), _)| *ns == s.ns);
    ours.map(|(_, v)| v)
        .filter(move |v| v["metadata"]["labels"][LABEL] == kind)
}

/// Secrets have changed.
pub(super) fn seen(c: &Cluster) {
    let Some(s) = now() else { return };
    let all = shared(c, &s, "challenge");
    let all = all.filter_map(|v| Some((text(v, "token")?, text(v, "answer")?)));
    *s.answers.lock() = all.collect();
}

/// Whether the certificate in a file is good for longer than the one in a Secret.
fn newer(file: &Path, v: &Value) -> bool {
    let theirs = text(v, "tls.crt").and_then(|t| acme::until(t.as_bytes()));
    let ours = || acme::until(&std::fs::read(file).ok()?);
    theirs.is_some_and(|t| ours().is_some_and(|o| o > t))
}

/// Put what the others have ordered where our own would be. Gives back something that
/// changes when it does.
pub(super) fn take(c: &Cluster, storage: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Some(s) = now() else { return out };
    let accounts = shared(c, &s, "account").map(|v| (v, [("account", "json"); 2]));
    let certs = shared(c, &s, "certificate").chain(shared(c, &s, "authority"));
    let certs = certs.map(|v| (v, [("tls.key", "key"), ("tls.crt", "crt")]));
    for (v, parts) in accounts.chain(certs) {
        let file = v["metadata"]["annotations"][FILE].as_str().unwrap_or("");
        let p = Path::new(file);
        // it stays below our own folder
        let inside = |c: Component| matches!(c, Component::Normal(_));
        let place = match v["metadata"]["labels"][LABEL] == "authority" {
            // an old one would be replaced here at once, by each for itself
            true => {
                file == internal::ROOT
                    && text(v, "tls.crt").is_some_and(|t| !internal::expired(t.as_bytes()))
            }
            false => p.starts_with(acme::FOLDER) && p.components().all(inside),
        };
        if !place {
            continue;
        }
        // renewed here, and the others could not be told yet
        if newer(&storage.join(file), v) {
            continue;
        }
        for (k, end) in parts {
            let Some(t) = text(v, k) else { continue };
            // the name of a certificate has dots, so only its end is another
            let Some(stem) = file.rsplit_once('.').map(|(s, _)| s) else {
                continue;
            };
            let to = storage.join(format!("{stem}.{end}"));
            out.push(short(&t));
            if std::fs::read_to_string(&to).is_ok_and(|old| old == t) {
                continue;
            }
            let done = to.parent().map_or(Ok(()), std::fs::create_dir_all);
            let done = done.map_err(|e| e.to_string());
            if let Err(e) = done.and_then(|()| internal::write_private(&to, &t)) {
                tracing::error!("kubernetes: {}: {e}", to.display());
            }
        }
    }
    out
}

/// Certificates from before nginr shared them, or that could not be shared at once.
pub(super) fn left(c: &Cluster, cfg: &AcmeCfg, names: &[String]) -> Vec<[std::path::PathBuf; 2]> {
    let Some(s) = now().filter(|_| ours()) else {
        return Vec::new();
    };
    let have: Vec<&str> = shared(c, &s, "certificate")
        .filter_map(|v| Some((v["metadata"]["annotations"][FILE].as_str()?, v)))
        .filter(|(file, v)| !newer(&cfg.storage.join(file), v))
        .map(|(file, _)| file)
        .collect();
    let all = names.iter().filter_map(|d| {
        let (crt, key) = acme::cert_paths(cfg, d);
        let file = crt.strip_prefix(&cfg.storage).ok()?.to_str()?;
        (!have.contains(&file) && crt.exists() && key.exists()).then_some([crt, key])
    });
    // and what signs the certificates that nginr makes itself, for `tls internal` and egress
    let mut all: Vec<_> = all.collect();
    let good = |v: &Value| text(v, "tls.crt").is_some_and(|t| !internal::expired(t.as_bytes()));
    let root = internal::root_path(&cfg.storage);
    if root.exists() && !shared(c, &s, "authority").any(good) {
        all.push([root.clone(), root.with_extension("key")]);
    }
    all
}

/// We stop, so another one can order at once and does not wait until we are missed.
pub async fn leave() {
    LEFT.store(true, Ordering::Release);
    let Some(s) = now() else { return };
    let ours = matches!(*s.turn.lock(), Turn::Ours(_));
    *s.turn.lock() = Turn::Other;
    let done = async {
        let at = s.lease();
        let mut v = whole(call(&s.cfg, Method::GET, &at, None).await?).await?;
        if v["spec"]["holderIdentity"] != s.me.as_str() {
            return Ok(());
        }
        v["spec"]["holderIdentity"] = "".into();
        let _ = call(&s.cfg, Method::PUT, &at, Some(v.to_string())).await?;
        Ok::<_, String>(())
    };
    if ours && let Err(e) = done.await {
        tracing::debug!("kubernetes: the lease runs out by itself: {e}");
    }
}

/// Take part. Runs until cancelled.
pub(super) async fn run(cfg: Cfg) {
    let Some(ns) = cfg.share.clone() else {
        *SHARE.lock() = None;
        return;
    };
    let host = std::env::var("HOSTNAME").unwrap_or_default();
    let s = Arc::new(Share {
        cfg,
        ns,
        me: format!("{host}-{:08x}", fastrand::u32(..)),
        turn: Mutex::new(Turn::Open),
        answers: Default::default(),
    });
    *SHARE.lock() = Some(s.clone());
    loop {
        if LEFT.load(Ordering::Acquire) {
            return;
        }
        let began = Instant::now();
        let next = match hold(&s).await {
            Ok(true) => Turn::Ours(began),
            Ok(false) => Turn::Other,
            Err(e) if e.contains(" 403 ") => {
                tracing::warn!(
                    "kubernetes: replicas can not share certificates, each orders its own: {e}"
                );
                Turn::Alone
            }
            Err(e) => {
                tracing::warn!("kubernetes: whose turn it is to order certificates: {e}");
                // until the time is over it is still ours
                *s.turn.lock()
            }
        };
        if LEFT.load(Ordering::Acquire) && next == Turn::Ours(began) {
            // it came while we were leaving
            *s.turn.lock() = next;
            return leave().await;
        }
        let old = std::mem::replace(&mut *s.turn.lock(), next);
        if matches!(next, Turn::Ours(_)) && !matches!(old, Turn::Ours(_)) {
            tracing::info!("kubernetes: this one orders the certificates");
            TURN.notify_one();
        }
        let wait = if next == Turn::Alone { 600 } else { 8 };
        tokio::time::sleep(
            Duration::from_secs(wait) + Duration::from_millis(fastrand::u64(..1000)),
        )
        .await;
    }
}

/// Get the Lease or keep it. False if somebody else has it.
async fn hold(s: &Share) -> Result<bool, String> {
    let all = format!("/apis/coordination.k8s.io/v1/namespaces/{}/leases", s.ns);
    let one = s.lease();
    let time = time::OffsetDateTime::now_utc();
    let form = &time::format_description::well_known::Rfc3339;
    let stamp = |t: time::OffsetDateTime| {
        // a MicroTime has six digits
        let t = t.replace_microsecond(t.microsecond()).unwrap_or(t);
        let base = t.replace_nanosecond(0).ok()?.format(form).ok()?;
        Some(base.replace('Z', &format!(".{:06}Z", t.microsecond())))
    };
    let stamp = stamp(time).unwrap_or_default();
    let mut v = match call(&s.cfg, Method::GET, &one, None).await {
        Ok(b) => whole(b).await?,
        Err(e) if e.contains(" 404 ") => {
            let v = json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": "nginr-certificates", "namespace": s.ns},
                "spec": {"holderIdentity": s.me, "leaseDurationSeconds": HELD,
                    "acquireTime": stamp, "renewTime": stamp},
            });
            return match call(&s.cfg, Method::POST, &all, Some(v.to_string())).await {
                Ok(_) => Ok(true),
                // another one was faster
                Err(e) if e.contains(" 409 ") => Ok(false),
                Err(e) => Err(e),
            };
        }
        Err(e) => return Err(e),
    };
    let old = &v["spec"];
    let last = old["renewTime"].as_str();
    let last = last.and_then(|t| time::OffsetDateTime::parse(t, form).ok());
    let mine = old["holderIdentity"] == s.me.as_str();
    let held = !old["holderIdentity"].as_str().unwrap_or("").is_empty()
        && last.is_some_and(|t| (time - t).whole_seconds() < HELD);
    if held && !mine {
        return Ok(false);
    }
    v["spec"]["renewTime"] = stamp.as_str().into();
    if !mine {
        v["spec"]["acquireTime"] = stamp.as_str().into();
        v["spec"]["holderIdentity"] = s.me.as_str().into();
        v["spec"]["leaseDurationSeconds"] = HELD.into();
    }
    // with the version that was read, so only one of two that try at once gets it
    match call(&s.cfg, Method::PUT, &one, Some(v.to_string())).await {
        Ok(_) => Ok(true),
        Err(e) if e.contains(" 409 ") => Ok(false),
        Err(e) => Err(e),
    }
}
