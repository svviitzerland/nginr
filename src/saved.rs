//! What nginr was told while it runs, by the command line and not by the config: providers
//! of AI models with their keys, keys for clients, and sites. One file in the storage directory.
//!
//! Keys of providers are encrypted, with AES-256-GCM and a secret in a file of its own.
//! That helps when one file gets out without the other: in a backup, a repository, a
//! screenshot. It does not help against root or somebody who is in this process, who can
//! read both. `NGINR_SECRET_FILE` puts the secret somewhere else.
//!
//! Each is bound to the name and the addresses it was saved with. Whoever can write the file
//! but not read the secret can not have a key sent to a place of his own.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::digest;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const FILE: &str = "saved.json";
const SECRET: &str = "secret.key";

/// Whether this process has read the file before. Then it matters if that fails.
static SEEN: AtomicBool = AtomicBool::new(false);

/// Set while the server starts. A broken file is no reason not to start at all.
pub static STARTING: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Saved {
    #[serde(default)]
    pub providers: Vec<Provider>,
    #[serde(default)]
    pub keys: Vec<Key>,
    #[serde(default)]
    pub models: Vec<Model>,
    #[serde(default)]
    pub sites: Vec<Site>,
    /// Those that came with a site. They go with the last one that uses them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnels: Vec<Tunnel>,
    /// Who hears when something is wrong.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notify: Vec<Notify>,
    /// Who may use the web interface.
    #[serde(default)]
    pub people: Vec<Person>,
    /// What a newer version wrote. It is still there after going back and forth.
    #[serde(flatten)]
    rest: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provider {
    pub name: String,
    /// The one nginr knows that it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Empty: the usual one of its kind.
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub format: Vec<String>,
    /// Sealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    /// The last letters of the key, to tell it from others.
    #[serde(default)]
    pub hint: String,
}

/// A key of a client. Only its hash is here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Key {
    pub name: String,
    pub hash: String,
    #[serde(default)]
    pub hint: String,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub limits: Vec<String>,
    /// Seconds since 1970.
    #[serde(default)]
    pub created: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Model {
    pub name: String,
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Site {
    pub address: String,
    /// `proxy`, `redirect`, `files`, `stream` for TCP and UDP, `ai` or `ui`.
    pub kind: String,
    #[serde(default)]
    pub to: Vec<String>,
    /// How several apps share the requests, one of `sites::WAYS`.
    #[serde(default)]
    pub balance: Option<String>,
    #[serde(flatten)]
    pub more: More,
    #[serde(default)]
    pub firewall: bool,
    /// Only these addresses get in. Empty: all.
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub rate: Option<String>,
    #[serde(default)]
    pub login: Option<Login>,
    #[serde(default)]
    pub off: bool,
}

/// What only the command line sets, and what the web interface does not know of.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct More {
    /// Asks every app whether it is well.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<String>,
    /// `index.html` answers for what is not a file.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub spa: bool,
    /// Where PHP is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub php: Option<String>,
    /// Paths that lead to another app.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<Below>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Below {
    pub path: String,
    pub to: String,
}

/// Only the hash of the key is here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tunnel {
    pub name: String,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Person {
    pub name: String,
    /// bcrypt
    pub hash: String,
    /// May look and change nothing. One that does not say so in the file may not either.
    #[serde(default = "yes")]
    pub look: bool,
    /// The secret of their authenticator app. Sealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    second: Option<String>,
}

impl Person {
    pub fn new(name: String, hash: String, look: bool) -> Person {
        Person {
            name,
            hash,
            look,
            second: None,
        }
    }

    fn bound_to(&self) -> String {
        format!("second\n{}", self.name)
    }

    /// Whether both have the same password and the same app.
    pub fn same_login(&self, o: &Person) -> bool {
        self.hash == o.hash && self.second == o.second
    }

    pub fn has_second(&self) -> bool {
        self.second.is_some()
    }

    pub fn set_second(&mut self, storage: &Path, with: Option<&str>) -> Result<(), String> {
        self.second = match with {
            Some(s) => Some(seal(&secret(storage, true)?, &self.bound_to(), s)?),
            None => None,
        };
        Ok(())
    }

    /// The secret of the app. An error if it is there and can not be read, which must not
    /// look as if there was none.
    pub fn second(&self, storage: &Path) -> Result<Option<String>, String> {
        let Some(s) = &self.second else {
            return Ok(None);
        };
        let key = secret(storage, false)?;
        let s = open(&key, &self.bound_to(), s);
        s.map(Some).ok_or_else(|| "it can not be read".into())
    }
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Login {
    pub user: String,
    /// bcrypt
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notify {
    pub name: String,
    /// `telegram`, `discord` and so on.
    pub kind: String,
    /// The addresses and tokens, sealed: whoever has them can write there.
    to: String,
    /// What it hears of, each as after `on` in the config.
    #[serde(default)]
    pub on: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

impl Notify {
    pub fn new(
        storage: &Path,
        name: &str,
        kind: &str,
        to: &[String],
        on: Vec<String>,
        after: Option<String>,
    ) -> Result<Notify, String> {
        let text = serde_json::to_string(to).map_err(|e| e.to_string())?;
        Ok(Notify {
            to: seal(&secret(storage, true)?, &Self::bound(name, kind), &text)?,
            name: name.into(),
            kind: kind.into(),
            on,
            after,
        })
    }

    fn bound(name: &str, kind: &str) -> String {
        serde_json::json!(["nginr notify", name, kind]).to_string()
    }

    pub fn open(&self, storage: &Path) -> Result<Vec<String>, String> {
        let s = secret(storage, false)?;
        open(&s, &Self::bound(&self.name, &self.kind), &self.to)
            .and_then(|t| serde_json::from_str(&t).ok())
            .ok_or_else(|| "it can not be read with this secret. Add it again".into())
    }
}

impl Provider {
    pub fn new(
        name: &str,
        kind: Option<String>,
        urls: Vec<String>,
        format: Vec<String>,
    ) -> Provider {
        Provider {
            name: name.into(),
            kind,
            urls,
            format,
            key: None,
            hint: String::new(),
        }
    }

    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }

    /// Take the key of what was there. It opens only if name, kind and addresses are the same.
    pub fn keep_key(&mut self, old: &Provider) {
        (self.key, self.hint) = (old.key.clone(), old.hint.clone());
    }

    fn bound_to(&self) -> String {
        serde_json::json!(["nginr provider key", self.name, self.kind, self.urls]).to_string()
    }

    pub fn seal(&mut self, storage: &Path, key: &str) -> Result<(), String> {
        self.key = Some(seal(&secret(storage, true)?, &self.bound_to(), key)?);
        self.hint = hint(key);
        Ok(())
    }

    /// The key as it is. None if it has none.
    pub fn open(&self, storage: &Path) -> Result<Option<String>, String> {
        let Some(k) = &self.key else { return Ok(None) };
        let s = secret(storage, false)?;
        open(&s, &self.bound_to(), k).map(Some).ok_or_else(|| {
            format!(
                "the saved key of {} can not be read with this secret. Add it again",
                self.name
            )
        })
    }
}

/// The end of a key, if it is long enough to give that away.
pub fn hint(key: &str) -> String {
    let n = key.chars().count();
    if n < 20 {
        return String::new();
    }
    key.chars().skip(n - 4).collect()
}

impl Saved {
    /// What is there. Somebody who checks a config may not be allowed to read it, and to him
    /// it looks as if there was nothing.
    pub fn load(storage: &Path) -> Result<Saved, String> {
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        let p = storage.join(FILE);
        match std::fs::read(&p) {
            Ok(b) => {
                match serde_json::from_slice(&b).inspect(|_| SEEN.store(true, Ordering::Relaxed)) {
                    Err(e) if STARTING.load(Ordering::Relaxed) => {
                        // every other site can still be served
                        // one from before may hold something that is still missed
                        let to = (1..)
                            .map(|n| match n {
                                1 => storage.join(format!("{FILE}.broken")),
                                n => storage.join(format!("{FILE}.broken.{n}")),
                            })
                            .find(|t| !t.exists())
                            .unwrap();
                        std::fs::rename(&p, &to).map_err(|e| format!("{}: {e}", p.display()))?;
                        tracing::error!(
                            "{} can not be read ({e}). Going on without the sites, providers and keys \
                         that were added by command. The file is kept as {}",
                            p.display(),
                            to.display()
                        );
                        Ok(Saved::default())
                    }
                    r => r.map_err(|e| format!("{}: {e}", p.display())),
                }
            }
            Err(e) if e.kind() == NotFound => Ok(Saved::default()),
            Err(e) if e.kind() == PermissionDenied && !SEEN.load(Ordering::Relaxed) => {
                tracing::error!("{}: {e}", p.display());
                Ok(Saved::default())
            }
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }

    pub fn store(&self, storage: &Path) -> Result<(), String> {
        let _ = std::fs::create_dir_all(storage);
        let s = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        crate::tls::internal::write_private(&storage.join(FILE), &s)
    }
}

/// One change at a time.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Change what is saved and build the config again with it. If that fails nothing changes.
pub async fn change<T>(
    server: &Arc<crate::server::Server>,
    f: impl FnOnce(&mut Saved, &Path) -> Result<T, String>,
) -> Result<T, String> {
    let _turn = TURN.lock().await;
    let storage = server.current.load().global.storage.clone();
    // what can not be read would be gone once this is written
    let p = storage.join(FILE);
    if let Err(e) = std::fs::File::open(&p)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(format!("{}: {e}", p.display()));
    }
    let old = Saved::load(&storage)?;
    let mut new = old.clone();
    let out = f(&mut new, &storage)?;
    new.store(&storage)?;
    if let Err(e) = server.rebuild().await {
        old.store(&storage)?;
        return Err(e);
    }
    Ok(out)
}

fn secret(storage: &Path, create: bool) -> Result<LessSafeKey, String> {
    use std::io::ErrorKind::NotFound;
    let own = std::env::var_os("NGINR_SECRET_FILE").map(PathBuf::from);
    let file = own.clone().unwrap_or_else(|| storage.join(SECRET));
    // one that is there stays, even if it is not what it should be: it may open what is saved
    let none = || std::fs::metadata(&file).map_or_else(|e| e.kind() == NotFound, |m| m.len() == 0);
    let text = if create && own.is_none() && none() {
        let (s, kept) = crate::tls::internal::secret(&file);
        kept?;
        s
    } else {
        let s = std::fs::read_to_string(&file).map_err(|e| {
            format!(
                "the secret that opens saved keys, {}: {e}. Without it they have to be added again",
                file.display()
            )
        })?;
        s.trim().to_string()
    };
    if text.len() < 32 {
        return Err(format!(
            "{} is too short for a secret. `openssl rand -hex 32` makes a good one",
            file.display()
        ));
    }
    let mut c = digest::Context::new(&digest::SHA256);
    c.update(b"nginr saved keys 1\0");
    c.update(text.as_bytes());
    let k = UnboundKey::new(&AES_256_GCM, c.finish().as_ref()).map_err(|_| "bad secret")?;
    Ok(LessSafeKey::new(k))
}

fn seal(k: &LessSafeKey, bound: &str, text: &str) -> Result<String, String> {
    let mut nonce = [0u8; NONCE_LEN];
    aws_lc_rs::rand::fill(&mut nonce).map_err(|_| "no random numbers")?;
    let mut b = text.as_bytes().to_vec();
    let n = Nonce::assume_unique_for_key(nonce);
    k.seal_in_place_append_tag(n, Aad::from(bound.as_bytes()), &mut b)
        .map_err(|_| "encrypting failed")?;
    Ok(STANDARD.encode([&nonce[..], &b].concat()))
}

fn open(k: &LessSafeKey, bound: &str, sealed: &str) -> Option<String> {
    let b = STANDARD.decode(sealed).ok()?;
    let (nonce, text) = b.split_at_checked(NONCE_LEN)?;
    let mut text = text.to_vec();
    let n = Nonce::try_assume_unique_for_key(nonce).ok()?;
    let out = k
        .open_in_place(n, Aad::from(bound.as_bytes()), &mut text)
        .ok()?;
    String::from_utf8(out.to_vec()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_opens_only_where_it_belongs() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let key = "sk-0123456789-0123456789-wxyz";
        let mut p = Provider::new("gpu", None, vec!["http://a/v1".into()], vec![]);
        assert_eq!(p.open(d).unwrap(), None);
        p.seal(d, key).unwrap();
        assert_eq!(p.hint, "wxyz");
        let mut s = Saved::default();
        s.providers.push(p);
        s.store(d).unwrap();
        let text = std::fs::read_to_string(d.join(FILE)).unwrap();
        assert!(!text.contains("0123456789"), "{text}");
        let s = Saved::load(d).unwrap();
        let p = &s.providers[0];
        assert_eq!(p.open(d).unwrap().as_deref(), Some(key));
        // the same key twice does not look the same
        let mut again = p.clone();
        again.seal(d, key).unwrap();
        assert_ne!(again.key, p.key);
        // another address, another name, a changed byte
        let mut other = p.clone();
        other.urls = vec!["http://evil/v1".into()];
        assert!(other.open(d).is_err());
        other = p.clone();
        other.name = "x".into();
        assert!(other.open(d).is_err());
        for bad in ["", "AAAA", "not base64"] {
            other = p.clone();
            other.key = Some(bad.into());
            assert!(other.open(d).is_err());
        }
        #[cfg(unix)]
        for f in [FILE, SECRET] {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(d.join(f)).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600, "{f}");
        }
        // another secret
        std::fs::write(d.join(SECRET), "0".repeat(64)).unwrap();
        assert!(p.open(d).unwrap_err().contains("again"));
        std::fs::remove_file(d.join(SECRET)).unwrap();
        assert!(p.open(d).is_err());
        assert!(!d.join(SECRET).exists(), "reading makes no new one");
    }

    #[test]
    fn what_is_not_known_stays() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(FILE);
        std::fs::write(&p, r#"{"keys":[],"later":{"a":1}}"#).unwrap();
        Saved::load(dir.path()).unwrap().store(dir.path()).unwrap();
        assert!(std::fs::read_to_string(&p).unwrap().contains("later"));
        std::fs::write(&p, "{").unwrap();
        assert!(Saved::load(dir.path()).is_err());
        STARTING.store(true, Ordering::Relaxed);
        let s = Saved::load(dir.path());
        STARTING.store(false, Ordering::Relaxed);
        assert!(s.unwrap().sites.is_empty() && !p.exists());
        let kept = dir.path().join("saved.json.broken");
        assert_eq!(std::fs::read_to_string(kept).unwrap(), "{");
    }

    #[test]
    fn a_secret_that_is_there_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(SECRET);
        for broken in [
            "short",
            "\u{fffd} not a secret of ours, but long enough to be one",
        ] {
            std::fs::write(&p, broken).unwrap();
            let _ = secret(dir.path(), true);
            assert_eq!(std::fs::read_to_string(&p).unwrap(), broken);
        }
        std::fs::remove_file(&p).unwrap();
        // something that can not be read
        std::fs::create_dir(&p).unwrap();
        assert!(secret(dir.path(), true).is_err());
        assert!(crate::tls::internal::secret(&p).1.is_err());
    }
}
