//! Who answers: the providers nginr knows and servers of one's own.
//!
//! There are two forms of request in use, the one of OpenAI and the one of Anthropic. All
//! others offer one of them, some both.

use crate::config::parser::Node;
use http::HeaderValue;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct Known {
    name: &'static str,
    base: &'static str,
    /// Where the key is if the config does not say.
    env: &'static str,
    openai: bool,
    anthropic: bool,
}

const fn openai(name: &'static str, base: &'static str, env: &'static str) -> Known {
    Known {
        name,
        base,
        env,
        openai: true,
        anthropic: false,
    }
}

const KNOWN: &[Known] = &[
    Known {
        name: "anthropic",
        base: "https://api.anthropic.com/v1",
        env: "ANTHROPIC_API_KEY",
        openai: false,
        anthropic: true,
    },
    openai("openai", "https://api.openai.com/v1", "OPENAI_API_KEY"),
    Known {
        name: "openrouter",
        base: "https://openrouter.ai/api/v1",
        env: "OPENROUTER_API_KEY",
        openai: true,
        anthropic: true,
    },
    openai(
        "gemini",
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "GEMINI_API_KEY",
    ),
    openai("groq", "https://api.groq.com/openai/v1", "GROQ_API_KEY"),
    openai("mistral", "https://api.mistral.ai/v1", "MISTRAL_API_KEY"),
    openai("deepseek", "https://api.deepseek.com", "DEEPSEEK_API_KEY"),
    openai("xai", "https://api.x.ai/v1", "XAI_API_KEY"),
    openai("together", "https://api.together.ai/v1", "TOGETHER_API_KEY"),
    Known {
        name: "ollama",
        base: "http://localhost:11434/v1",
        env: "",
        openai: true,
        anthropic: true,
    },
];

/// One address of a provider.
pub struct Place {
    pub base: String,
    pub busy: AtomicUsize,
}

pub struct Provider {
    pub name: Arc<str>,
    /// The one nginr knows that it is.
    kind: Option<&'static Known>,
    pub places: Vec<Place>,
    /// The key alone and as a bearer token. Marked as sensitive, so they print as such.
    pub key: Option<(HeaderValue, HeaderValue)>,
    pub openai: bool,
    pub anthropic: bool,
    /// Why it can not be asked, such as a key that is missing.
    pub trouble: Option<String>,
    /// Added by a command and not in the config.
    pub saved: bool,
    hint: String,
    /// The models it has, and when it said so.
    list: tokio::sync::Mutex<Option<(Instant, Arc<Vec<String>>)>>,
}

/// What a provider said when it was asked with its key.
#[derive(Debug, Clone, PartialEq)]
pub enum Said {
    Yes(Vec<String>),
    /// It does not want this key.
    No,
    /// Not reached, or it can not tell.
    Nothing(String),
}

fn kind(name: &str) -> Option<&'static Known> {
    KNOWN.iter().find(|k| k.name == name)
}

/// The providers nginr knows, and whether they need a key.
pub fn names() -> impl Iterator<Item = (&'static str, bool)> {
    KNOWN.iter().map(|k| (k.name, !k.env.is_empty()))
}

impl Provider {
    fn new(name: &str, kind: Option<&'static Known>, mut bases: Vec<String>) -> Provider {
        if bases.is_empty() {
            bases.extend(kind.map(|k| k.base.to_string()));
        }
        Provider {
            name: name.into(),
            kind,
            places: bases
                .into_iter()
                .map(|base| Place {
                    base,
                    busy: AtomicUsize::new(0),
                })
                .collect(),
            key: None,
            openai: kind.is_none_or(|k| k.openai),
            anthropic: kind.is_some_and(|k| k.anthropic),
            trouble: None,
            saved: false,
            hint: String::new(),
            list: Default::default(),
        }
    }

    pub fn is(&self, name: &str) -> bool {
        self.kind.is_some_and(|k| k.name == name)
    }

    /// One that only a model names. Without a key, or without anybody of that name, the
    /// config is still good: `nginr ai add` can come later.
    pub fn named(name: &str) -> Provider {
        let mut p = Provider::new(name, kind(name), vec![]);
        match p.kind {
            Some(_) => p.key_from_env(),
            None => {
                p.trouble = Some(format!(
                    "there is no provider {name}. Add it with `nginr ai add {name} <url>`"
                ))
            }
        }
        p
    }

    fn key_from_env(&mut self) {
        let Some(k) = self.kind.filter(|k| !k.env.is_empty()) else {
            return;
        };
        let v = std::env::var(k.env).unwrap_or_default();
        let e = match v.is_empty() {
            true => Err("not set".to_string()),
            false => self.set_key(&v),
        };
        if let Err(e) = e {
            self.trouble = Some(format!(
                "{} has no key. Add it with `nginr ai add {}`, or set {} in the environment of nginr ({e})",
                self.name, k.name, k.env
            ));
        }
    }

    /// `provider <name> [<known one>|<url>…] { key … | key_file … ; format openai anthropic }`
    pub fn build(n: &Node) -> Result<Provider, String> {
        let [name, rest @ ..] = n.args.as_slice() else {
            return Err(format!("{}: usage: provider <name> <url>", n.loc()));
        };
        super::keys::good_name(name).map_err(|e| format!("{}: {e}", n.loc()))?;
        let (known, urls) = match rest.split_first() {
            Some((k, urls)) if kind(k).is_some() => (kind(k), urls),
            _ => (kind(name), rest),
        };
        let bases = bases(urls).map_err(|e| format!("{}: {e}", n.loc()))?;
        if bases.is_empty() && known.is_none() {
            return Err(format!(
                "{}: provider {name} needs a URL, nginr does not know it",
                n.loc()
            ));
        }
        let mut p = Provider::new(name, known, bases);
        for c in n.children() {
            let e = |m: String| format!("{}: {m}", c.loc());
            let one = match c.args.as_slice() {
                [v] => Some(v.as_str()),
                _ => None,
            };
            match c.name.as_str() {
                "key" => p.set_key(one.unwrap_or("")).map_err(e)?,
                "key_file" => {
                    let f = one.ok_or_else(|| e("key_file needs a path".into()))?;
                    let v = std::fs::read_to_string(f).map_err(|x| e(format!("{f}: {x}")))?;
                    p.set_key(v.trim()).map_err(|x| e(format!("{f}: {x}")))?;
                }
                "format" => p.set_format(&c.args).map_err(e)?,
                o => return Err(e(format!("unknown provider option '{o}'"))),
            }
        }
        // the usual key goes to the usual address only
        if p.key.is_none() && urls.is_empty() {
            p.key_from_env();
        }
        Ok(p)
    }

    /// One that a command added.
    pub fn saved(
        s: &crate::saved::Provider,
        storage: &std::path::Path,
    ) -> Result<Provider, String> {
        super::keys::good_name(&s.name)?;
        let known = match &s.kind {
            Some(k) => Some(kind(k).ok_or_else(|| format!("nginr does not know {k}"))?),
            None => None,
        };
        let bases = bases(&s.urls)?;
        if bases.is_empty() && known.is_none() {
            return Err(format!("{} needs a URL", s.name));
        }
        let mut p = Provider::new(&s.name, known, bases);
        (p.saved, p.hint) = (true, s.hint.clone());
        if !s.format.is_empty() {
            p.set_format(&s.format)?;
        }
        match s.open(storage) {
            Ok(Some(k)) => p.set_key(&k)?,
            Ok(None) if s.urls.is_empty() && known.is_some_and(|k| !k.env.is_empty()) => {
                p.trouble = Some(format!("{} has no key", s.name));
            }
            Ok(None) => {}
            Err(e) => p.trouble = Some(e),
        }
        Ok(p)
    }

    fn set_format(&mut self, all: &[String]) -> Result<(), String> {
        if all.is_empty() || all.iter().any(|a| a != "openai" && a != "anthropic") {
            return Err("format is openai, anthropic or both".into());
        }
        self.openai = all.iter().any(|a| a == "openai");
        self.anthropic = all.iter().any(|a| a == "anthropic");
        Ok(())
    }

    fn set_key(&mut self, key: &str) -> Result<(), String> {
        if key.is_empty() {
            return Err("the key is empty. Is the environment variable set?".into());
        }
        let make = |s: String| {
            let mut v = HeaderValue::from_str(&s).map_err(|_| "the key is not valid")?;
            v.set_sensitive(true);
            Ok::<_, String>(v)
        };
        self.key = Some((make(key.into())?, make(format!("Bearer {key}"))?));
        self.hint = crate::saved::hint(key);
        Ok(())
    }

    /// The headers that carry the key.
    pub fn sign(&self, mut b: http::request::Builder, anthropic: bool) -> http::request::Builder {
        if let Some((plain, bearer)) = &self.key {
            if anthropic {
                b = b.header("x-api-key", plain);
            }
            if !anthropic || !self.is("anthropic") {
                b = b.header(http::header::AUTHORIZATION, bearer);
            }
        }
        b
    }

    /// Ask it something that costs nothing.
    pub async fn check(&self) -> Said {
        if let Some(t) = &self.trouble {
            return Said::Nothing(t.clone());
        }
        if self.is("openrouter") {
            // its list of models is for everybody
            match self.get("/key").await {
                Ok((200, _)) => {}
                Ok((401 | 403, _)) => return Said::No,
                Ok((s, _)) => return Said::Nothing(format!("it answered {s}")),
                Err(e) => return Said::Nothing(e),
            }
        }
        let path = if self.anthropic && !self.openai {
            "/models?limit=1000"
        } else {
            "/models"
        };
        match self.get(path).await {
            Ok((200, b)) => Said::Yes(models(&b)),
            // Gemini and xAI say 400 to a wrong key
            Ok((401 | 403, _)) => Said::No,
            Ok((400, _)) if self.is("gemini") || self.is("xai") => Said::No,
            Ok((s, _)) => Said::Nothing(format!("it answered {s}")),
            Err(e) => Said::Nothing(e),
        }
    }

    async fn get(&self, path: &str) -> Result<(u16, bytes::Bytes), String> {
        use http_body_util::BodyExt;
        let base = &self.places.first().ok_or("it has no address")?.base;
        let anthropic = self.anthropic && !self.openai;
        let mut b = http::Request::get(format!("{base}{path}")).header("user-agent", "nginr");
        if anthropic {
            b = b.header("anthropic-version", super::VERSION);
        }
        let req = self.sign(b, anthropic).body(crate::http::full_body(""));
        let req = req.map_err(|e| e.to_string())?;
        let run = async {
            let r = crate::proxy::transport::client(&Default::default());
            let r = r.request(req).await.map_err(|e| {
                let why = std::error::Error::source(&e).map(|s| format!(" ({s})"));
                format!("{base} can not be reached{}", why.unwrap_or_default())
            })?;
            let status = r.status().as_u16();
            let body = r.into_body().map_err(Into::into).boxed_unsync();
            let b = crate::http::read_body(body, 16 << 20).await;
            Ok((status, b.ok().flatten().unwrap_or_default()))
        };
        let limit = Duration::from_secs(8);
        let r = tokio::time::timeout(limit, run).await;
        r.unwrap_or_else(|_| Err("no answer in time".into()))
    }

    /// The names of its models, asked for once an hour.
    pub async fn models(&self) -> Arc<Vec<String>> {
        let mut l = self.list.lock().await;
        if let Some((at, all)) = &*l {
            // after a failure sooner
            let keep = if all.is_empty() { 30 } else { 3600 };
            if at.elapsed() < Duration::from_secs(keep) {
                return all.clone();
            }
        }
        let all = match self.check().await {
            Said::Yes(v) => v,
            _ => vec![],
        };
        let all = Arc::new(all);
        *l = Some((Instant::now(), all.clone()));
        all
    }

    pub fn show(&self) -> serde_json::Value {
        let urls: Vec<_> = self.places.iter().map(|p| &p.base).collect();
        let format = [("openai", self.openai), ("anthropic", self.anthropic)];
        let format: Vec<_> = format.iter().filter(|f| f.1).map(|f| f.0).collect();
        serde_json::json!({
            "name": *self.name, "kind": self.kind.map(|k| k.name), "urls": urls,
            "key": self.key.is_some(), "hint": self.hint, "trouble": self.trouble,
            "from": super::from(self.saved),
            // whether it is where this kind always is
            "usual": self.kind.is_some_and(|k| urls.len() == 1 && *urls[0] == *k.base),
            "format": format,
        })
    }
}

fn models(b: &[u8]) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_slice(b).unwrap_or_default();
    let all = v["data"].as_array().or(v.as_array());
    all.into_iter()
        .flatten()
        .filter_map(|m| m["id"].as_str())
        // Gemini puts it in front of every name and takes them without
        .map(|m| m.strip_prefix("models/").unwrap_or(m).to_string())
        .filter(|m| (1..=200).contains(&m.len()) && !m.chars().any(char::is_control))
        .take(5000)
        .collect()
}

fn bases(urls: &[String]) -> Result<Vec<String>, String> {
    urls.iter().map(|u| base(u)).collect()
}

fn base(u: &str) -> Result<String, String> {
    let bad = || format!("'{u}' is not a URL such as http://10.0.0.5:8000");
    let uri: http::Uri = u.parse().map_err(|_| bad())?;
    let host = uri.authority().ok_or_else(bad)?;
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || host.as_str().contains('@')
        || uri.query().is_some()
    {
        return Err(bad());
    }
    let u = u.trim_end_matches('/');
    // nearly every server has it there
    Ok(match uri.path() {
        "" | "/" => format!("{u}/v1"),
        _ => u.to_string(),
    })
}

fn now_ms() -> u64 {
    static START: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    START.elapsed().as_millis() as u64
}

/// A model at a provider.
pub struct Target {
    pub provider: Arc<Provider>,
    /// Its name there. A `*` is filled with what the one of the public name matched.
    pub model: String,
    /// For logs and metrics.
    pub label: Arc<str>,
    /// Until when each place is left alone after a failure.
    rest: Vec<AtomicU64>,
}

impl Target {
    pub fn new(provider: Arc<Provider>, model: &str) -> Target {
        Target {
            label: format!("{}/{model}", provider.name).into(),
            rest: provider.places.iter().map(|_| AtomicU64::new(0)).collect(),
            model: model.into(),
            provider,
        }
    }

    pub fn rest(&self, place: usize, how_long: Duration) {
        self.rest[place].store(now_ms() + how_long.as_millis() as u64, Ordering::Relaxed);
    }

    pub fn well(&self, place: usize) {
        self.rest[place].store(0, Ordering::Relaxed);
    }
}

/// Where to try, in this order: the targets as they are written, the places of each by how
/// busy they are, and those that failed a moment ago last. If all did, one may still be back.
pub fn order(targets: &[Target]) -> Vec<(&Target, usize)> {
    let now = now_ms();
    let (mut good, mut resting) = (Vec::new(), Vec::new());
    for t in targets.iter().filter(|t| t.provider.trouble.is_none()) {
        let mut places: Vec<_> = (0..t.provider.places.len())
            .map(|i| {
                (
                    t.provider.places[i].busy.load(Ordering::Relaxed),
                    fastrand::u8(..),
                    i,
                )
            })
            .collect();
        places.sort_unstable();
        for (_, _, i) in places {
            match t.rest[i].load(Ordering::Relaxed) > now {
                true => resting.push((t, i)),
                false => good.push((t, i)),
            }
        }
    }
    good.extend(resting);
    good
}

/// One request on its way to a place.
pub struct Busy(Arc<Provider>, usize);

impl Busy {
    pub fn new(p: &Arc<Provider>, place: usize) -> Busy {
        p.places[place].busy.fetch_add(1, Ordering::Relaxed);
        Busy(p.clone(), place)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.places[self.1].busy.fetch_sub(1, Ordering::Relaxed);
    }
}
