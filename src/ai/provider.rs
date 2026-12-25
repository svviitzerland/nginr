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
    openai(
        "gemini",
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "GEMINI_API_KEY",
    ),
    openai("groq", "https://api.groq.com/openai/v1", "GROQ_API_KEY"),
    openai(
        "mistral",
        "https://api.mistral.ai/openai/v1",
        "MISTRAL_API_KEY",
    ),
    openai("deepseek", "https://api.deepseek.com", "DEEPSEEK_API_KEY"),
    openai("xai", "https://api.x.ai/v1", "XAI_API_KEY"),
    openai("together", "https://api.together.ai/v1", "TOGETHER_API_KEY"),
    openai(
        "openrouter",
        "https://openrouter.ai/api/v1",
        "OPENROUTER_API_KEY",
    ),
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
    pub places: Vec<Place>,
    /// The key alone and as a bearer token. Marked as sensitive, so they print as such.
    pub key: Option<(HeaderValue, HeaderValue)>,
    pub openai: bool,
    pub anthropic: bool,
}

impl Provider {
    fn new(name: &str, bases: Vec<String>, openai: bool, anthropic: bool) -> Provider {
        Provider {
            name: name.into(),
            places: bases
                .into_iter()
                .map(|base| Place {
                    base,
                    busy: AtomicUsize::new(0),
                })
                .collect(),
            key: None,
            openai,
            anthropic,
        }
    }

    /// One that nginr knows, with its key from the environment.
    pub fn known(name: &str, at: &Node) -> Result<Provider, String> {
        let Some(k) = KNOWN.iter().find(|k| k.name == name) else {
            let all: Vec<_> = KNOWN.iter().map(|k| k.name).collect();
            return Err(format!(
                "{}: unknown provider '{name}'. There are {}, and `provider {name} <url>` adds one",
                at.loc(),
                all.join(", ")
            ));
        };
        let mut p = Provider::new(name, vec![k.base.into()], k.openai, k.anthropic);
        if !k.env.is_empty() {
            let v = std::env::var(k.env).unwrap_or_default();
            p.set_key(&v).map_err(|e| {
                format!(
                    "{}: {name} needs a key. Set {} in the environment of nginr, or `provider {name} {{ key_file <path> }}` ({e})",
                    at.loc(),
                    k.env
                )
            })?;
        }
        Ok(p)
    }

    /// `provider <name> [<url>…] { key … | key_file … ; format openai anthropic }`
    pub fn build(n: &Node) -> Result<Provider, String> {
        let [name, urls @ ..] = n.args.as_slice() else {
            return Err(format!("{}: usage: provider <name> <url>", n.loc()));
        };
        let known = KNOWN.iter().find(|k| k.name == name);
        if name.is_empty() || name.contains(['/', '*']) {
            return Err(format!("{}: '{name}' can not name a provider", n.loc()));
        }
        let mut bases = Vec::new();
        for u in urls {
            bases.push(base(u).map_err(|e| format!("{}: {e}", n.loc()))?);
        }
        if bases.is_empty() {
            let k = known.ok_or_else(|| {
                format!(
                    "{}: provider {name} needs a URL, nginr does not know it",
                    n.loc()
                )
            })?;
            bases.push(k.base.into());
        }
        let (openai, anthropic) = known.map_or((true, false), |k| (k.openai, k.anthropic));
        let mut p = Provider::new(name, bases, openai, anthropic);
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
                "format" => {
                    (p.openai, p.anthropic) = (false, false);
                    for a in &c.args {
                        match a.as_str() {
                            "openai" => p.openai = true,
                            "anthropic" => p.anthropic = true,
                            o => {
                                return Err(e(format!("format is openai or anthropic, not '{o}'")));
                            }
                        }
                    }
                    if !p.openai && !p.anthropic {
                        return Err(e("format is openai, anthropic or both".into()));
                    }
                }
                o => return Err(e(format!("unknown provider option '{o}'"))),
            }
        }
        // the usual key goes to the usual address only
        if p.key.is_none() && urls.is_empty() && known.is_some_and(|k| !k.env.is_empty()) {
            p.key = Provider::known(name, n)?.key;
        }
        Ok(p)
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
        Ok(())
    }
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
    for t in targets {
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
