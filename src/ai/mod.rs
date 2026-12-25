//! `ai { … }`: one address for all AI providers.
//!
//! ```text
//! ai {
//!     model smart  anthropic/claude-opus-5-6 openai/gpt-4o
//!     model local  gpu/qwen3
//!     provider gpu http://10.0.0.5:8000 http://10.0.0.6:8000
//! }
//! ```
//!
//! `ai` alone is enough. Providers, models and the keys of clients can also come from
//! `nginr ai`, see [`manage`], and are encrypted in the storage directory.
//!
//! A client speaks the API of OpenAI or of Anthropic, whichever it knows, and names a model
//! of this list. The first target that works answers, and if it speaks the other API the
//! request and the answer are translated.
//!
//! What keeps it safe:
//! - Where a request goes and with which key is only in the config. Nothing a client sends
//!   can change it, and a redirect is not followed.
//! - A request to a provider is written from nothing. No header of the client reaches it but
//!   the few named here, and none of the provider the client.
//! - Every path that costs money asks for a key and is counted. All others are not here.
//! - What a client asks and gets is in no log. Neither is what a provider says when it
//!   refuses our key.
//!
//! Experimental.

mod convert;
pub mod keys;
pub mod manage;
mod provider;
mod sse;
pub mod stats;

use crate::config::parser::Node;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, Resp, full_body, pieces_body};
use crate::proxy::watch::{at, now_ms};
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Incoming;
use keys::{Key, Keys};
use provider::{Busy, Provider, Target};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// How many places one request tries at most.
const TRIES: usize = 8;
/// How long a target is left alone after a failure, if it does not say itself.
const REST: Duration = Duration::from_secs(10);
/// After our key was refused. Somebody has to do something about it.
const REFUSED: Duration = Duration::from_secs(60);
const LONGEST_REST: Duration = Duration::from_secs(300);
/// How many times its limit a stream may take to begin while the provider says it is alive.
const PATIENCE: u32 = 5;
/// A connection that was idle can be closed just as it is used again. That shows at once.
const STALE: Duration = Duration::from_secs(1);
/// How long a stream may be silent once it runs.
const SILENCE: Duration = Duration::from_secs(300);
/// The largest answer that is not a stream.
const ANSWER: usize = 64 << 20;
const VERSION: &str = "2023-06-01";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Api {
    Chat,
    Responses,
    Embeddings,
    Messages,
    Count,
}

impl Api {
    fn of(path: &str) -> Option<Api> {
        Some(match path {
            "/v1/chat/completions" => Api::Chat,
            "/v1/responses" => Api::Responses,
            "/v1/embeddings" => Api::Embeddings,
            "/v1/messages" => Api::Messages,
            "/v1/messages/count_tokens" => Api::Count,
            _ => return None,
        })
    }
    /// Behind the base address of a provider.
    fn path(self) -> &'static str {
        match self {
            Api::Chat => "/chat/completions",
            Api::Responses => "/responses",
            Api::Embeddings => "/embeddings",
            Api::Messages => "/messages",
            Api::Count => "/messages/count_tokens",
        }
    }
    fn is_anthropic(self) -> bool {
        matches!(self, Api::Messages | Api::Count)
    }
    /// What to ask for `model` at `p` in, None if it can not answer this at all.
    fn at(self, p: &Provider, model: &str) -> Option<Api> {
        if p.is("openrouter") {
            // it has the API of Anthropic for the models of Anthropic, and counts nothing
            let claude = model.trim_start_matches('~').starts_with("anthropic/");
            match self {
                Api::Count => return None,
                Api::Messages if !claude => return Some(Api::Chat),
                _ => {}
            }
        }
        match self {
            Api::Chat if p.openai => Some(Api::Chat),
            Api::Chat => Some(Api::Messages),
            Api::Messages if p.anthropic => Some(Api::Messages),
            Api::Messages => Some(Api::Chat),
            Api::Count if p.anthropic => Some(Api::Count),
            Api::Responses | Api::Embeddings if p.openai => Some(self),
            _ => None,
        }
    }
}

/// Why a request got no answer.
struct Fail {
    status: StatusCode,
    message: String,
    /// What OpenAI calls the code and the parameter, from a provider that said so.
    more: Value,
    retry: Option<Duration>,
}

impl Fail {
    fn new(status: StatusCode, message: impl Into<String>) -> Fail {
        Fail {
            status,
            message: message.into(),
            more: Value::Null,
            retry: None,
        }
    }

    fn json(&self, anthropic: bool) -> Value {
        let s = self.status.as_u16();
        if anthropic {
            let kind = match s {
                401 => "authentication_error",
                403 => "permission_error",
                404 => "not_found_error",
                413 => "request_too_large",
                429 => "rate_limit_error",
                400..500 => "invalid_request_error",
                503 | 529 => "overloaded_error",
                504 => "timeout_error",
                _ => "api_error",
            };
            return json!({"type": "error", "error": {"type": kind, "message": self.message}});
        }
        let (kind, code) = match s {
            401 => ("invalid_request_error", json!("invalid_api_key")),
            404 => ("invalid_request_error", json!("model_not_found")),
            429 => ("rate_limit_exceeded", json!("rate_limit_exceeded")),
            400..500 => ("invalid_request_error", self.more["code"].clone()),
            _ => ("server_error", Value::Null),
        };
        json!({"error": {
            "message": self.message, "type": kind, "param": self.more["param"], "code": code,
        }})
    }

    fn response(&self, anthropic: bool) -> Resp {
        let mut r = answer(self.status, self.json(anthropic).to_string());
        if let Some(d) = self.retry {
            let v = HeaderValue::from(d.as_secs().max(1));
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        if self.status == StatusCode::UNAUTHORIZED {
            let v = HeaderValue::from_static("Bearer");
            r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
        }
        r
    }

    /// As the last thing in a stream.
    fn event(&self, anthropic: bool) -> Bytes {
        let v = self.json(anthropic);
        match anthropic {
            true => format!("event: error\ndata: {v}\n\n").into(),
            false => format!("data: {v}\n\n").into(),
        }
    }
}

fn answer(status: StatusCode, body: impl Into<Bytes>) -> Resp {
    let mut r = http::Response::new(full_body(body));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The fields of a request, each as it was written. What is not changed goes on byte by
/// byte and is not copied: a request can be megabytes long. A field that is there twice is
/// refused: two readers might not take the same one.
struct Fields(Vec<(String, Bytes)>);

struct Found<'a>(Vec<(String, &'a RawValue)>);

impl<'de> Deserialize<'de> for Found<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Found<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Found<'de>, A::Error> {
                let mut out: Vec<(String, &RawValue)> = Vec::new();
                while let Some((k, v)) = m.next_entry()? {
                    if out.iter().any(|(o, _)| *o == k) {
                        return Err(serde::de::Error::custom(format!("'{k}' is there twice")));
                    }
                    if out.len() >= 200 {
                        return Err(serde::de::Error::custom("too many fields"));
                    }
                    out.push((k, v));
                }
                Ok(Found(out))
            }
        }
        d.deserialize_map(V)
    }
}

impl Fields {
    fn read(body: &Bytes) -> serde_json::Result<Fields> {
        let Found(all) = serde_json::from_slice(body)?;
        let part = |(k, v): (String, &RawValue)| (k, body.slice_ref(v.get().as_bytes()));
        Ok(Fields(all.into_iter().map(part).collect()))
    }

    fn get<T: serde::de::DeserializeOwned>(&self, k: &str) -> Option<T> {
        let (_, v) = self.0.iter().find(|(n, _)| n == k)?;
        serde_json::from_slice(v).ok()
    }

    /// The request again, with other values for some fields. Together the pieces are the text.
    fn with(&self, new: &[(&str, Value)]) -> VecDeque<Bytes> {
        /// What is shorter is cheaper to copy than to send on its own.
        const LONG: usize = 16 << 10;
        let mut pieces = VecDeque::new();
        let mut out = vec![b'{'];
        let mut first = true;
        let mut key = |out: &mut Vec<u8>, k: &str| {
            if !std::mem::take(&mut first) {
                out.push(b',');
            }
            out.extend_from_slice(Value::from(k).to_string().as_bytes());
            out.push(b':');
        };
        for (k, v) in &self.0 {
            key(&mut out, k);
            match new.iter().find(|(n, _)| n == k) {
                Some((_, v)) => out.extend_from_slice(v.to_string().as_bytes()),
                None if v.len() < LONG => out.extend_from_slice(v),
                None => {
                    pieces.push_back(std::mem::take(&mut out).into());
                    pieces.push_back(v.clone());
                }
            }
        }
        for (k, v) in new {
            if !self.0.iter().any(|(n, _)| n == k) {
                key(&mut out, k);
                out.extend_from_slice(v.to_string().as_bytes());
            }
        }
        out.push(b'}');
        pieces.push_back(out.into());
        pieces
    }

    /// The request as a value, to translate it.
    fn value(&self, model: Value) -> serde_json::Result<Value> {
        let mut all = serde_json::Map::new();
        for (k, v) in &self.0 {
            all.insert(k.clone(), serde_json::from_slice(v)?);
        }
        all.insert("model".into(), model);
        Ok(all.into())
    }
}

struct Model {
    name: String,
    /// Made by a command and not in the config.
    saved: bool,
    targets: Vec<Target>,
}

/// What the `*` of `pattern` stands for in `name`. Without one they have to be equal.
fn matched<'a>(pattern: &str, name: &'a str) -> Option<&'a str> {
    match pattern.split_once('*') {
        Some((a, b)) => name.strip_prefix(a)?.strip_suffix(b),
        None => (pattern == name).then_some(""),
    }
}

fn from(saved: bool) -> &'static str {
    if saved { "saved" } else { "config" }
}

pub struct Ai {
    providers: Vec<Arc<Provider>>,
    public: bool,
    keys: Keys,
    models: Vec<Model>,
    /// How long to wait for the beginning of an answer: of a stream, and of a whole one.
    timeout: (Duration, Duration),
    max_body: usize,
}

impl Ai {
    pub fn build(
        n: &Node,
        storage: &std::path::Path,
        saved: &crate::saved::Saved,
    ) -> Result<Ai, String> {
        if let Some(a) = n.args.first() {
            return Err(format!("{}: ai takes a block, not '{a}'", n.loc()));
        }
        let mut ai = Ai {
            providers: vec![],
            public: false,
            keys: Keys::default(),
            models: vec![],
            timeout: (Duration::from_secs(120), Duration::from_secs(600)),
            max_body: 32 << 20,
        };
        let mut own: HashMap<String, Arc<Provider>> = HashMap::new();
        for c in n.children().iter().filter(|c| c.name == "provider") {
            let p = Provider::build(c)?;
            let name = p.name.to_string();
            if own.insert(name.clone(), Arc::new(p)).is_some() {
                return Err(format!("{}: provider {name} is there twice", c.loc()));
            }
        }
        for s in &saved.providers {
            if own.contains_key(&s.name) {
                continue;
            }
            match Provider::saved(s, storage) {
                Ok(p) => {
                    own.insert(s.name.clone(), Arc::new(p));
                }
                Err(e) => tracing::error!("ai: the saved provider {}: {e}", s.name),
            }
        }
        ai.providers = own.values().cloned().collect();
        ai.providers.sort_by(|a, b| a.name.cmp(&b.name));
        for c in n.children() {
            match c.name.as_str() {
                "provider" => {}
                "key" => ai.keys.add(c)?,
                "model" => {
                    let [name, targets @ ..] = c.args.as_slice() else {
                        return Err(format!(
                            "{}: usage: model <name> <provider>/<model>",
                            c.loc()
                        ));
                    };
                    ai.model(name, targets, false, &mut own)
                        .map_err(|e| format!("{}: {e}", c.loc()))?
                }
                "public" if c.args.is_empty() => ai.public = true,
                "timeout" => {
                    let d = c.duration()?;
                    if d.is_zero() {
                        return Err(format!("{}: timeout must be above 0", c.loc()));
                    }
                    ai.timeout = (d, d);
                }
                "max_body" => ai.max_body = c.size()? as usize,
                o => return Err(format!("{}: unknown ai option '{o}'", c.loc())),
            }
        }
        if ai.public && !ai.keys.is_empty() {
            return Err(format!(
                "{}: `public` lets everybody in, so keys have no use",
                n.loc()
            ));
        }
        for m in &saved.models {
            if ai.models.iter().any(|o| o.name == m.name) {
                continue;
            }
            if let Err(e) = ai.model(&m.name, &m.targets, true, &mut own) {
                tracing::error!("ai: the saved model {}: {e}", m.name);
            }
        }
        // whatever a provider has, as <provider>/<model>
        for p in &ai.providers {
            let name = format!("{}/*", p.name);
            if !ai.models.iter().any(|m| m.name == name) {
                ai.models.push(Model {
                    targets: vec![Target::new(p.clone(), "*")],
                    saved: p.saved,
                    name,
                });
            }
        }
        if !ai.public {
            for k in &saved.keys {
                if let Err(e) = ai.keys.add_saved(k) {
                    tracing::error!("ai: a saved key: {e}");
                }
            }
            if ai.keys.is_empty() {
                tracing::warn!(
                    "{}: ai lets nobody in yet. `nginr ai key <name>` generates a key for an app",
                    n.loc()
                );
            }
        }
        if ai.models.is_empty() {
            tracing::warn!(
                "{}: ai has no provider yet. Add one with `nginr ai add anthropic`",
                n.loc()
            );
        }
        let mut all: Vec<_> = own.values().filter_map(|p| p.trouble.as_ref()).collect();
        all.sort();
        for t in all {
            tracing::warn!("ai: {t}");
        }
        Ok(ai)
    }

    /// `<name> <provider>/<model>…`
    fn model(
        &mut self,
        name: &str,
        targets: &[String],
        saved: bool,
        own: &mut HashMap<String, Arc<Provider>>,
    ) -> Result<(), String> {
        if targets.is_empty() {
            return Err(format!("model {name} needs a target such as openai/{name}"));
        }
        if self.models.iter().any(|m| m.name == *name) {
            return Err(format!("model {name} is there twice"));
        }
        let mut all = Vec::new();
        for t in targets {
            let Some((p, m)) = t.split_once('/').filter(|(_, m)| !m.is_empty()) else {
                return Err(format!("'{t}' is not <provider>/<model>"));
            };
            keys::good_name(p)?;
            let stars = (name.matches('*').count(), m.matches('*').count());
            if stars.0 > 1 || stars.1 > stars.0 {
                return Err(format!("'{t}' has a * that nothing in '{name}' fills"));
            }
            let p = own
                .entry(p.to_string())
                .or_insert_with(|| Arc::new(Provider::named(p)));
            all.push(Target::new(p.clone(), m));
        }
        self.models.push(Model {
            name: name.into(),
            saved,
            targets: all,
        });
        Ok(())
    }

    fn find(&self, name: &str) -> Option<&Model> {
        let exact = self.models.iter().find(|m| m.name == name);
        exact.or_else(|| {
            self.models
                .iter()
                .find(|m| matched(&m.name, name).is_some_and(|f| !f.is_empty()))
        })
    }

    /// Who asks. None if everybody may, an error with a wrong key.
    fn who(&self, req: &Req) -> Result<Option<Arc<Key>>, Fail> {
        if self.public {
            return Ok(None);
        }
        let k = self.keys.find(req.headers());
        k.map(Some).ok_or_else(|| {
            Fail::new(
                StatusCode::UNAUTHORIZED,
                "This needs a key of this server, as a bearer token or in x-api-key.",
            )
        })
    }

    /// The names a client can ask for. What stands for many is asked for at the provider.
    async fn names(&self, key: Option<&Key>) -> Vec<String> {
        let may = |m: &str, asked: &str| key.is_none_or(|k| k.may_use(m, asked));
        let lists = self.models.iter().map(|m| async move {
            let one = m.targets.first().filter(|_| m.name.contains('*'));
            match one {
                None => vec![m.name.clone()],
                Some(t) => (t.provider.models().await.iter())
                    .filter_map(|id| Some(m.name.replace('*', matched(&t.model, id)?)))
                    .collect(),
            }
        });
        let lists = futures_util::future::join_all(lists).await;
        let mut out = Vec::new();
        for (m, names) in self.models.iter().zip(lists) {
            out.extend(names.into_iter().filter(|n| may(&m.name, n)));
        }
        let mut seen = std::collections::HashSet::new();
        out.retain(|n| seen.insert(n.clone()));
        out
    }

    /// `/v1/models` and `/v1/models/<name>`, with the models this key may use.
    async fn list(
        &self,
        key: Option<Arc<Key>>,
        anthropic: bool,
        one: Option<&str>,
    ) -> Result<Resp, Fail> {
        let show = |m: &String| match anthropic {
            true => json!({"type": "model", "id": m, "display_name": m,
                "created_at": "2025-01-01T00:00:00Z"}),
            false => json!({"id": m, "object": "model", "created": 1735689600,
                "owned_by": "nginr"}),
        };
        let all = self.names(key.as_deref()).await;
        let v = match one {
            Some(id) => {
                let id = percent_encoding::percent_decode_str(id).decode_utf8_lossy();
                let m = all.iter().find(|m| **m == *id);
                m.map(show).ok_or_else(no_model)?
            }
            None => {
                let id = |v: Option<&String>| v.map_or(Value::Null, |v| v.as_str().into());
                match anthropic {
                    true => json!({"has_more": false, "first_id": id(all.first()),
                        "last_id": id(all.last()),
                        "data": all.iter().map(show).collect::<Vec<_>>()}),
                    false => json!({"object": "list",
                        "data": all.iter().map(show).collect::<Vec<_>>()}),
                }
            }
        };
        Ok(answer(StatusCode::OK, v.to_string()))
    }

    /// A name without its provider is not guessed at: the same model can be somewhere else at
    /// another price. The client hears which ones there are.
    async fn no_such(&self, name: &str, key: Option<&Key>) -> Fail {
        let mut f = no_model();
        if name.contains('/') || name.len() > 200 {
            return f;
        }
        let end = format!("/{name}");
        let all = self.names(key).await;
        let near: Vec<_> = all.iter().filter(|m| m.ends_with(&end)).take(5).collect();
        if !near.is_empty() {
            let near: Vec<_> = near.iter().map(|m| m.as_str()).collect();
            f.message = format!("There is no model of that name. Try {}.", near.join(" or "));
        }
        f
    }

    async fn ask(&self, api: Api, req: Req, ctx: &mut Ctx) -> Result<Resp, Fail> {
        // before anything of the body is read
        let key = self.who(&req)?;
        ctx.user = key.as_ref().map(|k| k.name.to_string());
        let bad = |m: String| Fail::new(StatusCode::BAD_REQUEST, m);
        let (head, body) = req.into_parts();
        if let Some(e) = head.headers.get(header::CONTENT_ENCODING)
            && !e.as_bytes().eq_ignore_ascii_case(b"identity")
        {
            return Err(Fail::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "The request must not be compressed.",
            ));
        }
        let too_large = || Fail::new(StatusCode::PAYLOAD_TOO_LARGE, "The request is too large.");
        let body = match crate::http::read_body(body, self.max_body).await {
            Ok(b) => b.ok_or_else(too_large)?,
            Err(e) if e.is::<http_body_util::LengthLimitError>() => return Err(too_large()),
            Err(_) => return Err(bad("The request could not be read.".into())),
        };
        let fields =
            Fields::read(&body).map_err(|e| bad(format!("The request is not valid JSON: {e}")))?;
        let name: String = fields
            .get("model")
            .ok_or_else(|| bad("The request names no model.".into()))?;
        let model = self
            .find(&name)
            .filter(|m| (key.as_ref()).is_none_or(|k| k.may_use(&m.name, &name)));
        let Some(model) = model else {
            return Err(self.no_such(&name, key.as_deref()).await);
        };
        if key.as_ref().is_some_and(|k| k.is_limited())
            && let Some(f) = other_models(&fields, &name)
        {
            return Err(bad(format!(
                "This key may use certain models only, so the request can not have {f}."
            )));
        }
        if fields.get::<bool>("background") == Some(true) {
            // it would be answered elsewhere, where nobody counts it
            return Err(bad("background is not supported.".into()));
        }
        let ask = Ask {
            api,
            stream: fields.get::<bool>("stream") == Some(true),
            fills: matched(&model.name, &name).unwrap_or(""),
            beta: head.headers.get("anthropic-beta").cloned(),
            version: head.headers.get("anthropic-version").cloned(),
            guess: guess(body.len()),
            fields,
        };
        drop(body);
        let counts = |t: &Target| {
            api.at(&t.provider, &t.model.replace('*', ask.fills))
                .is_some()
        };
        if api == Api::Count && !model.targets.iter().any(counts) {
            let v = json!({"input_tokens": ask.guess});
            return Ok(answer(StatusCode::OK, v.to_string()));
        }
        let max = ["max_completion_tokens", "max_tokens", "max_output_tokens"];
        let max = max.iter().find_map(|k| ask.fields.get::<u64>(k));
        let aside = match api {
            Api::Count => 0,
            Api::Embeddings => ask.guess,
            _ => ask.guess.saturating_add(max.unwrap_or(1000)),
        };
        // more than a model can take or give
        let aside = aside.min(1_000_000);
        if let Some(k) = &key {
            k.enter(aside).map_err(|wait| Fail {
                retry: Some(wait),
                ..Fail::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "This key has used up its limit for now.",
                )
            })?;
        }
        let bill = Bill {
            who: ctx.user.clone().unwrap_or_default(),
            model: model.name.clone(),
            target: None,
            key,
            aside,
            guess: ask.guess,
            sent: false,
            free: api == Api::Count,
            lost: 0,
            usage: Usage::default(),
        };
        let guess = json!({"input_tokens": ask.guess});
        match self.run(ask, model, bill, ctx).await {
            // Not all can count, and clients only want to know when it gets full.
            Err(f) if api == Api::Count && f.status != StatusCode::BAD_REQUEST => {
                Ok(answer(StatusCode::OK, guess.to_string()))
            }
            r => r,
        }
    }

    async fn run(
        &self,
        ask: Ask<'_>,
        model: &Model,
        mut bill: Bill,
        ctx: &mut Ctx,
    ) -> Result<Resp, Fail> {
        let broken = model.targets.iter().any(|t| t.provider.trouble.is_some());
        let mut last = broken.then(|| {
            Fail::new(
                StatusCode::BAD_GATEWAY,
                "This model is not set up yet. `nginr ai list` on the server says why.",
            )
        });
        for (t, place) in provider::order(&model.targets).into_iter().take(TRIES) {
            let Some(to) = ask.api.at(&t.provider, &t.model.replace('*', ask.fills)) else {
                continue;
            };
            ctx.upstream = Some(t.label.clone());
            bill.target = Some(t.label.clone());
            crate::metrics::UPSTREAM_REQUESTS.inc();
            let limit = if ask.stream {
                self.timeout.0
            } else {
                self.timeout.1
            };
            let alive = AtomicU64::new(now_ms());
            let r = {
                let mut attempt = std::pin::pin!(attempt(&ask, t, place, to, &mut bill, &alive));
                let end = Instant::now() + limit * PATIENCE;
                loop {
                    let seen = alive.load(Ordering::Relaxed);
                    let due = end.min(at(seen) + limit);
                    match tokio::time::timeout_at(due.into(), attempt.as_mut()).await {
                        Ok(r) => break Some(r),
                        // a model that waits or thinks sends comments
                        Err(_) if Instant::now() < end && alive.load(Ordering::Relaxed) > seen => {}
                        Err(_) => break None,
                    }
                }
            };
            let r = match r {
                Some(r) => r,
                None => {
                    if !bill.free {
                        bill.lost += ask.guess;
                    }
                    Err(Trouble::Next(
                        Fail::new(
                            StatusCode::GATEWAY_TIMEOUT,
                            "The model did not answer in time.",
                        ),
                        REST,
                        format!("no answer in {limit:?}"),
                    ))
                }
            };
            match r {
                Ok((busy, begun)) => {
                    t.well(place);
                    return Ok(match begun {
                        Begun::Whole(b) => answer(StatusCode::OK, b),
                        Begun::Stream(mut f) => {
                            f.bill = Some(bill);
                            f.busy = Some(busy);
                            f.response()
                        }
                    });
                }
                Err(Trouble::Client(f)) => {
                    // the provider said no before it did anything
                    bill.sent = false;
                    return Err(f);
                }
                Err(Trouble::Next(f, rest, why)) => {
                    bill.sent = false;
                    if ask.api == Api::Count {
                        // that says nothing about its answers
                        last = Some(f);
                        continue;
                    }
                    t.rest(place, rest);
                    crate::metrics::UPSTREAM_ERRORS.inc();
                    stats::failed(&model.name, &t.label);
                    tracing::warn!(model = %model.name, target = %t.label, "ai: {why}");
                    last = Some(f);
                }
            }
        }
        Err(last.unwrap_or_else(|| {
            Fail::new(
                StatusCode::BAD_REQUEST,
                "This model can not be used with this endpoint.",
            )
        }))
    }
}

/// What makes a provider use another model than the one that was asked for. OpenRouter has
/// many of these, and Anthropic some.
fn other_models(f: &Fields, name: &str) -> Option<&'static str> {
    if name.contains("@preset") {
        return Some("a preset");
    }
    let given = |k: &&str| f.get::<Value>(k).is_some_and(|v| !v.is_null());
    let one = ["models", "fallbacks", "preset", "plugins"];
    one.into_iter().find(given).or_else(|| {
        let tools = f.get::<Vec<Value>>("tools").unwrap_or_default();
        let runs_one = |t: &Value| {
            let kind = t["type"].as_str().unwrap_or("");
            !t["model"].is_null() || kind.starts_with("openrouter:")
        };
        tools.iter().any(runs_one).then_some("such a tool")
    })
}

fn no_model() -> Fail {
    // the same for one that is not there and one this key may not use
    Fail::new(
        StatusCode::NOT_FOUND,
        "There is no such model for this key.",
    )
}

/// About how many tokens so many bytes are. Pictures are long and cost little.
fn guess(bytes: usize) -> u64 {
    (bytes as u64 / 4).clamp(1, 100_000)
}

struct Ask<'a> {
    api: Api,
    stream: bool,
    fills: &'a str,
    beta: Option<HeaderValue>,
    version: Option<HeaderValue>,
    guess: u64,
    fields: Fields,
}

impl Ask<'_> {
    /// The body for a target that is asked in `to`.
    fn body(&self, t: &Target, to: Api) -> Result<VecDeque<Bytes>, Fail> {
        let model: Value = t.model.replace('*', self.fills).into();
        if to == self.api {
            let mut new = vec![("model", model)];
            if to == Api::Chat && self.stream {
                // the only way to learn what it cost
                let o = self.fields.get::<Value>("stream_options");
                let mut o = o.filter(Value::is_object).unwrap_or_else(|| json!({}));
                o["include_usage"] = true.into();
                new.push(("stream_options", o));
            }
            return Ok(self.fields.with(&new));
        }
        let bad = |e: String| Fail::new(StatusCode::BAD_REQUEST, e);
        let v = self.fields.value(model).map_err(|e| bad(e.to_string()))?;
        let v = match to {
            Api::Messages => convert::chat_to_messages(&v),
            _ => convert::messages_to_chat(&v, t.provider.is("openai")),
        };
        Ok([v.map_err(bad)?.to_string().into()].into())
    }
}

enum Trouble {
    /// The fault of the request, nobody else would answer it either.
    Client(Fail),
    /// The next one may do better. What the client hears if there is none, how long to leave
    /// this one alone, and what goes into the log.
    Next(Fail, Duration, String),
}

enum Begun {
    Whole(Bytes),
    Stream(Box<Flow>),
}

/// One request to one place, until it is clear that an answer comes.
async fn attempt(
    ask: &Ask<'_>,
    t: &Target,
    place: usize,
    to: Api,
    bill: &mut Bill,
    alive: &AtomicU64,
) -> Result<(Busy, Begun), Trouble> {
    let p = &t.provider;
    let body = ask.body(t, to).map_err(Trouble::Client)?;
    let make = |body: VecDeque<Bytes>| {
        let b = http::Request::post(format!("{}{}", p.places[place].base, to.path()))
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::ACCEPT,
                if ask.stream {
                    "text/event-stream"
                } else {
                    "application/json"
                },
            )
            .header(header::USER_AGENT, "nginr");
        let mut b = p.sign(b, to.is_anthropic());
        if to.is_anthropic() {
            let same = ask.api == to;
            let v = ask.version.clone().filter(|_| same);
            b = b.header(
                "anthropic-version",
                v.unwrap_or(HeaderValue::from_static(VERSION)),
            );
            if let Some(v) = ask.beta.clone().filter(|_| same) {
                b = b.header("anthropic-beta", v);
            }
        }
        b.body(pieces_body(body))
    };
    let nobody = |why: String| {
        let f = Fail::new(StatusCode::BAD_GATEWAY, "The model can not be reached.");
        Trouble::Next(f, REST, why)
    };
    let req = make(body.clone()).map_err(|e| nobody(e.to_string()))?;
    let busy = Busy::new(p, place);
    bill.sent = true;
    let client = crate::proxy::transport::client(&Default::default());
    let t0 = Instant::now();
    let mut r = client.request(req).await;
    if let Err(e) = &r
        && t0.elapsed() < STALE
        && hung_up(e)
        && let Ok(again) = make(body)
    {
        r = client.request(again).await;
    }
    let r = r.map_err(|e| match std::error::Error::source(&e) {
        Some(s) => nobody(format!("{e}: {s}")),
        None => nobody(e.to_string()),
    })?;
    let (head, body) = r.into_parts();
    if !head.status.is_success() {
        if head.status == StatusCode::NOT_FOUND && t.model.contains('*') {
            // the client made this name up, that is no reason to leave the others waiting
            return Err(Trouble::Client(no_model()));
        }
        return Err(refused(head, body, p.is("openrouter")).await);
    }
    let kind = head.headers.get(header::CONTENT_TYPE);
    let is_stream = kind.is_some_and(|k| k.as_bytes().starts_with(b"text/event-stream"));
    if !is_stream {
        let read = crate::http::read_body(body.map_err(Into::into).boxed_unsync(), ANSWER);
        let whole = match read.await {
            Ok(Some(b)) => b,
            Ok(None) => return Err(nobody("the answer is too large".into())),
            Err(e) => return Err(nobody(format!("the answer broke off: {e}"))),
        };
        let v: Value = match serde_json::from_slice(&whole) {
            Ok(v @ Value::Object(_)) => v,
            _ => return Err(nobody("the answer is not JSON".into())),
        };
        if !v["error"].is_null() {
            // OpenRouter puts the status in there when its own provider failed
            let kind = v["error"]["code"].as_u64().unwrap_or(0);
            if matches!(kind, 400 | 413 | 422) {
                return Err(said_no(StatusCode::BAD_REQUEST, &v));
            }
            return Err(nobody(format!("the answer is an error ({kind})")));
        }
        bill.usage.read(&v);
        if ask.api != Api::Embeddings {
            bill.usage.guess = guess(whole.len());
        }
        let whole = match (ask.api, to) {
            (a, b) if a == b => whole,
            (Api::Chat, _) => convert::message_to_chat(&v).to_string().into(),
            _ => convert::chat_to_message(&v).to_string().into(),
        };
        return Ok((busy, Begun::Whole(whole)));
    }
    let count = ask.fields.get::<Value>("stream_options");
    let count = count.is_some_and(|o| o["include_usage"] == true);
    let mut f = Box::new(Flow {
        body,
        reader: Default::default(),
        anthropic: ask.api.is_anthropic(),
        form: match (ask.api, to) {
            (Api::Chat, Api::Messages) => Form::ToChat(convert::ToChat::new(count)),
            (Api::Messages, Api::Chat) => Form::ToMessages(Default::default()),
            _ => Form::Same {
                hide: to == Api::Chat && !count,
                ended: false,
            },
        },
        ready: VecDeque::new(),
        over: false,
        bill: None,
        usage: Usage::default(),
        busy: None,
    });
    // Until the first event nothing has reached the client, and another target can still
    // take over. Some providers say only here that they are overloaded.
    f.begin(alive).await.map_err(nobody)?;
    Ok((busy, Begun::Stream(f)))
}

/// What an answer that is not a 2xx means.
async fn refused(head: http::response::Parts, body: Incoming, openrouter: bool) -> Trouble {
    let status = head.status;
    let s = status.as_u16();
    let after = head.headers.get(header::RETRY_AFTER);
    let after = after.and_then(|v| v.to_str().ok()?.trim().parse().ok());
    let after = after.map(Duration::from_secs);
    let next = |status, message: &str, rest| {
        Trouble::Next(
            Fail::new(status, message),
            rest,
            format!("the provider answered {s}"),
        )
    };
    match s {
        // OpenRouter also says this to a prompt it does not like. That is one client's, and
        // the others can go on.
        403 if openrouter => next(
            StatusCode::BAD_GATEWAY,
            "The model can not be used for this.",
            Duration::ZERO,
        ),
        // what a provider says here can have parts of our key in it
        401..=404 => next(
            StatusCode::BAD_GATEWAY,
            "The model can not be used at the moment.",
            REFUSED,
        ),
        429 => {
            let f = Fail {
                retry: after,
                ..Fail::new(status, "The model has too much to do, try again later.")
            };
            let rest = after
                .unwrap_or(REST)
                .clamp(Duration::from_secs(1), LONGEST_REST);
            Trouble::Next(f, rest, "the provider answered 429".into())
        }
        503 | 529 => next(
            StatusCode::SERVICE_UNAVAILABLE,
            "The model has too much to do, try again later.",
            after.unwrap_or(REST).min(LONGEST_REST),
        ),
        400..500 if s != 408 => {
            let read = crate::http::read_body(body.map_err(Into::into).boxed_unsync(), 1 << 20);
            let b = read.await.ok().flatten().unwrap_or_default();
            let v: Value = serde_json::from_slice(&b).unwrap_or_default();
            // Gemini puts it into a list
            let v = if v.is_array() { &v[0] } else { &v };
            let said = v["error"]["message"].as_str().or(v["error"].as_str());
            if said.is_some_and(is_about_us) {
                return next(
                    StatusCode::BAD_GATEWAY,
                    "The model can not be used at the moment.",
                    REFUSED,
                );
            }
            said_no(status, v)
        }
        // a 3xx too: our key goes nowhere but where the config says
        _ => next(StatusCode::BAD_GATEWAY, "The model failed to answer.", REST),
    }
}

/// The provider did not like the request, and the client hears why.
fn said_no(status: StatusCode, v: &Value) -> Trouble {
    let e = &v["error"];
    let said = e["message"]
        .as_str()
        .or(e.as_str())
        .or(v["message"].as_str());
    let said = said.unwrap_or("The provider did not accept the request.");
    Trouble::Client(Fail {
        more: json!({"param": e["param"], "code": e["code"]}),
        ..Fail::new(status, said.chars().take(4000).collect::<String>())
    })
}

/// Gemini and xAI answer 400 to a key that is wrong, and Anthropic when the account is empty.
/// Only at the beginning: further on it may repeat what the client wrote.
fn is_about_us(said: &str) -> bool {
    let said = said.trim_start().to_ascii_lowercase();
    let all = [
        "api key",
        "incorrect api key",
        "invalid api key",
        "your credit balance",
    ];
    all.iter().any(|a| said.starts_with(a))
}

/// Whether the connection ended before a byte of an answer.
fn hung_up(e: &hyper_util::client::legacy::Error) -> bool {
    let mut e: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(s) = e {
        if let Some(h) = s.downcast_ref::<hyper::Error>()
            && h.is_incomplete_message()
        {
            return true;
        }
        if let Some(i) = s.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind::{BrokenPipe, ConnectionReset};
            return matches!(i.kind(), ConnectionReset | BrokenPipe);
        }
        e = s.source();
    }
    false
}

/// Whether an event is the last one of an answer or tells how it ended. Without reading it
/// as JSON: this is asked of every event.
fn is_end(e: &sse::Event) -> bool {
    let names = [
        "message_stop",
        "response.completed",
        "response.incomplete",
        "response.failed",
    ];
    if e.data == "[DONE]" || names.contains(&e.name.as_str()) {
        return true;
    }
    let value = |key: &str| {
        let at = e.data.find(key)? + key.len();
        Some(e.data[at..].trim_start_matches([' ', ':']))
    };
    let kind = value("\"type\"").unwrap_or("");
    let kind = kind.strip_prefix('"').and_then(|k| k.split('"').next());
    kind.is_some_and(|k| names.contains(&k))
        || value("\"finish_reason\"").is_some_and(|v| v.starts_with('"'))
}

/// What a request took, as the provider counts it.
#[derive(Default)]
struct Usage {
    input: u64,
    cached: u64,
    output: u64,
    known: bool,
    /// These are the last numbers, not those of the beginning.
    last: bool,
    /// What the answer may be, for when nobody says it.
    guess: u64,
}

impl Usage {
    /// Look for the numbers in an answer or an event. They are totals, the latest counts.
    fn read(&mut self, v: &Value) {
        let places = [&v["usage"], &v["message"]["usage"], &v["response"]["usage"]];
        for u in places.into_iter().filter(|u| u.is_object()) {
            let n = |k: &str| u[k].as_u64();
            self.known = true;
            self.last = v["type"] != "message_start";
            if let Some(o) = n("output_tokens").or(n("completion_tokens")) {
                self.output = o;
            }
            let read = n("cache_read_input_tokens");
            let wrote = n("cache_creation_input_tokens");
            if let Some(i) = n("prompt_tokens") {
                self.input = i;
                self.cached = u["prompt_tokens_details"]["cached_tokens"]
                    .as_u64()
                    .unwrap_or(0);
            } else if u["input_tokens_details"].is_object() {
                self.input = n("input_tokens").unwrap_or(0);
                self.cached = u["input_tokens_details"]["cached_tokens"]
                    .as_u64()
                    .unwrap_or(0);
            } else if n("input_tokens").is_some() {
                // Anthropic counts the cached ones apart
                self.cached = read.unwrap_or(self.cached);
                self.input = n("input_tokens").unwrap_or(0) + self.cached + wrote.unwrap_or(0);
            }
        }
    }
}

/// Settles what a request took, however it ends: also when the client is gone in the middle.
struct Bill {
    key: Option<Arc<Key>>,
    who: String,
    model: String,
    target: Option<Arc<str>>,
    /// What was set aside for it.
    aside: u64,
    guess: u64,
    /// A provider got it and has not refused it.
    sent: bool,
    free: bool,
    /// Of attempts that ran out of time. The provider worked on them all the same.
    lost: u64,
    usage: Usage,
}

impl Drop for Bill {
    fn drop(&mut self) {
        let u = &mut self.usage;
        if !self.sent || self.free {
            (u.input, u.cached, u.output) = (0, 0, 0);
        } else {
            if !u.known {
                u.input = self.guess;
            }
            if !u.last {
                // it broke off before the final number
                u.output = u.output.max(u.guess);
            }
        }
        if let Some(k) = &self.key {
            k.leave(self.aside, u.input + u.output + self.lost);
        }
        if let Some(t) = self.target.as_ref().filter(|_| self.sent) {
            stats::answered(&self.who, &self.model, t, [u.input, u.cached, u.output]);
        }
    }
}

enum Form {
    /// Passed on as it comes. `hide`: but not the usage, which the client did not ask for.
    /// `ended`: the provider has said that this is all.
    Same {
        hide: bool,
        ended: bool,
    },
    ToChat(convert::ToChat),
    ToMessages(convert::ToMessages),
}

/// A stream on its way from a provider to a client.
struct Flow {
    body: Incoming,
    reader: sse::Reader,
    form: Form,
    anthropic: bool,
    ready: VecDeque<Bytes>,
    /// Nothing more comes from the provider.
    over: bool,
    usage: Usage,
    bill: Option<Bill>,
    busy: Option<Busy>,
}

impl Flow {
    /// Read until the first event. An error if that is one.
    async fn begin(&mut self, alive: &AtomicU64) -> Result<(), String> {
        while self.ready.iter().all(|b| b.starts_with(b":")) {
            if self.over {
                return Err("the stream ended before it began".into());
            }
            self.more(true).await?;
            alive.store(now_ms(), Ordering::Relaxed);
        }
        Ok(())
    }

    /// Take what came next. Only at the beginning is an event with an error one for us.
    async fn more(&mut self, first: bool) -> Result<(), String> {
        let data = match self.body.frame().await {
            Some(Ok(f)) => match f.into_data() {
                Ok(d) => d,
                Err(_) => return Ok(()),
            },
            Some(Err(e)) => return Err(format!("the stream broke off: {e}")),
            None => {
                self.over = true;
                if let Some(e) = self.reader.rest() {
                    self.event(e, first)?;
                }
                return self.end();
            }
        };
        if !self.reader.push(&data) {
            return Err("an event of the stream has no end".into());
        }
        while let Some(e) = self.reader.next() {
            self.event(e, first)?;
        }
        Ok(())
    }

    fn event(&mut self, e: sse::Event, first: bool) -> Result<(), String> {
        if e.data.is_empty() {
            // a comment that keeps the connection open is good for both sides
            if e.raw.starts_with(b":") {
                self.ready.push_back(e.raw);
            }
            return Ok(());
        }
        // one event is about one token
        self.usage.guess += 1;
        let same = matches!(self.form, Form::Same { .. });
        let wants = !same || e.data.contains("\"usage\"") || e.data.contains("\"error\"");
        let v = if wants { convert::read(&e) } else { None };
        let v = v.unwrap_or_default();
        let failed = e.name == "error" || v["type"] == "error" || !v["error"].is_null();
        if failed && (first || !same) {
            // its text is not repeated, only what kind it is
            let kind = ["type", "code"].iter().find_map(|k| v["error"][k].as_str());
            return Err(format!(
                "the stream has an error: {}",
                kind.unwrap_or("unknown")
            ));
        }
        self.usage.read(&v);
        let mut out = Vec::new();
        match &mut self.form {
            Form::Same { hide, ended } => {
                *ended |= is_end(&e);
                let only_usage =
                    v["usage"].is_object() && v["choices"].as_array().is_some_and(Vec::is_empty);
                if !(*hide && only_usage) {
                    out.push(e.raw);
                }
            }
            Form::ToChat(c) => c.event(&v, &mut out),
            Form::ToMessages(c) if e.data == "[DONE]" => {
                c.end(&mut out);
            }
            Form::ToMessages(c) if v.is_object() => c.event(&v, &mut out),
            Form::ToMessages(_) => {}
        }
        self.ready.extend(out);
        Ok(())
    }

    /// The provider is done. Was the answer complete?
    fn end(&mut self) -> Result<(), String> {
        let mut out = Vec::new();
        let done = match &mut self.form {
            Form::Same { ended, .. } => *ended,
            Form::ToChat(c) => c.is_done(),
            Form::ToMessages(c) => c.end(&mut out) || c.is_done(),
        };
        self.ready.extend(out);
        done.then_some(())
            .ok_or("the stream ended too early".into())
    }

    async fn next(&mut self) -> Option<Result<http_body::Frame<Bytes>, crate::http::BoxError>> {
        loop {
            if let Some(b) = self.ready.pop_front() {
                return Some(Ok(http_body::Frame::data(b)));
            }
            if self.over {
                return None;
            }
            let r = match tokio::time::timeout(SILENCE, self.more(false)).await {
                Ok(r) => r,
                Err(_) => Err("the stream went silent".into()),
            };
            if let Err(e) = r {
                let target = self.bill.as_ref().and_then(|b| b.target.as_deref());
                tracing::warn!(target = target.unwrap_or(""), "ai: {e}");
                let f = Fail::new(StatusCode::BAD_GATEWAY, "The model broke off.");
                self.ready.push_back(f.event(self.anthropic));
                self.over = true;
            }
        }
    }

    fn response(self: Box<Self>) -> Resp {
        let body = futures_util::stream::unfold(self, |mut f| async move {
            let r = f.next().await?;
            Some((r, f))
        });
        let mut r = answer(StatusCode::OK, "");
        *r.body_mut() = StreamBody::new(body).boxed_unsync();
        let h = r.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        // a proxy in front must not collect it
        h.insert("x-accel-buffering", HeaderValue::from_static("no"));
        r
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        if let Some(b) = &mut self.bill {
            b.usage = std::mem::take(&mut self.usage);
        }
    }
}

impl Handler for Ai {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let path = req.uri().path();
        let list = path.strip_prefix("/v1/models");
        let list = list.filter(|p| p.is_empty() || p.starts_with('/'));
        let api = Api::of(path);
        if api.is_none() && list.is_none() {
            // a site can have more than this
            return next.run(req, ctx);
        }
        ctx.private = true;
        Box::pin(async move {
            let anthropic = api.is_some_and(Api::is_anthropic)
                || req.headers().contains_key("anthropic-version");
            let wants = if api.is_some() {
                Method::POST
            } else {
                Method::GET
            };
            let r = if req.method() != wants {
                Err(Fail::new(
                    StatusCode::METHOD_NOT_ALLOWED,
                    format!("This takes {wants} only."),
                ))
            } else if let Some(api) = api {
                self.ask(api, req, ctx).await
            } else {
                let key = self.who(&req);
                let (head, _) = req.into_parts();
                let one = head.uri.path().strip_prefix("/v1/models/");
                match key {
                    Ok(k) => self.list(k, anthropic, one).await,
                    Err(e) => Err(e),
                }
            };
            Ok(r.unwrap_or_else(|f| f.response(anthropic)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(s: &str) -> serde_json::Result<Fields> {
        Fields::read(&Bytes::copy_from_slice(s.as_bytes()))
    }

    #[test]
    fn fields_go_on_as_they_are() {
        let text = |p: VecDeque<Bytes>| String::from_utf8(Vec::from(p).concat()).unwrap();
        let src = r#"{"model": "a", "x": {"b":1.0,  "a":[1e2]}, "n":null}"#;
        let new = [("model", json!("b\"")), ("new", json!(true))];
        assert_eq!(
            text(read(src).unwrap().with(&new)),
            r#"{"model":"b\"","x":{"b":1.0,  "a":[1e2]},"n":null,"new":true}"#
        );
        for bad in [
            r#"{"model":"a","model":"b"}"#,
            r#"{"model":"a","\u006dodel":"b"}"#,
            "[]",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
        // long ones are not copied, wherever they are
        let long = format!("[\"{}\"]", "é ".repeat(20_000));
        let src = Bytes::from(format!(
            r#"{{"a":{long},"b":{long},"model":"a","c":1,"d":{long}}}"#
        ));
        let p = Fields::read(&src).unwrap().with(&new);
        let inside = |b: &&Bytes| src.as_ptr_range().contains(&b.as_ptr());
        assert_eq!(p.iter().filter(inside).count(), 3);
        assert_eq!(
            text(p),
            format!(r#"{{"a":{long},"b":{long},"model":"b\"","c":1,"d":{long},"new":true}}"#)
        );
    }

    #[test]
    fn openrouter_in_its_own_way() {
        let o = Provider::named("openrouter");
        let at = |a: Api, m: &str| a.at(&o, m);
        assert_eq!(at(Api::Chat, "anthropic/claude-x"), Some(Api::Chat));
        assert_eq!(at(Api::Messages, "anthropic/claude-x"), Some(Api::Messages));
        assert_eq!(
            at(Api::Messages, "~anthropic/claude-latest"),
            Some(Api::Messages)
        );
        assert_eq!(at(Api::Messages, "openai/gpt-4o"), Some(Api::Chat));
        assert_eq!(at(Api::Count, "anthropic/claude-x"), None);
    }

    #[test]
    fn ways_to_another_model() {
        let other = |s: &str| {
            let f = read(s).unwrap();
            other_models(&f, &f.get::<String>("model").unwrap())
        };
        assert_eq!(
            other(
                r#"{"model":"a","models":null,"tools":[{"type":"function","function":{"name":"model"}}]}"#
            ),
            None
        );
        for bad in [
            r#"{"model":"a","models":["b"]}"#,
            r#"{"model":"a","fallbacks":[{"model":"b"}]}"#,
            r#"{"model":"a@preset/x"}"#,
            r#"{"model":"a","preset":"@preset/x"}"#,
            r#"{"model":"a","plugins":[{"id":"fusion"}]}"#,
            r#"{"model":"a","tools":[{"type":"openrouter:subagent"}]}"#,
            r#"{"model":"a","tools":[{"type":"advisor","model":"b"}]}"#,
        ] {
            assert!(other(bad).is_some(), "{bad}");
        }
    }

    #[test]
    fn stars() {
        assert_eq!(matched("claude-*", "claude-opus"), Some("opus"));
        assert_eq!(matched("*", "x"), Some("x"));
        assert_eq!(matched("a", "a"), Some(""));
        assert_eq!(matched("a", "ab"), None);
        assert_eq!(matched("ab*bc", "abc"), None);
    }

    #[test]
    fn all_ways_to_count() {
        for (v, want) in [
            (
                json!({"usage": {"prompt_tokens": 10, "completion_tokens": 5,
                "prompt_tokens_details": {"cached_tokens": 4}}}),
                [10, 4, 5],
            ),
            (
                json!({"response": {"usage": {"input_tokens": 10, "output_tokens": 5,
                "input_tokens_details": {"cached_tokens": 4}}}}),
                [10, 4, 5],
            ),
            (
                json!({"message": {"usage": {"input_tokens": 6, "output_tokens": 5,
                "cache_read_input_tokens": 4}}}),
                [10, 4, 5],
            ),
            (
                json!({"usage": {"prompt_tokens": 10, "total_tokens": 10}}),
                [10, 0, 0],
            ),
        ] {
            let mut u = Usage::default();
            u.read(&v);
            // a later event with only the output does not lose the rest
            u.read(&json!({"usage": {"output_tokens": null}}));
            assert_eq!([u.input, u.cached, u.output], want, "{v}");
        }
    }
}
