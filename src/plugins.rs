//! Plugins: small WebAssembly files that teach nginr something it does not know itself,
//! for now DNS providers.
//!
//! ```text
//! nginr add hetzner
//! tls {
//!     dns hetzner {$HETZNER_TOKEN}
//! }
//! ```
//!
//! A plugin only computes. It has no files, no network, no environment and no clock. What it
//! can do is ask nginr for a request to one of the hosts it names in its own description,
//! over HTTPS. It gets no more memory, time and requests than set below.
//!
//! Experimental: what a plugin has to look like, described in docs/plugins.md, may change.
//! `API` goes up when it does.

use crate::fetch::fetch;
use crate::util::Cidr;
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use wasmi::{
    Caller, Config, Engine, Extern, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
};

/// The version of the interface between nginr and plugins.
const API: u32 = 1;
/// Where the list of reviewed plugins is. `NGINR_PLUGINS` names another one.
const LIST: &str = "https://raw.githubusercontent.com/svviitzerland/nginr-plugins/main/index.json";
/// For everybody on this machine. Only root can write there, so not nginr itself.
const SYSTEM: &str = "/usr/local/lib/nginr/plugins";

const MAX_FILE: u64 = 8 << 20;
const MEMORY: usize = 32 << 20;
/// Instructions, more or less. A provider takes one or two million.
const FUEL: u64 = 200_000_000;
const REQUESTS: u32 = 40;
const REQUEST: Duration = Duration::from_secs(30);
/// For everything a call does.
const CALL: Duration = Duration::from_secs(120);

/// What a plugin says about itself, in a section of its file named `nginr`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct About {
    pub api: u32,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub about: String,
    /// The only hosts it can reach.
    pub hosts: Vec<String>,
    /// What to write after its name in the config, such as `api token`.
    #[serde(default)]
    pub args: Vec<String>,
    /// How many seconds a new record takes to reach every name server.
    #[serde(default)]
    pub wait: Option<u64>,
}

impl About {
    pub fn usage(&self) -> String {
        let args: String = self.args.iter().map(|a| format!(" <{a}>")).collect();
        format!("dns {}{args}", self.name)
    }

    fn check(&self) -> Result<(), String> {
        if self.api != API {
            return Err(format!(
                "it is made for another version of nginr (interface {}, this one has {API})",
                self.api
            ));
        }
        let host = |h: &String| {
            h.contains('.')
                && h.parse::<std::net::IpAddr>().is_err()
                && h.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b))
        };
        let plain = |s: &String| !s.chars().any(char::is_control) && s.len() <= 200;
        if !good_name(&self.name)
            || self.hosts.is_empty()
            || !self.hosts.iter().all(host)
            || !plain(&self.about)
            || !plain(&self.version)
            || !self.args.iter().all(plain)
        {
            return Err("its description is not valid".into());
        }
        Ok(())
    }
}

/// Also what keeps a name from being a path.
fn good_name(n: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    (1..=40).contains(&n.len()) && n.bytes().all(ok) && !n.starts_with('-')
}

pub struct Plugin {
    pub about: About,
    engine: Engine,
    module: Module,
}

struct State {
    limits: StoreLimits,
    hosts: Vec<String>,
    /// Goes in place of the host, for tests and gateways.
    base: Option<String>,
    rt: tokio::runtime::Handle,
    left: u32,
    until: Instant,
}

impl Plugin {
    pub fn load(bytes: &[u8]) -> Result<Plugin, String> {
        let mut c = Config::default();
        c.consume_fuel(true);
        let engine = Engine::new(&c);
        let module = Module::new(&engine, bytes).map_err(|e| format!("not a plugin: {e}"))?;
        let about = module
            .custom_sections()
            .find(|s| s.name() == "nginr")
            .ok_or("not a plugin: it does not describe itself")?;
        let about: About =
            serde_json::from_slice(about.data()).map_err(|e| format!("its description: {e}"))?;
        about.check()?;
        if let Some(i) = module
            .imports()
            .find(|i| (i.module(), i.name()) != ("nginr", "fetch"))
        {
            return Err(format!(
                "it asks for {}.{}, which plugins do not get",
                i.module(),
                i.name()
            ));
        }
        Ok(Plugin {
            about,
            engine,
            module,
        })
    }

    /// Call `present` or `cleanup`. Runs on a thread that may wait.
    pub async fn call(
        self: &Arc<Self>,
        what: &'static str,
        input: Value,
        base: Option<String>,
    ) -> Result<Value, String> {
        let me = self.clone();
        let rt = tokio::runtime::Handle::current();
        let secrets: Vec<String> = input["args"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| a.as_str())
            .filter(|a| a.len() >= 6)
            .map(str::to_string)
            .collect();
        let r = tokio::task::spawn_blocking(move || me.run(what, &input, base, rt)).await;
        let r = r.unwrap_or_else(|e| Err(e.to_string()));
        r.map_err(|e| {
            // it ends up in the log
            let mut e = e;
            for s in &secrets {
                e = e.replace(s, "***");
            }
            let e: String = e.chars().filter(|c| !c.is_control()).take(300).collect();
            format!("{}: {e}", self.about.name)
        })
    }

    fn run(
        &self,
        what: &str,
        input: &Value,
        base: Option<String>,
        rt: tokio::runtime::Handle,
    ) -> Result<Value, String> {
        let state = State {
            limits: StoreLimitsBuilder::new()
                .memory_size(MEMORY)
                .table_elements(100_000)
                .instances(1)
                .memories(1)
                .tables(4)
                .build(),
            hosts: self.about.hosts.clone(),
            base,
            rt,
            left: REQUESTS,
            until: Instant::now() + CALL,
        };
        let text = |e: wasmi::Error| match e.as_trap_code() {
            Some(wasmi::TrapCode::OutOfFuel) => "stopped, it took too long".to_string(),
            Some(t) => format!("crashed: {t}"),
            None => e.to_string(),
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store.set_fuel(FUEL).map_err(text)?;
        let mut linker = Linker::new(&self.engine);
        linker
            .func_wrap("nginr", "fetch", host_fetch)
            .map_err(|e| e.to_string())?;
        let inst = linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(text)?;
        let mem = inst
            .get_memory(&store, "memory")
            .ok_or("it has no memory")?;
        let alloc = inst
            .get_typed_func::<i32, i32>(&store, "alloc")
            .map_err(text)?;
        let f = inst
            .get_typed_func::<(i32, i32), i64>(&store, what)
            .map_err(text)?;
        let input = input.to_string();
        let at = alloc.call(&mut store, input.len() as i32).map_err(text)?;
        mem.write(&mut store, at as u32 as usize, input.as_bytes())
            .map_err(|e| e.to_string())?;
        let out = f.call(&mut store, (at, input.len() as i32)).map_err(text)?;
        let out = slice(mem.data(&store), out).ok_or("its answer is outside of its memory")?;
        let mut v: Value =
            serde_json::from_slice(out).map_err(|e| format!("its answer is not valid: {e}"))?;
        match v["err"].as_str() {
            Some(e) => Err(e.to_string()),
            None => Ok(v["ok"].take()),
        }
    }
}

/// Where and how long, in one number.
fn slice(mem: &[u8], at: i64) -> Option<&[u8]> {
    let (ptr, len) = ((at as u64 >> 32) as usize, at as u32 as usize);
    mem.get(ptr..ptr.checked_add(len)?)
}

/// `fetch({method, url, headers, body})`, answered with `{status, body}` or `{err}`.
fn host_fetch(mut c: Caller<'_, State>, ptr: i32, len: i32) -> Result<i64, wasmi::Error> {
    let bad = |m: &str| wasmi::Error::new(m.to_string());
    let mem: Memory = c
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| bad("it has no memory"))?;
    let at = (ptr as u32 as i64) << 32 | len as u32 as i64;
    let req = slice(mem.data(&c), at).ok_or_else(|| bad("bad request"))?;
    let req = serde_json::from_slice::<Value>(req);
    let s = c.data_mut();
    let answer = match req {
        Err(e) => json!({"err": e.to_string()}),
        Ok(_) if s.left == 0 || Instant::now() >= s.until => {
            return Err(bad("stopped, it asks for too much"));
        }
        Ok(r) => {
            s.left -= 1;
            match send(s, &r) {
                Ok((status, body)) => json!({"status": status, "body": body}),
                Err(e) => json!({"err": e}),
            }
        }
    }
    .to_string();
    let alloc = c
        .get_export("alloc")
        .and_then(Extern::into_func)
        .ok_or_else(|| bad("it has no alloc"))?
        .typed::<i32, i32>(&c)?;
    let to = alloc.call(&mut c, answer.len() as i32)?;
    mem.write(&mut c, to as u32 as usize, answer.as_bytes())
        .map_err(|_| bad("no room for the answer"))?;
    Ok((to as u32 as i64) << 32 | answer.len() as i64)
}

fn send(s: &State, r: &Value) -> Result<(u16, String), String> {
    let url = r["url"].as_str().unwrap_or("");
    let uri: http::Uri = url.parse().map_err(|_| "bad url")?;
    let host = uri.authority().map_or("", |a| a.as_str());
    // the whole authority, so no port and no `user@` either
    if uri.scheme_str() != Some("https") || !s.hosts.iter().any(|h| h == host) {
        let to: String = host.chars().take(100).collect();
        return Err(format!("nginr does not let it talk to '{to}'"));
    }
    let method = r["method"].as_str().unwrap_or("GET");
    let method = Method::from_bytes(method.as_bytes()).map_err(|_| "bad method")?;
    let mut headers = Vec::new();
    for (k, v) in r["headers"].as_object().into_iter().flatten() {
        let own = ["host", "content-length", "transfer-encoding", "connection"];
        if own.iter().any(|o| k.eq_ignore_ascii_case(o)) {
            return Err(format!("nginr sets {k} itself"));
        }
        headers.push((k.as_str(), v.as_str().unwrap_or("")));
    }
    let to = match &s.base {
        Some(b) => {
            let path = uri.path_and_query().map_or("/", |p| p.as_str());
            format!("{}{path}", b.trim_end_matches('/'))
        }
        None => url.to_string(),
    };
    let body = r["body"].as_str().unwrap_or("").to_string();
    let limit = REQUEST.min(s.until.saturating_duration_since(Instant::now()));
    let (status, b) = s.rt.block_on(fetch(method, &to, &headers, body, limit))?;
    Ok((status.as_u16(), String::from_utf8_lossy(&b).into_owned()))
}

/// Where plugins may be, the first one wins.
fn places() -> [PathBuf; 2] {
    [
        SYSTEM.into(),
        crate::config::build::default_storage().join("plugins"),
    ]
}

fn read(p: &Path) -> Result<Vec<u8>, String> {
    let e = |e: std::io::Error| format!("reading {}: {e}", p.display());
    if std::fs::metadata(p).map_err(e)?.len() > MAX_FILE {
        return Err(format!("{} is too large for a plugin", p.display()));
    }
    std::fs::read(p).map_err(e)
}

/// The installed plugin `name`, or `None`.
pub fn find(name: &str) -> Result<Option<Plugin>, String> {
    if !good_name(name) {
        return Ok(None);
    }
    for d in places() {
        let p = d.join(format!("{name}.wasm"));
        if p.exists() {
            let r = read(&p).and_then(|b| Plugin::load(&b));
            return r.map(Some).map_err(|e| format!("plugin {name}: {e}"));
        }
    }
    Ok(None)
}

/// What people look for as a plugin and already have.
const BUILT_IN: &[(&str, &str)] = &[
    ("waf", "write `waf` in a site"),
    ("ban", "write `ban 10 in 1m for 1h` in a site"),
    ("geoip", "write `geoip` in the global options"),
    (
        "crowdsec",
        "write `crowdsec <url> <key>` in the global options",
    ),
    ("docker", "write `docker` in the global options"),
    ("cache", "write `cache` in a site"),
    ("rate-limit", "write `rate_limit 100r/s` in a site"),
    ("cloudflare", "write `dns cloudflare <api token>` in `tls`"),
    ("httpreq", "write `dns httpreq <url>` in `tls`"),
];

#[derive(Deserialize)]
struct Listed {
    name: String,
    version: String,
    #[serde(default)]
    about: String,
    url: String,
    sha256: String,
}

#[derive(Deserialize)]
struct List {
    plugins: Vec<Listed>,
}

/// GET that follows redirects, which a download from GitHub needs. HTTPS all the way, except
/// from this machine.
async fn get(url: &str) -> Result<Vec<u8>, String> {
    let mut url = url.to_string();
    for _ in 0..5 {
        let uri: http::Uri = url.parse().map_err(|_| format!("bad address {url}"))?;
        let host = uri.host().unwrap_or("").trim_matches(['[', ']']);
        let here = host == "localhost"
            || (host.parse()).is_ok_and(|i| Cidr::parse("127.0.0.0/8").unwrap().contains(i));
        if uri.scheme_str() != Some("https") && !here {
            return Err(format!("{url} is not https"));
        }
        let (status, headers, body) =
            crate::fetch::fetch_all(Method::GET, &url, &[], "", REQUEST).await?;
        if status.is_redirection()
            && let Some(l) = headers.get("location").and_then(|l| l.to_str().ok())
        {
            url = l.to_string();
            continue;
        }
        if !status.is_success() {
            return Err(format!("{url} answered {status}"));
        }
        if body.len() as u64 > MAX_FILE {
            return Err(format!("{url} is too large"));
        }
        return Ok(body.to_vec());
    }
    Err("too many redirects".into())
}

async fn list() -> Result<Vec<Listed>, String> {
    let from = std::env::var("NGINR_PLUGINS").unwrap_or_else(|_| LIST.into());
    let b = match from.contains("://") {
        true => get(&from).await,
        false => read(Path::new(&from)),
    };
    let b = b.map_err(|e| format!("the list of plugins: {e}"))?;
    let l: List = serde_json::from_slice(&b).map_err(|e| format!("the list of plugins: {e}"))?;
    Ok(l.plugins)
}

/// Where `nginr add` puts them: for the whole machine if it may, else for this user.
fn target() -> PathBuf {
    if std::env::var_os("NGINR_DATA").is_none() && is_root() {
        return SYSTEM.into();
    }
    crate::config::build::default_storage().join("plugins")
}

fn is_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: takes nothing and can not fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    false
}

/// `nginr add <name or file>`. The message says how to go on.
pub async fn add(what: &str) -> Result<String, String> {
    if let Some((_, how)) = BUILT_IN.iter().find(|(n, _)| *n == what) {
        return Ok(format!(
            "{what} is built in, there is nothing to add: {how}"
        ));
    }
    let file = what.ends_with(".wasm");
    let (bytes, listed) = match file {
        true => (read(Path::new(what))?, None),
        false => {
            let all = list().await?;
            let Some(l) = all.into_iter().find(|l| l.name == what) else {
                return Err(format!(
                    "there is no plugin '{what}'. `nginr plugins` shows all of them"
                ));
            };
            let b = get(&l.url).await?;
            let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &b);
            let hex: String = sum.as_ref().iter().map(|b| format!("{b:02x}")).collect();
            if !hex.eq_ignore_ascii_case(&l.sha256) {
                return Err(format!(
                    "{what}: the download is not the file that was reviewed. Nothing was installed"
                ));
            }
            (b, Some(l))
        }
    };
    let p = Plugin::load(&bytes).map_err(|e| format!("{what}: {e}"))?;
    let a = &p.about;
    if listed.as_ref().is_some_and(|l| l.name != a.name) {
        return Err(format!("{what}: the file is another plugin, {}", a.name));
    }
    let dir = target();
    std::fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let to = dir.join(format!("{}.wasm", a.name));
    crate::tls::internal::write_atomic(&to, &bytes, 0o644)?;
    let mut out = format!("✓ {} {}", a.name, a.version);
    if !a.about.is_empty() {
        out += &format!("  {}", a.about);
    }
    if listed.is_none() {
        out += "\n  from a file, nobody has reviewed it for you";
    }
    out += &format!(
        "\n  can only talk to {}\n  write in `tls`:  {}",
        a.hosts.join(", "),
        a.usage()
    );
    Ok(out)
}

pub fn remove(name: &str) -> Result<String, String> {
    let mut gone = false;
    if good_name(name) {
        for d in places() {
            let p = d.join(format!("{name}.wasm"));
            if p.exists() {
                std::fs::remove_file(&p).map_err(|e| format!("removing {}: {e}", p.display()))?;
                gone = true;
            }
        }
    }
    match gone {
        true => Ok(format!("✓ {name} is removed")),
        false => Err(format!("{name} is not installed")),
    }
}

/// What is installed and what there is.
pub async fn show() -> String {
    let mut have: Vec<(String, String, String)> = Vec::new();
    for d in places() {
        for f in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = f.path();
            let name = p.file_stem().unwrap_or_default().to_string_lossy();
            let wasm = p.extension().is_some_and(|e| e == "wasm");
            if !wasm || have.iter().any(|h| h.0 == name) {
                continue;
            }
            let (v, a) = match read(&p).and_then(|b| Plugin::load(&b)) {
                Ok(p) => (p.about.version, p.about.about),
                Err(e) => ("broken".into(), e),
            };
            have.push((name.into_owned(), v, a));
        }
    }
    let line = |mark: &str, n: &str, v: &str, a: &str| format!("{mark} {n:<16} {v:<10} {a}\n");
    let mut out = String::new();
    let (all, down) = match list().await {
        Ok(l) => (l, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    for (n, v, a) in &have {
        let new = all.iter().find(|l| l.name == *n && l.version != *v);
        let new = new.map(|l| format!(" ({} is out, run `nginr add {n}`)", l.version));
        out += &line("✓", n, v, &format!("{a}{}", new.unwrap_or_default()));
    }
    for l in all.iter().filter(|l| !have.iter().any(|h| h.0 == l.name)) {
        out += &line(" ", &l.name, &l.version, &l.about);
    }
    if let Some(e) = down {
        out += &format!("{e}\n");
    }
    out + "\n✓ is installed. Add one with `nginr add <name>`. Plugins are experimental and may still change\n"
}
