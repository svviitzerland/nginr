//! Plugins: small WebAssembly files that teach nginr something it does not know itself.
//!
//! ```text
//! nginr add oidc
//! example.com {
//!     plugin oidc https://accounts.google.com {$ID} {$SECRET} {
//!         allow *@example.com
//!     }
//! }
//! ```
//!
//! What a plugin is good for shows in the functions it has:
//!
//! | Function | Used by |
//! |---|---|
//! | `present`, `cleanup` | `tls { dns <plugin> }` |
//! | `address` | `dynamic_dns <plugin>` |
//! | `addresses` | `trusted_proxies`, `allow`, `deny` and others that take networks |
//! | `request` | `plugin <plugin>` in a site, before the answer |
//! | `after` | `plugin <plugin>` in a site, once there is an answer |
//!
//! One more kind has no functions, only files in sections named `page:<file>`. Those of the
//! plugin `ui` are the web interface. nginr hands them to a browser and runs nothing of it.
//!
//! A plugin only computes. It has no files, no network, no environment and no clock. What it
//! can do is ask nginr for a request to one of the hosts it names in its own description,
//! over HTTPS. It gets no more memory, time and requests than set below.
//!
//! What a plugin has to look like is in INTERFACE.md of nginr-plugins. `API` goes up when
//! that changes.

pub mod dyndns;
pub mod lists;
pub mod store;

use crate::fetch::fetch;
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use wasmi::{
    Caller, Config, Engine, Extern, Instance, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder,
};

/// The version of the interface between nginr and plugins.
const API: u32 = 1;
/// For everybody on this machine. Only root can write there, so not nginr itself.
const SYSTEM: &str = "/usr/local/lib/nginr/plugins";

/// What the sections with files are called.
const PAGE: &str = "page:";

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
    /// The only hosts it can reach. `{issuer}` is the one in the argument of that name.
    pub hosts: Vec<String>,
    /// What to write after its name in the config, such as `api token`.
    #[serde(default)]
    pub args: Vec<String>,
    /// What may be written into the braces after that.
    #[serde(default)]
    pub options: Vec<String>,
    /// Paths that are its own, such as the one a login comes back to. It gets them even if
    /// a matcher sends it only other ones.
    #[serde(default)]
    pub paths: Vec<String>,
    /// How many seconds a new record takes to reach every name server.
    #[serde(default)]
    pub wait: Option<u64>,
}

impl About {
    /// `oidc <issuer> <client id>`
    pub fn usage(&self) -> String {
        let args: String = self.args.iter().map(|a| format!(" <{a}>")).collect();
        format!("{}{args}", self.name)
    }

    /// The hosts it can reach with these arguments.
    fn reach(&self, args: &[String]) -> Result<Vec<String>, String> {
        let one = |h: &String| {
            let Some(name) = h.strip_prefix('{').and_then(|h| h.strip_suffix('}')) else {
                return Ok(h.clone());
            };
            let at = self.args.iter().position(|a| a == name);
            let v = at.and_then(|i| args.get(i)).map_or("", String::as_str);
            let uri = v.parse::<http::Uri>().ok();
            let uri = uri.filter(|u| u.scheme_str() == Some("https"));
            let host = uri.and_then(|u| u.authority().map(|a| a.to_string()));
            let host = host.filter(|h| !h.contains('@'));
            host.ok_or_else(|| format!("{name} has to be an address with https://, not '{v}'"))
        };
        self.hosts.iter().map(one).collect()
    }

    fn check(&self) -> Result<(), String> {
        if self.api != API {
            return Err(format!(
                "it is made for another version of nginr (interface {}, this one has {API})",
                self.api
            ));
        }
        let host = |h: &String| {
            let arg = h.strip_prefix('{').and_then(|h| h.strip_suffix('}'));
            if let Some(a) = arg {
                return self.args.iter().any(|x| x == a);
            }
            h.contains('.')
                && h.parse::<std::net::IpAddr>().is_err()
                && h.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b))
        };
        let plain = |s: &String| !s.chars().any(char::is_control) && s.len() <= 200;
        if !good_name(&self.name)
            || !self.hosts.iter().all(host)
            || !plain(&self.about)
            || !plain(&self.version)
            || !self.args.iter().all(plain)
            || !self.options.iter().all(plain)
            || !self
                .paths
                .iter()
                .all(|p| plain(p) && p.starts_with("/.") && p.len() > 3)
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
    waiting: Arc<tokio::sync::Semaphore>,
}

/// A plugin with memory of its own.
struct Live {
    store: Store<State>,
    inst: Instance,
    calls: u32,
}

struct State {
    limits: StoreLimits,
    hosts: Vec<String>,
    /// Goes in place of the host, for tests and gateways.
    base: Option<String>,
    /// Without one it can not ask for anything.
    rt: Option<tokio::runtime::Handle>,
    left: u32,
    waiting: Arc<tokio::sync::Semaphore>,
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
        let pages = module.custom_sections().any(|s| s.name().starts_with(PAGE));
        // one that only has pages runs nothing, so it reaches nobody
        if about.hosts.is_empty() != pages {
            return Err("its description is not valid".into());
        }
        if pages && module.exports().next().is_some() {
            return Err("it has pages, and code that nothing would run".into());
        }
        Ok(Plugin {
            waiting: Arc::new(tokio::sync::Semaphore::new(WAITING)),
            about,
            engine,
            module,
        })
    }

    pub fn has(&self, f: &str) -> bool {
        self.module.exports().any(|e| e.name() == f)
    }

    /// Call one of its functions, on a thread that may wait.
    pub async fn call(
        self: &Arc<Self>,
        what: &'static str,
        input: Value,
        base: Option<String>,
    ) -> Result<Value, String> {
        let me = self.clone();
        let rt = tokio::runtime::Handle::current();
        let secrets = secrets(&input);
        let r = tokio::task::spawn_blocking(move || {
            let hosts = me.about.reach(&strings(&input["args"]))?;
            me.start(hosts, base, Some(rt))?.call(what, &input)
        });
        let r = r.await.unwrap_or_else(|e| Err(e.to_string()));
        r.map_err(|e| self.clean(e, &secrets))
    }

    /// An error as it may be seen: it ends up in the log.
    fn clean(&self, mut e: String, secrets: &[String]) -> String {
        for s in secrets {
            e = e.replace(s, "***");
        }
        let e: String = e.chars().filter(|c| !c.is_control()).take(300).collect();
        format!("{}: {e}", self.about.name)
    }

    fn start(
        &self,
        hosts: Vec<String>,
        base: Option<String>,
        rt: Option<tokio::runtime::Handle>,
    ) -> Result<Live, String> {
        let state = State {
            limits: StoreLimitsBuilder::new()
                .memory_size(MEMORY)
                .table_elements(100_000)
                .instances(1)
                .memories(1)
                .tables(4)
                .build(),
            hosts,
            base,
            rt,
            left: REQUESTS,
            waiting: self.waiting.clone(),
            until: Instant::now() + CALL,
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
        Ok(Live {
            store,
            inst,
            calls: 0,
        })
    }
}

fn strings(v: &Value) -> Vec<String> {
    let all = v.as_array().into_iter().flatten();
    all.filter_map(|a| a.as_str()).map(str::to_string).collect()
}

/// The arguments, which may be passwords. An address is none.
fn secrets(input: &Value) -> Vec<String> {
    let mut v = strings(&input["args"]);
    v.retain(|a| a.len() >= 6 && !a.contains("://"));
    v
}

fn text(e: wasmi::Error) -> String {
    match e.as_trap_code() {
        Some(wasmi::TrapCode::OutOfFuel) => "stopped, it took too long".to_string(),
        Some(t) => format!("crashed: {t}"),
        None => e.to_string(),
    }
}

impl Live {
    /// After an error there is no telling what state it is in, so it is not used again.
    fn call(&mut self, what: &str, input: &Value) -> Result<Value, String> {
        let (store, inst) = (&mut self.store, &self.inst);
        self.calls += 1;
        store.data_mut().left = REQUESTS;
        store.data_mut().until = Instant::now() + CALL;
        store.set_fuel(FUEL).map_err(text)?;
        let mem = inst
            .get_memory(&*store, "memory")
            .ok_or("it has no memory")?;
        let alloc = inst
            .get_typed_func::<i32, i32>(&*store, "alloc")
            .map_err(text)?;
        let f = inst
            .get_typed_func::<(i32, i32), i64>(&*store, what)
            .map_err(text)?;
        let input = input.to_string();
        let at = alloc.call(&mut *store, input.len() as i32).map_err(text)?;
        mem.write(&mut *store, at as u32 as usize, input.as_bytes())
            .map_err(|e| e.to_string())?;
        let out = f.call(&mut *store, (at, input.len() as i32));
        let at = out.map_err(text)?;
        let out = slice(mem.data(&*store), at).ok_or("its answer is outside of its memory")?;
        let mut v: Value =
            serde_json::from_slice(out).map_err(|e| format!("its answer is not valid: {e}"))?;
        if let Some(free) = inst.get_func(&*store, "free")
            && let Ok(free) = free.typed::<(i32, i32), ()>(&*store)
        {
            let (ptr, len) = ((at as u64 >> 32) as i32, at as u32 as i32);
            free.call(&mut *store, (ptr, len)).map_err(text)?;
        }
        match v["err"].as_str() {
            Some(e) => Err(e.to_string()),
            None => Ok(v["ok"].take()),
        }
    }
}

/// A plugin that is asked for every request. It is kept between them, with what it remembers.
pub struct Pool {
    pub plugin: Plugin,
    args: Vec<String>,
    options: Value,
    hosts: Vec<String>,
    base: Option<String>,
    idle: parking_lot::Mutex<Vec<Live>>,
    room: Arc<tokio::sync::Semaphore>,
}

/// How many run at once, each with a thread.
const AT_ONCE: usize = 64;
/// How many of those may wait for another server. The rest is for those who need none: with
/// a login server that hangs, whoever is logged in still gets in.
const WAITING: usize = 32;
const KEEP: usize = 16;
/// Starts afresh after that, in case it never frees memory.
const CALLS: u32 = 10_000;

impl Pool {
    pub fn new(
        plugin: Plugin,
        args: Vec<String>,
        options: Value,
        base: Option<String>,
    ) -> Result<Pool, String> {
        let hosts = plugin.about.reach(&args)?;
        if plugin.has("check") {
            // it can not ask for anything here, only look at what is written
            let input = json!({"args": args, "options": options});
            let r = plugin.start(hosts.clone(), None, None);
            r.and_then(|mut l| l.call("check", &input))?;
        }
        Ok(Pool {
            plugin,
            args,
            options,
            hosts,
            base,
            idle: Default::default(),
            room: Arc::new(tokio::sync::Semaphore::new(AT_ONCE)),
        })
    }

    pub async fn ask(
        self: &Arc<Self>,
        what: &'static str,
        mut input: Value,
    ) -> Result<Value, String> {
        input["args"] = json!(self.args);
        input["options"] = self.options.clone();
        let secrets = secrets(&input);
        let wait = tokio::time::timeout(Duration::from_secs(10), self.room.clone().acquire_owned());
        let Ok(Ok(room)) = wait.await else {
            return Err(self.plugin.clean("too busy".into(), &[]));
        };
        let me = self.clone();
        let rt = tokio::runtime::Handle::current();
        let r = tokio::task::spawn_blocking(move || {
            // held to the end, even if the client is gone by then
            let _room = room;
            let live = me.idle.lock().pop();
            let mut live = match live {
                Some(l) => l,
                None => {
                    let (hosts, base) = (me.hosts.clone(), me.base.clone());
                    me.plugin.start(hosts, base, None)?
                }
            };
            live.store.data_mut().rt = Some(rt);
            let out = live.call(what, &input)?;
            let mut idle = me.idle.lock();
            if idle.len() < KEEP && live.calls < CALLS {
                idle.push(live);
            }
            Ok(out)
        });
        let r = r.await.unwrap_or_else(|e| Err(e.to_string()));
        r.map_err(|e| self.plugin.clean(e, &secrets))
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
    let _turn = (s.waiting.try_acquire()).map_err(|_| "too many are waiting already")?;
    let rt = s.rt.as_ref().ok_or("it can not ask for anything here")?;
    let (status, b) = rt.block_on(fetch(method, &to, &headers, body, limit))?;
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

/// The installed plugin `name`, which has to have the function `f`.
pub fn need(name: &str, f: &str) -> Result<Plugin, String> {
    need_any(name, &[f])
}

/// The same with at least one of these functions.
pub fn need_any(name: &str, all: &[&str]) -> Result<Plugin, String> {
    let p = find(name)?.ok_or_else(|| {
        format!(
            "'{name}' is not built in. If there is a plugin for it, `nginr add {name}` installs it"
        )
    })?;
    if !all.iter().any(|f| p.has(f)) {
        return Err(format!(
            "the plugin {name} is not made for this. It works as {}",
            p.places().join(" or ")
        ));
    }
    Ok(p)
}

type Files = Vec<(String, Vec<u8>)>;

/// The version and the files of a plugin that has pages.
pub fn pages(name: &str) -> Result<(String, Files), String> {
    let p = find(name)?.ok_or_else(|| {
        format!("the web interface is a plugin of its own. `nginr add {name}` installs it")
    })?;
    let all = p.module.custom_sections().filter_map(|s| {
        let n = s.name().strip_prefix(PAGE)?;
        Some((n.to_string(), s.data().to_vec()))
    });
    Ok((p.about.version.clone(), all.collect()))
}

impl Plugin {
    fn has_pages(&self) -> bool {
        self.module
            .custom_sections()
            .any(|s| s.name().starts_with(PAGE))
    }

    /// Where in a config it can be used.
    pub fn places(&self) -> Vec<String> {
        let u = self.about.usage();
        let name = &self.about.name;
        let all = [
            ("present", format!("`dns {u}` in `tls`")),
            (
                "address",
                format!("`dynamic_dns {u}` in the global options"),
            ),
            (
                "addresses",
                format!("`{name}` where an address can be, as in `deny` or `trusted_proxies`"),
            ),
            ("request", format!("`plugin {u}` in a site")),
            ("after", format!("`plugin {u}` in a site")),
        ];
        let used = all.into_iter().filter(|(f, _)| self.has(f));
        let mut used: Vec<String> = used.map(|(_, how)| how).collect();
        used.dedup();
        if self.has_pages() {
            used.push(format!("`{name}` in a site"));
        }
        used
    }
}

/// The paths that belong to the plugin of a `plugin` directive.
pub fn paths(n: &crate::config::parser::Node) -> Result<Vec<String>, String> {
    let p = n.args.first().map_or(Ok(None), |name| find(name))?;
    Ok(p.map_or(Vec::new(), |p| p.about.paths))
}
