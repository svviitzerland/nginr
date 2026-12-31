use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

mod cli;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(
    name = "nginr",
    version,
    about = "nginr (\"engine rust\") — fast, safe, automatic-HTTPS web server and reverse proxy"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server in the foreground
    Run {
        /// Config file (default: ./Nginrfile, then ./Caddyfile)
        #[arg(short, long, env = "NGINR_CONFIG")]
        config: Option<PathBuf>,
        /// Reload automatically when the config file changes
        #[arg(short, long)]
        watch: bool,
        /// Log format for server logs: console or json
        #[arg(long, default_value = "console")]
        log_format: String,
    },
    /// Check a config file for errors without running it
    Validate {
        #[arg(short, long, env = "NGINR_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Check a config and what it needs here: upstreams, DNS, certificates, directories
    Doctor {
        #[arg(short, long, env = "NGINR_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Format a config file (prints to stdout unless --overwrite)
    Fmt {
        file: Option<PathBuf>,
        #[arg(long)]
        overwrite: bool,
    },
    /// Load the config file into a running server via the admin API (zero downtime)
    Reload {
        #[arg(short, long, env = "NGINR_CONFIG")]
        config: Option<PathBuf>,
        /// Where the admin API is, if not where the config says
        #[arg(long)]
        address: Option<String>,
    },
    /// Gracefully stop a running server via the admin API
    Stop {
        #[arg(long, default_value = "localhost:2019")]
        address: String,
    },
    /// Exit with 0 when a running server answers on its admin API (container health checks)
    Health {
        #[arg(long, default_value = "localhost:2019")]
        address: String,
        /// Only once the sites from Kubernetes are there
        #[arg(long)]
        ready: bool,
    },
    /// Zero-downtime binary upgrade of a running server (re-execs the installed binary)
    Upgrade {
        #[arg(long, default_value = "localhost:2019")]
        address: String,
    },
    /// Put an app online just for a moment: nginr reverse-proxy --from :8080 --to localhost:3000
    ReverseProxy {
        #[arg(long, default_value = ":8080")]
        from: String,
        #[arg(long, required = true)]
        to: Vec<String>,
        /// Skip TLS verification for HTTPS upstreams
        #[arg(long)]
        insecure: bool,
        /// Print an access log line per request
        #[arg(long)]
        access_log: bool,
        /// Change the Host header to the upstream's
        #[arg(long)]
        change_host_header: bool,
    },
    /// Show a folder just for a moment: nginr file-server --root ./public --listen :8080 --browse
    FileServer {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long, default_value = ":8080")]
        listen: String,
        #[arg(long)]
        browse: bool,
        #[arg(long)]
        access_log: bool,
    },
    /// Hash a password for basic_auth (bcrypt)
    HashPassword {
        #[arg(long)]
        plaintext: Option<String>,
        #[arg(long, default_value_t = 12)]
        cost: u32,
    },
    /// Make a link that works for a while, for `secure_link` (experimental)
    Sign {
        /// The whole address, such as https://example.com/files/a.zip
        url: String,
        /// How long it works, such as 30m, 24h or 7d
        #[arg(long = "for", default_value = "24h")]
        time: String,
        /// A file with the secret of `secure_link`. Else it is in NGINR_LINK_SECRET
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Providers, models and keys of `ai` in a running server
    #[command(subcommand)]
    Ai(cli::Ai),
    /// Sites in a running server, without the Nginrfile
    #[command(subcommand)]
    Site(cli::Site),
    /// The web interface, a plugin: `nginr add ui`
    #[command(subcommand)]
    Ui(cli::Ui),
    /// Tell nginr on another machine how busy this one is, for `lb_policy smart`
    ///
    /// The key is the same on both sides, 32 letters or more. Nobody without it gets an answer.
    Agent {
        /// Address and UDP port to answer on (default: port 7401 of all addresses)
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
        /// A file with the key. Else it is in NGINR_AGENT_KEY
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Who hears when an app is down or a certificate runs out: `nginr notify add telegram` (experimental)
    Notify {
        #[command(subcommand)]
        what: cli::Notify,
    },
    /// Make an app here reachable through nginr on another machine (experimental)
    ///
    /// For an app behind a router. The other nginr
    /// makes the key with `nginr tunnel add cloud.example.com`, or has `tunnel <name> <key>` in
    /// its global options and a site with `reverse_proxy tunnel/<name>`.
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Tunnel {
        #[command(subcommand)]
        on_the_server: Option<cli::Tunnel>,
        /// A name that leads to the other nginr, such as cloud.example.com
        #[arg(required = true)]
        server: Option<String>,
        /// The name of the tunnel over there. Without it the first part of the address
        #[arg(long)]
        name: Option<String>,
        /// Where the app is, such as localhost:8080. More of them get a name, as in
        /// --to ssh=localhost:22, and `tunnel/<tunnel>/ssh` leads there
        #[arg(long, required_unless_present = "udp", value_name = "[NAME=]APP")]
        to: Vec<String>,
        /// The same for an app that speaks UDP, such as vpn=localhost:51820
        #[arg(long, value_name = "[NAME=]APP")]
        udp: Vec<String>,
        /// A file with the key. Else it is in NGINR_TUNNEL_KEY
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Root certificate of a private CA that the other side has its certificate from
        #[arg(long)]
        ca: Option<PathBuf>,
    },
    /// Convert an nginx config into an Nginrfile
    Adapt {
        /// Path to nginx.conf (or a sites-enabled file)
        #[arg(long)]
        nginx: PathBuf,
        /// Write to this file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Install plugins, such as login or DNS providers: nginr add oidc (experimental)
    Add {
        /// Names from `nginr plugins`, or .wasm files of your own
        #[arg(required = true)]
        plugins: Vec<String>,
    },
    /// Remove a plugin (experimental)
    Remove {
        #[arg(required = true)]
        plugins: Vec<String>,
    },
    /// List the plugins there are and the ones that are installed (experimental)
    Plugins,
    /// Install the local CA root into the system trust store
    Trust,
    /// Print version
    Version,
}

fn plugin_work(f: impl Future<Output = i32>) -> i32 {
    match tokio::runtime::Runtime::new() {
        Ok(rt) => rt.block_on(f),
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

/// From this file or else from the environment.
fn secret(file: Option<&Path>, var: &str) -> Result<String, String> {
    match file {
        Some(f) => std::fs::read_to_string(f)
            .map(|s| s.trim().to_string())
            .map_err(|e| format!("{}: {e}", f.display())),
        None => std::env::var(var).map_err(|_| format!("set {var} or --key-file")),
    }
}

fn sign(url: &str, time: &str, key_file: Option<&Path>) -> Result<String, String> {
    let secret = secret(key_file, "NGINR_LINK_SECRET")?;
    if secret.len() < 16 {
        return Err("the secret is shorter than 16 characters".into());
    }
    let uri: http::Uri = url.parse().map_err(|e| format!("{url}: {e}"))?;
    if uri.scheme().is_none() {
        return Err("write the whole address, with https://".into());
    }
    let time = nginr::util::parse_duration(time).ok_or("--for takes a time such as 24h")?;
    let now = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
    let until = (now + time).as_secs();
    let more = nginr::http::handlers::secure_link::sign(&secret, uri.path(), until);
    let url = url.split('#').next().unwrap_or(url);
    let base = url.split('?').next().unwrap_or(url);
    // the ones of an older signature would count first
    let old = |kv: &&str| {
        use nginr::http::placeholder::query_param;
        query_param(kv, "expires").is_some() || query_param(kv, "sig").is_some()
    };
    let query = uri.query().unwrap_or("").split('&');
    let query = query.filter(|kv| !kv.is_empty() && !old(kv));
    let all: Vec<&str> = query.chain([more.as_str()]).collect();
    Ok(format!("{base}?{}", all.join("&")))
}

async fn asked_to_stop() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn tunnel(home: nginr::proxy::home::Home) -> i32 {
    #[cfg(unix)]
    raise_file_limit();
    init_logging(false, false);
    plugin_work(async {
        let stop = tokio_util::sync::CancellationToken::new();
        let asked = stop.clone();
        tokio::spawn(async move {
            asked_to_stop().await;
            asked.cancel();
            // a second time means now
            asked_to_stop().await;
            std::process::exit(1);
        });
        home.run(stop).await;
        0
    })
}

fn say(r: Result<String, String>) -> i32 {
    match r {
        Ok(m) => {
            println!("{m}");
            0
        }
        Err(e) => {
            eprintln!("✗ {e}");
            1
        }
    }
}

fn default_config() -> Option<PathBuf> {
    ["Nginrfile", "nginrfile", "Caddyfile"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
}

/// Load a config and print what it warns about. The log only starts once the config is known,
/// and what is said before that would be lost.
fn load(path: &Path) -> Result<nginr::config::build::Runtime, String> {
    warned(false, || nginr::config::build::load_file(path))
}

fn warned<T>(json: bool, f: impl FnOnce() -> T) -> T {
    let b = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_target(false);
    if json {
        tracing::subscriber::with_default(b.json().finish(), f)
    } else {
        tracing::subscriber::with_default(b.without_time().finish(), f)
    }
}

fn init_logging(debug: bool, json: bool) {
    let default = if debug {
        "debug,hyper=info,h2=info,rustls=info"
    } else {
        "info"
    };
    let filter = tracing_subscriber::EnvFilter::try_from_env("NGINR_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default));
    let b = tracing_subscriber::fmt()
        .with_env_filter(filter)
        // no colour codes in files, pipes and container logs
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .with_target(false);
    if json {
        b.json().init();
    } else {
        b.init();
    }
}

/// A shell often allows 1024 open files, and each connection is one. The limit up to which a
/// process may help itself is usually much higher.
#[cfg(unix)]
fn raise_file_limit() {
    const ENOUGH: libc::rlim_t = 1 << 20;
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the kernel reads and fills the struct, which lives on this stack frame.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) != 0 {
            return;
        }
        let had = l.rlim_cur;
        // macOS says "no limit" and then refuses more than `kern.maxfilesperproc`
        for want in [ENOUGH, 65_536, 10_240] {
            l.rlim_cur = want.min(l.rlim_max);
            if l.rlim_cur <= had || libc::setrlimit(libc::RLIMIT_NOFILE, &l) == 0 {
                return;
            }
        }
    }
}

fn main() {
    nginr::init_crypto();
    let cli = Cli::parse();
    let code = match cli.cmd {
        Cmd::Run {
            config,
            watch,
            log_format,
        } => {
            let found = config.or_else(default_config);
            let empty = found.is_none();
            // one that is written later is read by `nginr reload`
            let path = found.unwrap_or_else(|| "Nginrfile".into());
            #[cfg(unix)]
            raise_file_limit();
            let starting = &nginr::saved::STARTING;
            starting.store(true, Ordering::Relaxed);
            let json = log_format == "json";
            let rt = warned(json, || match empty {
                true => nginr::config::build::load_str("", "Nginrfile"),
                false => nginr::config::build::load_file(&path),
            });
            starting.store(false, Ordering::Relaxed);
            match rt {
                Ok(rt) => {
                    if empty && !json {
                        eprintln!(
                            "There is no Nginrfile in this folder, so only sites that were added by command are here.\nAdd one in another terminal: nginr site add app.example.com localhost:3000\n"
                        );
                    }
                    run(rt, Some(path), watch, json)
                }
                Err(e) => {
                    eprintln!("config error: {e}");
                    2
                }
            }
        }
        Cmd::Validate { config } => {
            let Some(path) = config.or_else(default_config) else {
                eprintln!("no config file found");
                std::process::exit(2);
            };
            nginr::logging::CHECKING.store(true, Ordering::Relaxed);
            match load(&path) {
                Ok(rt) => {
                    let sites: usize = rt.doc.sites.len();
                    println!(
                        "✓ {} is valid ({} site block(s), {} listener(s))",
                        path.display(),
                        sites,
                        rt.listeners.len() + rt.udp.len()
                    );
                    if !rt.certs.acme.is_empty() {
                        println!("  automatic HTTPS (ACME): {}", rt.certs.acme.join(", "));
                    }
                    if !rt.certs.internal.is_empty() {
                        println!("  local CA certificates: {}", rt.certs.internal.join(", "));
                    }
                    0
                }
                Err(e) => {
                    eprintln!("✗ {e}");
                    1
                }
            }
        }
        Cmd::Doctor { config } => {
            let Some(path) = config.or_else(default_config) else {
                eprintln!("no config file found");
                std::process::exit(2);
            };
            doctor(&path)
        }
        Cmd::Fmt { file, overwrite } => {
            let Some(path) = file.or_else(default_config) else {
                eprintln!("no config file found");
                std::process::exit(2);
            };
            // read once, so that what is written is what was checked
            let name = path.display().to_string();
            let formatted = std::fs::read_to_string(&path)
                .map_err(|e| format!("reading {name}: {e}"))
                .and_then(|src| {
                    let dir = path.parent().unwrap_or(std::path::Path::new("."));
                    nginr::config::parser::parse_str(&src, &name, dir)
                        .map_err(|e| e.to_string())?;
                    nginr::config::lexer::format_source(&src, &name).map_err(|e| e.to_string())
                });
            match formatted {
                Ok(out) => {
                    if overwrite {
                        if let Err(e) = std::fs::write(&path, out) {
                            eprintln!("{e}");
                            1
                        } else {
                            0
                        }
                    } else {
                        print!("{out}");
                        0
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        Cmd::Reload { config, address } => {
            let Some(path) = config.or_else(default_config) else {
                eprintln!("no config file found");
                std::process::exit(2);
            };
            match std::fs::read_to_string(&path) {
                Ok(src) => reload(&path, address.as_deref(), src),
                Err(e) => {
                    eprintln!("reading {}: {e}", path.display());
                    1
                }
            }
        }
        Cmd::Notify { what } => cli::notify(what),
        Cmd::Tunnel {
            on_the_server: Some(c),
            ..
        } => cli::tunnel(c),
        Cmd::Tunnel {
            server,
            name,
            to,
            udp,
            key_file,
            ca,
            ..
        } => {
            // clap has seen to it that they are there
            let server = server.unwrap_or_default();
            let name = name.unwrap_or_else(|| cli::first_part(&server));
            let home = secret(key_file.as_deref(), "NGINR_TUNNEL_KEY")
                .and_then(|k| nginr::proxy::home::Home::new(&server, &name, &to, &udp, &k, ca));
            match home {
                Ok(h) => tunnel(h),
                Err(e) => {
                    eprintln!("{e}");
                    2
                }
            }
        }
        Cmd::Agent { listen, key_file } => {
            let key = secret(key_file.as_deref(), "NGINR_AGENT_KEY");
            let done = key.and_then(|k| nginr::proxy::smart::agent(listen, &k));
            done.map_or_else(
                |e| {
                    eprintln!("{e}");
                    2
                },
                |()| 0,
            )
        }
        Cmd::Stop { address } => admin_call(&address, "POST", "/stop", None),
        Cmd::Health { address, ready } => {
            let path = if ready { "/ready" } else { "/health" };
            admin_call(&address, "GET", path, None)
        }
        Cmd::Upgrade { address } => admin_call(&address, "POST", "/upgrade", None),
        Cmd::ReverseProxy {
            from,
            to,
            insecure,
            access_log,
            change_host_header,
        } => {
            let mut body = format!(
                "\treverse_proxy {} {{\n\t\tlb_policy round_robin\n",
                to.join(" ")
            );
            if insecure {
                body.push_str("\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n");
            }
            if change_host_header {
                body.push_str("\t\theader_up Host {upstream_hostport}\n");
            }
            body.push_str("\t}\n");
            if access_log {
                body.push_str("\tlog {\n\t\tformat console\n\t}\n");
            }
            let src = format!("{{\n\tadmin off\n}}\n{from} {{\n{body}}}\n");
            one_liner(&src)
        }
        Cmd::FileServer {
            root,
            listen,
            browse,
            access_log,
        } => {
            let root = root.canonicalize().unwrap_or(root);
            let mut body = format!(
                "\troot * \"{}\"\n\tencode\n\tfile_server{} {{\n\t\tprecompressed\n\t}}\n",
                root.display(),
                if browse { " browse" } else { "" }
            );
            if access_log {
                body.push_str("\tlog {\n\t\tformat console\n\t}\n");
            }
            let src = format!("{{\n\tadmin off\n}}\n{listen} {{\n{body}}}\n");
            one_liner(&src)
        }
        Cmd::HashPassword { plaintext, cost } => {
            let pw = match plaintext {
                Some(p) => p,
                None => {
                    eprint!("Enter password: ");
                    let mut s = String::new();
                    let _ = std::io::stdin().read_line(&mut s);
                    s.trim_end_matches(['\n', '\r']).to_string()
                }
            };
            if pw.is_empty() {
                eprintln!("the password is empty");
                std::process::exit(1);
            }
            match bcrypt::hash(pw, cost) {
                Ok(h) => {
                    println!("{h}");
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        Cmd::Ai(c) => cli::ai(c),
        Cmd::Site(c) => cli::site(c),
        Cmd::Ui(c) => cli::ui(c),
        Cmd::Adapt { nginx, out } => adapt(&nginx, out.as_deref()),
        Cmd::Add { plugins } => plugin_work(async {
            let mut code = 0;
            for p in &plugins {
                code |= say(nginr::plugins::store::add(p).await);
            }
            if code == 0 {
                println!("\nA running nginr uses it after `nginr reload`.");
            }
            code
        }),
        Cmd::Remove { plugins } => plugins
            .iter()
            .fold(0, |c, p| c | say(nginr::plugins::store::remove(p))),
        Cmd::Plugins => plugin_work(async {
            print!("{}", nginr::plugins::store::show().await);
            0
        }),
        Cmd::Sign {
            url,
            time,
            key_file,
        } => match sign(&url, &time, key_file.as_deref()) {
            Ok(l) => {
                println!("{l}");
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Cmd::Trust => match nginr::tls::internal::trust(&nginr::config::build::default_storage()) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Cmd::Version => {
            println!("nginr {}", env!("CARGO_PKG_VERSION"));
            0
        }
    };
    std::process::exit(code);
}

fn doctor(path: &Path) -> i32 {
    use nginr::doctor::Level;
    let rt = match load(path) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("✗ {e}");
            return 1;
        }
    };
    println!("✓ {} is valid", path.display());
    let found = match tokio::runtime::Runtime::new() {
        Ok(r) => r.block_on(nginr::doctor::check(&rt)),
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    for (level, text) in &found {
        let sign = match level {
            Level::Ok => "✓",
            Level::Hint => "!",
            Level::Bad => "✗",
        };
        println!("{sign} {text}");
    }
    found.iter().any(|f| f.0 == Level::Bad) as i32
}

fn adapt(nginx: &Path, out: Option<&Path>) -> i32 {
    let src = match std::fs::read_to_string(nginx) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("reading {}: {e}", nginx.display());
            return 1;
        }
    };
    let base = nginx.parent().filter(|d| !d.as_os_str().is_empty());
    match nginr::nginx_import::convert_in(&src, Some(base.unwrap_or(Path::new(".")))) {
        Ok(c) => {
            for w in &c.warnings {
                eprintln!("warning: {w}");
            }
            match out {
                Some(p) => {
                    if let Err(e) = std::fs::write(p, &c.nginrfile) {
                        eprintln!("{e}");
                        return 1;
                    }
                    eprintln!("wrote {}", p.display());
                }
                None => print!("{}", c.nginrfile),
            }
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn one_liner(src: &str) -> i32 {
    match warned(false, || {
        nginr::config::build::load_str(src, "<command line>")
    }) {
        Ok(rt) => run(rt, None, false, false),
        Err(e) => {
            eprintln!("{e}");
            2
        }
    }
}

fn run(
    rt: nginr::config::build::Runtime,
    path: Option<PathBuf>,
    watch: bool,
    json_logs: bool,
) -> i32 {
    init_logging(rt.global.debug, json_logs);
    // Requests are served by thread-per-core workers. This runtime only runs control work:
    // admin API, signals, ACME and health checks.
    nginr::server::workers::configure(rt.global.workers.unwrap_or(0));
    nginr::server::workers::set_affinity(rt.global.cpu_affinity);
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder
        .enable_all()
        .thread_name("nginr-control")
        .worker_threads(2);
    let runtime = match builder.build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("starting runtime: {e}");
            return 1;
        }
    };
    runtime.block_on(async move {
        let server = nginr::server::Server::new(rt, path.clone());
        if let Err(e) = server.start().await {
            tracing::error!("{e}");
            return 1;
        }
        #[cfg(unix)]
        {
            nginr::server::notify_parent();
            tokio::spawn(nginr::server::signals(server.clone()));
        }
        #[cfg(not(unix))]
        {
            let s = server.clone();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                s.trigger_shutdown();
            });
        }
        if watch && let Some(p) = path {
            tokio::spawn(watch_file(server.clone(), p));
        }
        server.wait_shutdown().await;
        // access log lines still in memory reach their files before the process ends
        nginr::logging::drain(Duration::from_secs(5));
        tracing::info!("stopped");
        #[cfg(unix)]
        return server.exit_code();
        #[cfg(not(unix))]
        0
    })
}

async fn watch_file(server: std::sync::Arc<nginr::server::Server>, path: PathBuf) {
    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let mut last = mtime(&path);
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = mtime(&path);
        if now != last {
            last = now;
            tracing::info!("{} changed; reloading", path.display());
            if let Err(e) = server.reload_from_file().await {
                tracing::error!("reload failed, keeping current config: {e}");
            }
        }
    }
}

/// Hand the config to the running server. Where that listens is in the config itself. If its
/// admin API is off, systemd has said which process it is, and a signal does it too.
fn reload(path: &std::path::Path, address: Option<&str>, src: String) -> i32 {
    const USUAL: &str = "localhost:2019";
    let mut ask = vec![address.unwrap_or(USUAL).to_string()];
    let mut off = false;
    if address.is_none()
        && let Ok(doc) = nginr::config::parser::parse_file(path)
        && let Some(n) = doc.global.iter().find(|n| n.name == "admin")
        && let Some(a) = n.args.first()
    {
        off = a == "off";
        if !off && *a != USUAL {
            ask.insert(0, a.clone());
        }
    }
    let main: Option<i32> = std::env::var("MAINPID").ok().and_then(|p| p.parse().ok());
    let main = main.filter(|p| *p > 1);
    if !(off && main.is_some()) {
        let mut last = String::new();
        for a in &ask {
            match cli::admin(a, "POST", "/load", &src) {
                Err(e) if e.starts_with(cli::UNREACHABLE) => last = e,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
                Ok(text) => {
                    println!("{text}");
                    return 0;
                }
            }
        }
        if main.is_none() {
            eprintln!("{last}");
            if off {
                eprintln!("The config turns the admin API off. Send SIGHUP to the server instead");
            }
            return 1;
        }
    }
    // the server only logs what is wrong with it, so look first
    nginr::logging::CHECKING.store(true, Ordering::Relaxed);
    if let Err(e) = load(path) {
        eprintln!("{e}");
        return 1;
    }
    let pid = main.unwrap_or_default();
    // SAFETY: a plain signal to the process systemd named.
    match unsafe { libc::kill(pid, libc::SIGHUP) } {
        0 => {
            println!("asked process {pid} to reload");
            0
        }
        _ => {
            eprintln!("process {pid}: {}", std::io::Error::last_os_error());
            1
        }
    }
}

fn admin_call(address: &str, method: &str, path: &str, body: Option<String>) -> i32 {
    match cli::admin(address, method, path, &body.unwrap_or_default()) {
        Ok(text) => {
            println!("{text}");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}
