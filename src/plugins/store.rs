//! `nginr add`, `nginr remove` and `nginr plugins`.

use super::*;
use crate::util::Cidr;

/// Where the list of reviewed plugins is. `NGINR_PLUGINS` names another one.
const LIST: &str = "https://raw.githubusercontent.com/svviitzerland/nginr-plugins/main/index.json";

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
    (
        "cloudflare",
        "write `dns cloudflare <api token>` in `tls`. For its addresses there is the plugin cloudflare-ips",
    ),
    ("forward-auth", "write `forward_auth <address>` in a site"),
    ("brotli", "write `encode` in a site"),
    (
        "proxy-protocol",
        "write `proxy_protocol <networks>` in the global options",
    ),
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
        "\n  can only talk to {}\n  use it with {}",
        a.hosts
            .iter()
            .map(
                |h| match h.strip_prefix('{').and_then(|h| h.strip_suffix('}')) {
                    Some(arg) => format!("the {arg} you write in the config"),
                    None => h.clone(),
                }
            )
            .collect::<Vec<_>>()
            .join(", "),
        p.places().join("\n           or ")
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
