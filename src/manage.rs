//! What can be changed while the server runs, by the admin API and by the web interface.

use crate::server::Server;
use http::Method;
use serde_json::{Value, json};
use std::sync::Arc;

/// Who asks. The page may do less: a stolen login must not open the files of the server.
#[derive(Clone, Copy, PartialEq)]
pub enum By {
    Command,
    Page,
}

/// None for a path that is not there. `/ui/people` is not here: it asks for more.
pub async fn route(
    server: &Arc<Server>,
    by: By,
    method: &Method,
    path: &str,
    name: Option<&str>,
    body: &[u8],
) -> Option<Result<Value, String>> {
    if path == "/ai" || path.starts_with("/ai/") {
        return crate::ai::manage::route(server, method, path, name, body).await;
    }
    let named = name.ok_or_else(|| "which one? Say ?name=".to_string());
    Some(match (method.as_str(), path) {
        ("GET", "/plugins") => {
            let rt = server.current.load_full();
            crate::plugins::store::overview(&rt.doc).await
        }
        // it holds the way to somebody's phone, and that is not for the page (yet)
        (_, "/notify" | "/notify/test") if by == By::Page => return None,
        ("GET", "/notify") => Ok(crate::notify::show(server)),
        ("POST", "/notify") => crate::notify::add(server, body).await,
        ("POST", "/notify/test") => crate::notify::test_all(server, body).await,
        ("DELETE", "/notify") => match named {
            Ok(n) => crate::notify::remove(server, n).await,
            Err(e) => Err(e),
        },
        ("GET", "/sites") => crate::sites::show(server),
        ("POST", "/sites") => crate::sites::put(server, by, body).await,
        ("DELETE", "/sites") => match named {
            Ok(n) => crate::sites::remove(server, n).await,
            Err(e) => Err(e),
        },
        ("DELETE", "/bans") => match name.map(|n| n.parse()).transpose() {
            Ok(ip) => Ok(json!({"lifted": crate::http::handlers::ban::lift(ip)})),
            Err(_) => Err("that is not an address".into()),
        },
        ("DELETE", "/cache") => {
            Ok(json!({"purged_zones": crate::http::handlers::cache::purge_all()}))
        }
        _ => return None,
    })
}
