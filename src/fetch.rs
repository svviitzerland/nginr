//! Small HTTP(S) requests nginr makes on its own behalf: DNS providers, block lists.

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Limited};
use std::time::Duration;

/// The largest answer read. A CrowdSec list of a hundred thousand addresses fits.
const MAX: usize = 64 * 1024 * 1024;

pub async fn fetch(
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: impl Into<Bytes>,
    limit: Duration,
) -> Result<(StatusCode, Bytes), String> {
    let mut b = Request::builder()
        .method(method)
        .uri(url)
        .header("user-agent", concat!("nginr/", env!("CARGO_PKG_VERSION")));
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let req = b
        .body(crate::http::full_body(body))
        .map_err(|e| e.to_string())?;
    let run = async {
        let r = crate::proxy::transport::client(&Default::default())
            .request(req)
            .await
            .map_err(|e| match std::error::Error::source(&e) {
                Some(s) => format!("{e}: {s}"),
                None => e.to_string(),
            })?;
        let status = r.status();
        let body = Limited::new(r.into_body(), MAX)
            .collect()
            .await
            .map_err(|e| e.to_string())?;
        Ok((status, body.to_bytes()))
    };
    tokio::time::timeout(limit, run)
        .await
        .map_err(|_| "no answer in time".to_string())?
}
