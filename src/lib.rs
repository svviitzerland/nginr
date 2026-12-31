//! nginr ("engine rust") — a web server and reverse proxy combining nginx's performance
//! model, Caddy's ease of use and Pingora's architecture.
//!
//! The crate is usable as a library: build a [`config::build::Runtime`] from Nginrfile text
//! and run it with [`server::Server`], or implement [`http::Handler`] for custom logic.

pub mod admin;
pub mod ai;
pub mod apps;
pub mod config;
pub mod crowdsec;
pub mod doctor;
pub mod fast;
pub mod fetch;
pub mod geoip;
pub mod http;
pub mod kubernetes;
pub mod limits;
pub mod logging;
pub mod manage;
pub mod metrics;
pub mod nginx_import;
pub mod notify;
pub mod otlp;
pub mod plugins;
pub mod proxy;
pub mod saved;
pub mod server;
pub mod sites;
pub mod tls;
pub mod totp;
pub mod ui;
pub mod util;

/// Install the process-wide rustls crypto provider (ring). Safe to call more than once.
pub fn init_crypto() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}
