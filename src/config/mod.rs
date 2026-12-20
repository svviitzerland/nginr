//! Nginrfile configuration: a Caddyfile-compatible syntax with nginx extras
//! (`location`, `allow`/`deny`, `tcp/` servers).

pub mod build;
pub mod lexer;
pub mod parser;
