//! Parses tokens into a generic directive tree, expanding snippets and imports.

use super::lexer::{Kind, Token, tokenize};
use crate::util::Cidr;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct Node {
    pub name: String,
    pub args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block: Option<Vec<Node>>,
    #[serde(skip)]
    pub line: usize,
    #[serde(skip)]
    pub file: Arc<str>,
}

impl Node {
    pub fn loc(&self) -> String {
        format!("{}:{}", self.file, self.line)
    }
    pub fn children(&self) -> &[Node] {
        self.block.as_deref().unwrap_or(&[])
    }

    fn first<T>(&self, what: &str, read: impl Fn(&str) -> Option<T>) -> Result<T, String> {
        let v = self.args.first().map(String::as_str).unwrap_or("");
        read(v).ok_or_else(|| match v {
            "" => format!("{}: {} needs a {what}", self.loc(), self.name),
            _ => format!("{}: {} needs a {what}, not '{v}'", self.loc(), self.name),
        })
    }
    /// The value of an option such as `max_fails 3`.
    pub fn number<T: std::str::FromStr>(&self) -> Result<T, String> {
        self.first("number", |v| v.parse().ok())
    }
    pub fn duration(&self) -> Result<Duration, String> {
        self.first("duration such as 10s", crate::util::parse_duration)
    }
    pub fn size(&self) -> Result<u64, String> {
        self.first("size such as 10MB", crate::util::parse_size)
    }
    /// Networks, with `private_ranges` for all private ones.
    pub fn networks(&self) -> Result<Vec<Cidr>, String> {
        if self.args.is_empty() {
            return Err(format!("{}: {} needs an address", self.loc(), self.name));
        }
        let mut out = Vec::new();
        for a in &self.args {
            match a.as_str() {
                "static" => {} // Caddy's word for a list that does not change
                "private_ranges" => out.extend(Cidr::private_ranges()),
                _ => out.push(
                    Cidr::parse(a).ok_or_else(|| format!("{}: bad address '{a}'", self.loc()))?,
                ),
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteBlock {
    pub addresses: Vec<String>,
    pub directives: Vec<Node>,
    #[serde(skip)]
    pub line: usize,
    #[serde(skip)]
    pub file: Arc<str>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Document {
    pub global: Vec<Node>,
    pub sites: Vec<SiteBlock>,
    /// What `import` can name.
    #[serde(skip)]
    pub snippets: HashMap<String, Vec<Node>>,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ParseError(pub String);

fn perr(t: &Token, msg: impl std::fmt::Display) -> ParseError {
    ParseError(format!("{}:{}: {}", t.file, t.line, msg))
}

impl From<super::lexer::LexError> for ParseError {
    fn from(e: super::lexer::LexError) -> Self {
        ParseError(e.to_string())
    }
}

struct Parser<'a> {
    toks: Vec<Token>,
    pos: usize,
    snippets: &'a mut HashMap<String, Vec<Node>>,
    base_dir: PathBuf,
    depth: usize,
}

pub fn parse_file(path: &Path) -> Result<Document, ParseError> {
    let src = std::fs::read_to_string(path)
        .map_err(|e| ParseError(format!("reading {}: {e}", path.display())))?;
    parse_str(
        &src,
        &path.display().to_string(),
        path.parent().unwrap_or(Path::new(".")),
    )
}

pub fn parse_str(src: &str, file: &str, base_dir: &Path) -> Result<Document, ParseError> {
    let mut snippets = HashMap::new();
    let mut doc = parse_with(src, file, base_dir, &mut snippets, 0)?;
    doc.snippets = snippets;
    Ok(doc)
}

fn parse_with(
    src: &str,
    file: &str,
    base_dir: &Path,
    snippets: &mut HashMap<String, Vec<Node>>,
    depth: usize,
) -> Result<Document, ParseError> {
    let toks = tokenize(src, file)?;
    let mut p = Parser {
        toks,
        pos: 0,
        snippets,
        base_dir: base_dir.to_path_buf(),
        depth,
    };
    p.document()
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &Token {
        &self.toks[self.pos]
    }
    fn next(&mut self) -> Token {
        let t = self.toks[self.pos].clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        t
    }
    fn skip_newlines(&mut self) {
        while self.peek().kind == Kind::Newline {
            self.pos += 1;
        }
    }

    fn document(&mut self) -> Result<Document, ParseError> {
        let mut doc = Document::default();
        self.skip_newlines();
        // Global options block: a `{` as the very first token.
        if self.peek().is("{") {
            self.next();
            doc.global = self.block_body()?;
        }
        loop {
            self.skip_newlines();
            let t = self.peek().clone();
            if t.kind == Kind::Eof {
                break;
            }
            // Snippet definition: (name) { ... }
            if !t.quoted && t.text.starts_with('(') && t.text.ends_with(')') && t.text.len() > 2 {
                self.next();
                let name = t.text[1..t.text.len() - 1].to_string();
                if !self.peek().is("{") {
                    return Err(perr(
                        &t,
                        format!("snippet ({name}) must be followed by a block"),
                    ));
                }
                self.next();
                let body = self.block_body()?;
                self.snippets.insert(name, body);
                continue;
            }
            // Top-level import (of snippets or whole files of sites)
            if t.is("import") {
                self.next();
                let args = self.line_args();
                let target = args
                    .first()
                    .ok_or_else(|| perr(&t, "import needs an argument"))?;
                let sub = self.import_file_doc(&t, target)?;
                doc.global.extend(sub.global);
                doc.sites.extend(sub.sites);
                continue;
            }
            // Site block: addresses (comma or space separated) until `{` or newline
            let mut addresses = Vec::new();
            let line = t.line;
            let file = t.file.clone();
            loop {
                let a = self.peek().clone();
                match a.kind {
                    Kind::Word if a.is("{") => break,
                    Kind::Word => {
                        self.next();
                        for part in a.text.split(',') {
                            let part = part.trim();
                            if part.contains(['{', '}']) {
                                return Err(perr(
                                    &a,
                                    format!(
                                        "'{part}' is not an address, a brace needs a space before it"
                                    ),
                                ));
                            }
                            if !part.is_empty() {
                                addresses.push(part.to_string());
                            }
                        }
                    }
                    _ => break,
                }
            }
            if self.peek().is("{") {
                self.next();
                let directives = self.block_body()?;
                doc.sites.push(SiteBlock {
                    addresses,
                    directives,
                    line,
                    file,
                });
            } else {
                // Single site without braces: rest of the file is its body.
                let mut directives = Vec::new();
                loop {
                    self.skip_newlines();
                    if self.peek().kind == Kind::Eof {
                        break;
                    }
                    if self.peek().is("}") {
                        return Err(perr(self.peek(), "unexpected '}'"));
                    }
                    let mut nodes = self.directive()?;
                    directives.append(&mut nodes);
                }
                if !doc.sites.is_empty() {
                    return Err(ParseError(format!(
                        "{file}:{line}: when there are multiple sites, each must use braces"
                    )));
                }
                doc.sites.push(SiteBlock {
                    addresses,
                    directives,
                    line,
                    file,
                });
                break;
            }
        }
        Ok(doc)
    }

    fn line_args(&mut self) -> Vec<String> {
        let mut args = Vec::new();
        while self.peek().kind == Kind::Word && !self.peek().is("{") && !self.peek().is("}") {
            args.push(self.next().text);
        }
        args
    }

    /// Parses directives until the matching `}` (consumed).
    fn block_body(&mut self) -> Result<Vec<Node>, ParseError> {
        let mut out = Vec::new();
        loop {
            self.skip_newlines();
            let t = self.peek().clone();
            match t.kind {
                Kind::Eof => return Err(perr(&t, "unexpected end of file: missing '}'")),
                _ if t.is("}") => {
                    self.next();
                    return Ok(out);
                }
                _ => {
                    let mut nodes = self.directive()?;
                    out.append(&mut nodes);
                }
            }
        }
    }

    /// One directive line, possibly with a block. Returns several nodes when it is an import.
    fn directive(&mut self) -> Result<Vec<Node>, ParseError> {
        let t = self.next();
        if t.is("{") {
            return Err(perr(&t, "unexpected '{'"));
        }
        let args = self.line_args();
        let block = if self.peek().is("{") {
            self.next();
            Some(self.block_body()?)
        } else {
            None
        };
        // directive must end at newline, '}' or EOF
        let n = self.peek();
        if !(n.kind == Kind::Newline || n.kind == Kind::Eof || n.is("}")) {
            return Err(perr(
                n,
                format!("unexpected token '{}' after directive '{}'", n.text, t.text),
            ));
        }
        if t.is("import") {
            let target = args
                .first()
                .ok_or_else(|| perr(&t, "import needs an argument"))?
                .clone();
            if let Some(snip) = self.snippets.get(&target) {
                let params = &args[1..];
                return Ok(snip.iter().map(|n| substitute_args(n, params)).collect());
            }
            // A file imported inside a block contributes its directives.
            if self.depth > 16 {
                return Err(perr(&t, "import nesting too deep (cycle?)"));
            }
            let mut nodes = Vec::new();
            let path = self.resolve(&target);
            let paths = glob_paths(&path);
            if paths.is_empty() && !target.contains('*') {
                return Err(perr(
                    &t,
                    format!("import: no snippet or file named '{target}'"),
                ));
            }
            for p in paths {
                let src = std::fs::read_to_string(&p)
                    .map_err(|e| perr(&t, format!("import {}: {e}", p.display())))?;
                let toks = tokenize(&format!("{{\n{src}\n}}"), &p.display().to_string())?;
                let mut sub = Parser {
                    toks,
                    pos: 0,
                    snippets: self.snippets,
                    base_dir: self.base_dir.clone(),
                    depth: self.depth + 1,
                };
                sub.skip_newlines();
                sub.next(); // the synthetic '{'
                nodes.extend(sub.block_body()?);
            }
            return Ok(nodes);
        }
        Ok(vec![Node {
            name: t.text,
            args,
            block,
            line: t.line,
            file: t.file,
        }])
    }

    fn resolve(&self, target: &str) -> PathBuf {
        let p = Path::new(target);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.base_dir.join(p)
        }
    }

    fn import_file_doc(&mut self, t: &Token, target: &str) -> Result<Document, ParseError> {
        if self.depth > 16 {
            return Err(perr(t, "import nesting too deep (cycle?)"));
        }
        if self.snippets.contains_key(target) {
            return Err(perr(t, "snippets can only be imported inside a block"));
        }
        let path = self.resolve(target);
        let paths = glob_paths(&path);
        if paths.is_empty() && !target.contains('*') {
            return Err(perr(
                t,
                format!("import: no snippet or file named '{target}'"),
            ));
        }
        let mut doc = Document::default();
        for p in paths {
            let src = std::fs::read_to_string(&p)
                .map_err(|e| perr(t, format!("import {}: {e}", p.display())))?;
            let base = p.parent().unwrap_or(Path::new(".")).to_path_buf();
            let sub = parse_with(
                &src,
                &p.display().to_string(),
                &base,
                self.snippets,
                self.depth + 1,
            )?;
            doc.global.extend(sub.global);
            doc.sites.extend(sub.sites);
        }
        Ok(doc)
    }
}

/// Supports a single `*` in the final path component.
fn glob_paths(path: &Path) -> Vec<PathBuf> {
    let s = path.to_string_lossy();
    if !s.contains('*') {
        return if path.exists() {
            vec![path.to_path_buf()]
        } else {
            vec![]
        };
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    let pat = path
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_default();
    let (pre, suf) = pat.split_once('*').unwrap_or((&pat, ""));
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            (name.starts_with(pre) && name.ends_with(suf) && name.len() >= pre.len() + suf.len())
                .then(|| e.path())
        })
        .collect();
    out.sort();
    out
}

fn substitute_args(n: &Node, params: &[String]) -> Node {
    let sub = |s: &str| -> String {
        let mut out = s.to_string();
        if out.contains("{args") {
            out = out.replace("{args[*]}", &params.join(" "));
            for (i, p) in params.iter().enumerate() {
                out = out.replace(&format!("{{args[{i}]}}"), p);
                out = out.replace(&format!("{{args.{i}}}"), p);
            }
        }
        out
    };
    Node {
        name: sub(&n.name),
        args: n.args.iter().map(|a| sub(a)).collect(),
        block: n
            .block
            .as_ref()
            .map(|b| b.iter().map(|c| substitute_args(c, params)).collect()),
        line: n.line,
        file: n.file.clone(),
    }
}

/// Re-emit a document in canonical formatting (`nginr fmt`).
pub fn format_document(doc: &Document) -> String {
    let mut out = String::new();
    if !doc.global.is_empty() {
        out.push_str("{\n");
        for n in &doc.global {
            fmt_node(n, 1, &mut out);
        }
        out.push_str("}\n\n");
    }
    for (i, s) in doc.sites.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&s.addresses.join(", "));
        out.push_str(" {\n");
        for n in &s.directives {
            fmt_node(n, 1, &mut out);
        }
        out.push_str("}\n");
    }
    out
}

fn quote(s: &str) -> String {
    if s.is_empty()
        || s.chars().any(|c| c.is_whitespace() || c == '"' || c == '#')
        || s == "{"
        || s == "}"
    {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        s.to_string()
    }
}

fn fmt_node(n: &Node, depth: usize, out: &mut String) {
    let ind = "\t".repeat(depth);
    out.push_str(&ind);
    out.push_str(&quote(&n.name));
    for a in &n.args {
        out.push(' ');
        out.push_str(&quote(a));
    }
    if let Some(b) = &n.block {
        out.push_str(" {\n");
        for c in b {
            fmt_node(c, depth + 1, out);
        }
        out.push_str(&ind);
        out.push('}');
    }
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites_and_global() {
        let d = parse_str(
            "{\n admin off\n}\n(common) {\n header X-A {args[0]}\n}\nexample.com, www.example.com {\n import common hi\n reverse_proxy a:1 b:2 {\n  lb_policy least_conn\n }\n}\n:8080 {\n respond ok\n}\n",
            "t",
            Path::new("."),
        )
        .unwrap();
        assert_eq!(d.global[0].name, "admin");
        assert_eq!(d.sites.len(), 2);
        assert_eq!(d.sites[0].addresses, vec!["example.com", "www.example.com"]);
        assert_eq!(d.sites[0].directives[0].name, "header");
        assert_eq!(d.sites[0].directives[0].args, vec!["X-A", "hi"]);
        assert_eq!(
            d.sites[0].directives[1].children()[0].args,
            vec!["least_conn"]
        );
    }

    #[test]
    fn single_site_no_braces() {
        let d = parse_str(
            "localhost:8080\nrespond hello\nheader X y\n",
            "t",
            Path::new("."),
        )
        .unwrap();
        assert_eq!(d.sites.len(), 1);
        assert_eq!(d.sites[0].directives.len(), 2);
    }

    #[test]
    fn errors_have_location() {
        let e = parse_str("a.com {\n respond x\n", "f.conf", Path::new(".")).unwrap_err();
        assert!(e.0.starts_with("f.conf:"), "{}", e.0);
    }

    #[test]
    fn fmt_roundtrip() {
        let d = parse_str("a.com {\nrespond \"hi there\" 200\n}", "t", Path::new(".")).unwrap();
        let s = format_document(&d);
        assert_eq!(s, "a.com {\n\trespond \"hi there\" 200\n}\n");
        let d2 = parse_str(&s, "t", Path::new(".")).unwrap();
        assert_eq!(format_document(&d2), s);
    }
}
