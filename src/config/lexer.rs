//! Tokenizer for the Nginrfile format (a Caddyfile-compatible syntax).
//!
//! Rules:
//! * tokens are separated by whitespace; a newline ends a directive
//! * `"double quoted"` strings support `\"` and `\\` escapes, `` `backtick` `` strings are raw
//! * `#` starts a comment when it begins a token
//! * a trailing `\` joins the next line
//! * `{$ENV}` / `{$ENV:default}` are expanded at lex time

use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Word,
    Newline,
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: Kind,
    pub text: String,
    /// true when the token came from a quoted string: `{` inside quotes is not a block opener.
    pub quoted: bool,
    pub line: usize,
    pub file: Arc<str>,
}

impl Token {
    pub fn is(&self, s: &str) -> bool {
        self.kind == Kind::Word && !self.quoted && self.text == s
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{file}:{line}: {msg}")]
pub struct LexError {
    pub file: Arc<str>,
    pub line: usize,
    pub msg: String,
}

pub fn tokenize(src: &str, file: &str) -> Result<Vec<Token>, LexError> {
    let file: Arc<str> = Arc::from(file);
    let mut out = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    let mut line = 1;
    let err = |line, msg: &str| LexError {
        file: file.clone(),
        line,
        msg: msg.to_string(),
    };

    while i < chars.len() {
        let c = chars[i];
        match c {
            '\n' => {
                out.push(Token {
                    kind: Kind::Newline,
                    text: String::new(),
                    quoted: false,
                    line,
                    file: file.clone(),
                });
                line += 1;
                i += 1;
            }
            ' ' | '\t' | '\r' => i += 1,
            '\\' if matches!(chars.get(i + 1), Some('\n')) => {
                // line continuation
                i += 2;
                line += 1;
            }
            '\\' if matches!(chars.get(i + 1), Some('\r'))
                && matches!(chars.get(i + 2), Some('\n')) =>
            {
                i += 3;
                line += 1;
            }
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '"' => {
                let start_line = line;
                i += 1;
                let mut s = String::new();
                loop {
                    match chars.get(i) {
                        None => return Err(err(start_line, "unterminated quoted string")),
                        Some('\\') if matches!(chars.get(i + 1), Some('"') | Some('\\')) => {
                            s.push(chars[i + 1]);
                            i += 2;
                        }
                        Some('"') => {
                            i += 1;
                            break;
                        }
                        Some(&ch) => {
                            if ch == '\n' {
                                line += 1;
                            }
                            s.push(ch);
                            i += 1;
                        }
                    }
                }
                out.push(Token {
                    kind: Kind::Word,
                    text: expand_env(&s),
                    quoted: true,
                    line: start_line,
                    file: file.clone(),
                });
            }
            '`' => {
                let start_line = line;
                i += 1;
                let mut s = String::new();
                loop {
                    match chars.get(i) {
                        None => return Err(err(start_line, "unterminated backtick string")),
                        Some('`') => {
                            i += 1;
                            break;
                        }
                        Some(&ch) => {
                            if ch == '\n' {
                                line += 1;
                            }
                            s.push(ch);
                            i += 1;
                        }
                    }
                }
                out.push(Token {
                    kind: Kind::Word,
                    text: s,
                    quoted: true,
                    line: start_line,
                    file: file.clone(),
                });
            }
            _ => {
                let mut s = String::new();
                // A word ends at whitespace. Braces inside a word (placeholders like {host}) are kept.
                let mut depth = 0i32;
                while i < chars.len() {
                    let ch = chars[i];
                    if ch.is_whitespace() && depth == 0 {
                        break;
                    }
                    if ch == '\n' {
                        break;
                    }
                    if ch == '{' && !s.is_empty() {
                        depth += 1;
                    } else if ch == '}' && depth > 0 {
                        depth -= 1;
                    } else if ch == '{' && s.is_empty() {
                        // a word starting with `{` is a placeholder unless it is a lone brace
                        match chars.get(i + 1) {
                            None => {}
                            Some(n) if n.is_whitespace() => {}
                            Some(_) => depth += 1,
                        }
                    }
                    s.push(ch);
                    i += 1;
                }
                out.push(Token {
                    kind: Kind::Word,
                    text: expand_env(&s),
                    quoted: false,
                    line,
                    file: file.clone(),
                });
            }
        }
    }
    out.push(Token {
        kind: Kind::Eof,
        text: String::new(),
        quoted: false,
        line,
        file,
    });
    Ok(out)
}

/// Expand `{$VAR}` and `{$VAR:default}`.
pub fn expand_env(s: &str) -> String {
    if !s.contains("{$") {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("{$") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        match after.find('}') {
            Some(end) => {
                let inner = &after[..end];
                let (name, default) = match inner.split_once(':') {
                    Some((n, d)) => (n, Some(d)),
                    None => (inner, None),
                };
                match std::env::var(name) {
                    Ok(v) => out.push_str(&v),
                    Err(_) => out.push_str(default.unwrap_or("")),
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(src: &str) -> Vec<String> {
        tokenize(src, "test")
            .unwrap()
            .into_iter()
            .map(|t| match t.kind {
                Kind::Word => t.text,
                Kind::Newline => "\\n".into(),
                Kind::Eof => "EOF".into(),
            })
            .collect()
    }

    #[test]
    fn basic() {
        assert_eq!(
            words("example.com {\n  respond \"hi there\" 200 # c\n}\n"),
            vec![
                "example.com",
                "{",
                "\\n",
                "respond",
                "hi there",
                "200",
                "\\n",
                "}",
                "\\n",
                "EOF"
            ]
        );
    }

    #[test]
    fn placeholders_kept() {
        assert_eq!(
            words("header X {host}{uri}"),
            vec!["header", "X", "{host}{uri}", "EOF"]
        );
        assert_eq!(words("{\n}"), vec!["{", "\\n", "}", "EOF"]);
    }

    #[test]
    fn continuation_and_env() {
        // SAFETY: tests in this module are the only users of this variable.
        unsafe { std::env::set_var("NGINR_LEX_T", "8080") };
        assert_eq!(
            words("a \\\n b :{$NGINR_LEX_T} {$NOPE_X:z}"),
            vec!["a", "b", ":8080", "z", "EOF"]
        );
    }
}
