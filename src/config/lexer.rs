//! Tokenizer for the Nginrfile format (a Caddyfile-compatible syntax).
//!
//! Rules:
//! * tokens are separated by whitespace; a newline ends a directive
//! * `"double quoted"` strings support `\"` and `\\` escapes, `` `backtick` `` strings are raw
//! * `<<END` starts a text of several lines, `END` ends it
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
    /// Where the token is in the source, in characters.
    pub at: std::ops::Range<usize>,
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

/// Whether nothing but spaces is left of the line.
fn ends_line(rest: &[char]) -> bool {
    let end = rest.iter().find(|c| **c == '\n' || !c.is_whitespace());
    end.is_none_or(|c| *c == '\n')
}

/// `<<END`, some lines, and `END` at the start of the last one. How far that one is set in is
/// taken off the others. Returns the text, where it ends and how many lines that was.
/// An error if its end is missing.
fn heredoc(s: &[char]) -> Option<Result<(String, usize, usize), String>> {
    let first = s.iter().position(|c| *c == '\n')?;
    let head: String = s[..first].iter().collect();
    let mark = head.trim_end().strip_prefix("<<")?;
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    if mark.is_empty() || !mark.chars().all(word) {
        return None;
    }
    let mut lines: Vec<String> = Vec::new();
    let mut at = first + 1;
    loop {
        let end = s[at..].iter().position(|c| *c == '\n');
        let line: String = s[at..end.map_or(s.len(), |e| at + e)].iter().collect();
        let text = line.trim_start();
        let last = text.strip_prefix(mark);
        if last.is_some_and(|r| !r.starts_with(word)) {
            let set_in = line.chars().count() - text.chars().count();
            let off = |l: &String| -> String {
                let blank = l.chars().take_while(|c| c.is_whitespace()).count();
                l.chars().skip(blank.min(set_in)).collect()
            };
            let text: Vec<String> = lines.iter().map(off).collect();
            let end = at + set_in + mark.chars().count();
            return Some(Ok((text.join("\n"), end, lines.len() + 1)));
        }
        lines.push(line.trim_end_matches('\r').to_string());
        let Some(end) = end else {
            return Some(Err(format!("<<{mark} without a line {mark} that ends it")));
        };
        at += end + 1;
    }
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
        let from = i;
        match c {
            '\n' => {
                out.push(Token {
                    kind: Kind::Newline,
                    text: String::new(),
                    quoted: false,
                    line,
                    file: file.clone(),
                    at: i..i + 1,
                });
                line += 1;
                i += 1;
            }
            // every kind of space ends a word, so every kind has to be skipped here:
            // a no-break space comes along when text is copied from a web page
            c if c.is_whitespace() => i += 1,
            // the next line goes on with this one, also when spaces follow the backslash
            '\\' if ends_line(&chars[i + 1..]) => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                i += 1;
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
                    at: from..i,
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
                    at: from..i,
                });
            }
            '<' if let Some(found) = heredoc(&chars[i..]) => {
                let (text, end, lines) = found.map_err(|e| err(line, &e))?;
                i += end;
                out.push(Token {
                    kind: Kind::Word,
                    text: expand_env(&text),
                    quoted: true,
                    line,
                    file: file.clone(),
                    at: from..i,
                });
                line += lines;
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
                    at: from..i,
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
        at: chars.len()..chars.len(),
    });
    Ok(out)
}

/// Lay a config out again (`nginr fmt`): one tab per open block, one space between words, no
/// repeated blank lines. Works on the source text, so comments, snippets, imports, quotes and
/// `{$ENV}` stay as they were written.
pub fn format_source(src: &str, file: &str) -> Result<String, LexError> {
    let toks = tokenize(src, file)?;
    let chars: Vec<char> = src.chars().collect();
    // each piece with the depth its line would have if it starts one
    let mut lines: Vec<(usize, Vec<String>)> = vec![(0, Vec::new())];
    let add = |lines: &mut Vec<(usize, Vec<String>)>, depth: usize, text: String| {
        if let Some(l) = lines.last_mut() {
            if l.1.is_empty() {
                l.0 += depth;
            }
            l.1.push(text);
        }
    };
    let mut depth = 0usize;
    let mut end = 0;
    for t in &toks {
        // between two tokens there are only spaces, line continuations and a comment
        let mut i = end;
        while i < t.at.start {
            match chars[i] {
                '#' => {
                    let text: String = chars[i..t.at.start].iter().collect();
                    add(&mut lines, depth, text.trim_end().to_string());
                    break;
                }
                '\\' => {
                    add(&mut lines, depth, "\\".to_string());
                    // what continues a line is set in by one more
                    lines.push((1, Vec::new()));
                }
                _ => {}
            }
            i += 1;
        }
        end = t.at.end;
        match t.kind {
            Kind::Eof => {}
            Kind::Newline => lines.push((0, Vec::new())),
            Kind::Word => {
                if t.is("}") {
                    depth = depth.saturating_sub(1);
                }
                add(&mut lines, depth, chars[t.at.clone()].iter().collect());
                if t.is("{") {
                    depth += 1;
                }
            }
        }
    }
    let mut out = String::with_capacity(src.len());
    let mut blank = false;
    for (depth, words) in lines {
        if words.is_empty() {
            blank = !out.is_empty();
            continue;
        }
        if std::mem::take(&mut blank) {
            out.push('\n');
        }
        out.extend(std::iter::repeat_n('\t', depth));
        out.push_str(&words.join(" "));
        out.push('\n');
    }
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
        assert_eq!(words("a \\ \r\n b \\"), vec!["a", "b", "EOF"]);
    }

    #[test]
    fn formatting_keeps_what_was_written() {
        let src = "# top\n\n\n(common) {\nencode # why\n  }\na.com   {\n  import common\n\tdns x {$TOKEN}\n   respond \"a  b\" \\\n200\n  `raw\n  text`\n # end\n}";
        let want = "# top\n\n(common) {\n\tencode # why\n}\na.com {\n\timport common\n\tdns x {$TOKEN}\n\trespond \"a  b\" \\\n\t\t200\n\t`raw\n  text`\n\t# end\n}\n";
        assert_eq!(format_source(src, "t").unwrap(), want);
        assert_eq!(format_source(want, "t").unwrap(), want);
    }

    #[test]
    fn every_space_separates() {
        assert_eq!(words("a\u{a0}b\u{3000}\u{c}c"), vec!["a", "b", "c", "EOF"]);
    }
}
