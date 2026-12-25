//! What the metrics say about `ai`. The names all come from the config, so their number is
//! limited, whatever clients ask for.

use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::fmt::Write;

type Names = [String; 3];
/// Requests, then tokens: input, of that from a cache, output.
static ANSWERED: Mutex<BTreeMap<Names, [u64; 4]>> = Mutex::new(BTreeMap::new());
static FAILED: Mutex<BTreeMap<[String; 2], u64>> = Mutex::new(BTreeMap::new());

pub fn answered(key: &str, model: &str, target: &str, tokens: [u64; 3]) {
    let mut all = ANSWERED.lock();
    let n = all
        .entry([key, model, target].map(String::from))
        .or_default();
    n[0] += 1;
    for (n, t) in n[1..].iter_mut().zip(tokens) {
        *n += t;
    }
}

pub fn failed(model: &str, target: &str) {
    let mut all = FAILED.lock();
    *all.entry([model, target].map(String::from)).or_default() += 1;
}

pub fn all() -> Vec<serde_json::Value> {
    let all = ANSWERED.lock();
    all.iter()
        .map(|([key, model, target], n)| {
            serde_json::json!({"key": key, "model": model, "target": target,
                "requests": n[0], "input": n[1], "cached": n[2], "output": n[3]})
        })
        .collect()
}

pub fn render(s: &mut String) {
    use crate::metrics::label;
    let all = ANSWERED.lock().clone();
    if !all.is_empty() {
        let _ = writeln!(
            s,
            "# HELP nginr_ai_requests_total Requests a model answered\n# TYPE nginr_ai_requests_total counter"
        );
    }
    let names = |[k, m, t]: &Names| {
        format!(
            "key=\"{}\",model=\"{}\",target=\"{}\"",
            label(k),
            label(m),
            label(t)
        )
    };
    for (n, c) in &all {
        let _ = writeln!(s, "nginr_ai_requests_total{{{}}} {}", names(n), c[0]);
    }
    if !all.is_empty() {
        let _ = writeln!(
            s,
            "# HELP nginr_ai_tokens_total Tokens used. The cached ones are a part of the input\n# TYPE nginr_ai_tokens_total counter"
        );
    }
    for (n, c) in &all {
        for (kind, c) in ["input", "cached", "output"].iter().zip(&c[1..]) {
            let _ = writeln!(
                s,
                "nginr_ai_tokens_total{{{},kind=\"{kind}\"}} {c}",
                names(n)
            );
        }
    }
    let failed = FAILED.lock().clone();
    if !failed.is_empty() {
        let _ = writeln!(
            s,
            "# HELP nginr_ai_failures_total Times a target did not answer and the next one was asked\n# TYPE nginr_ai_failures_total counter"
        );
    }
    for ([m, t], c) in &failed {
        let _ = writeln!(
            s,
            "nginr_ai_failures_total{{model=\"{}\",target=\"{}\"}} {c}",
            label(m),
            label(t)
        );
    }
}
