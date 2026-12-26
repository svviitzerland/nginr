//! Between the Chat Completions of OpenAI and the Messages of Anthropic.
//!
//! What has no counterpart is left out where the answer stays right without it, and
//! refused where it would not.

use super::sse::Event;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use serde_json::{Map, Value, json};

type Res<T> = Result<T, String>;

/// Anthropic wants a limit with every request, OpenAI does not.
const MAX_TOKENS: u64 = 8192;

fn list(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

fn set(m: &mut Value, k: &str, v: &Value) {
    if !v.is_null() {
        m[k] = v.clone();
    }
}

/// The text of a string or of the parts of a content.
fn joined(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        _ => {
            let parts = list(v).iter().map(|p| text(&p["text"]));
            parts
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        }
    }
}

// ---- requests ----

/// What an OpenAI content says, as blocks.
fn blocks(content: &Value) -> Res<Vec<Value>> {
    let one = |t: &str| json!({"type": "text", "text": t});
    if let Some(s) = content.as_str() {
        // an empty block is an error there
        return Ok(if s.is_empty() { vec![] } else { vec![one(s)] });
    }
    let mut out = Vec::new();
    for p in list(content) {
        let mut b = match text(&p["type"]) {
            "text" | "refusal" => {
                let t = text(&p["text"]);
                if t.is_empty() {
                    continue;
                }
                one(t)
            }
            "image_url" => {
                let u = p["image_url"].as_str();
                let u = u.unwrap_or_else(|| text(&p["image_url"]["url"]));
                let data = u
                    .strip_prefix("data:")
                    .and_then(|d| d.split_once(";base64,"));
                let source = match data {
                    Some((kind, data)) => {
                        json!({"type": "base64", "media_type": kind, "data": data})
                    }
                    None => json!({"type": "url", "url": u}),
                };
                json!({"type": "image", "source": source})
            }
            o => {
                return Err(format!(
                    "this model does not take a content part of type '{o}'"
                ));
            }
        };
        // some clients know that they talk to Claude
        set(&mut b, "cache_control", &p["cache_control"]);
        out.push(b);
    }
    Ok(out)
}

fn schema(v: &Value) -> Value {
    match v {
        Value::Object(_) => v.clone(),
        _ => json!({"type": "object", "properties": {}}),
    }
}

/// A Chat Completions request as a Messages request.
pub fn chat_to_messages(r: &Value) -> Res<Value> {
    if r["n"].as_u64().is_some_and(|n| n > 1) {
        return Err("this model gives one answer, n can not be more than 1".into());
    }
    if !list(&r["functions"]).is_empty() {
        return Err("functions are not supported with this model, use tools".into());
    }
    let mut system: Vec<Value> = Vec::new();
    let mut messages: Vec<Value> = Vec::new();
    for m in list(&r["messages"]) {
        let (role, content) = match text(&m["role"]) {
            "system" | "developer" => {
                system.extend(blocks(&m["content"])?);
                continue;
            }
            "user" => ("user", blocks(&m["content"])?),
            "tool" => {
                let result = json!({
                    "type": "tool_result",
                    "tool_use_id": m["tool_call_id"],
                    "content": blocks(&m["content"])?,
                });
                ("user", vec![result])
            }
            "assistant" => {
                let mut all = blocks(&m["content"])?;
                for c in list(&m["tool_calls"]) {
                    let f = &c["function"];
                    let args = text(&f["arguments"]);
                    // a model may have written something that is not JSON
                    let input = match serde_json::from_str::<Value>(args) {
                        Ok(v @ Value::Object(_)) => v,
                        _ if args.trim().is_empty() => json!({}),
                        _ => json!({"arguments": args}),
                    };
                    all.push(json!({
                        "type": "tool_use", "id": c["id"], "name": f["name"], "input": input,
                    }));
                }
                ("assistant", all)
            }
            o => return Err(format!("unknown role '{o}'")),
        };
        if content.is_empty() {
            continue;
        }
        // several results of tools belong into one message
        match messages.last_mut() {
            Some(l) if l["role"] == role => {
                if let Some(a) = l["content"].as_array_mut() {
                    a.extend(content);
                }
            }
            _ => messages.push(json!({"role": role, "content": content})),
        }
    }
    let format = &r["response_format"];
    let mut out = json!({"model": r["model"], "messages": messages});
    match text(&format["type"]) {
        "json_schema" => {
            out["output_config"] = json!({"format": {
                "type": "json_schema", "schema": format["json_schema"]["schema"],
            }});
        }
        "json_object" => system.push(json!({
            "type": "text",
            "text": "Answer with one JSON object and nothing else.",
        })),
        _ => {}
    }
    if !system.is_empty() {
        out["system"] = system.into();
    }
    let max = [&r["max_completion_tokens"], &r["max_tokens"]];
    let max = max.iter().find_map(|v| v.as_u64()).unwrap_or(MAX_TOKENS);
    out["max_tokens"] = max.into();
    set(&mut out, "stream", &r["stream"]);
    match &r["stop"] {
        Value::String(s) => out["stop_sequences"] = json!([s]),
        v @ Value::Array(_) => out["stop_sequences"] = v.clone(),
        _ => {}
    }
    // temperature and top_p stay behind: newer Claude models refuse them
    if let Some(u) = r["user"].as_str() {
        out["metadata"] = json!({"user_id": u});
    }
    let effort = match text(&r["reasoning_effort"]) {
        "" | "none" => None,
        "minimal" => Some("low"),
        e => Some(e),
    };
    if let Some(e) = effort {
        out["output_config"]["effort"] = e.into();
    }
    let mut tools = Vec::new();
    for t in list(&r["tools"]) {
        if t["type"] != "function" {
            return Err(format!("this model has no tool of type {}", t["type"]));
        }
        let f = &t["function"];
        let mut tool = json!({"name": f["name"], "input_schema": schema(&f["parameters"])});
        set(&mut tool, "description", &f["description"]);
        set(&mut tool, "strict", &f["strict"]);
        set(&mut tool, "cache_control", &t["cache_control"]);
        tools.push(tool);
    }
    if tools.is_empty() {
        return Ok(out);
    }
    out["tools"] = tools.into();
    let choice = &r["tool_choice"];
    let mut choice = match (choice.as_str(), text(&choice["function"]["name"])) {
        (Some("none"), _) => json!({"type": "none"}),
        (Some("required"), _) => json!({"type": "any"}),
        (None, name) if !name.is_empty() => json!({"type": "tool", "name": name}),
        _ => json!({"type": "auto"}),
    };
    if r["parallel_tool_calls"] == false && choice["type"] != "none" {
        choice["disable_parallel_tool_use"] = true.into();
    }
    out["tool_choice"] = choice;
    Ok(out)
}

/// An Anthropic image as an OpenAI content part.
fn image(b: &Value) -> Value {
    let s = &b["source"];
    let url = match text(&s["type"]) {
        "base64" => format!(
            "data:{};base64,{}",
            text(&s["media_type"]),
            text(&s["data"])
        ),
        _ => text(&s["url"]).to_string(),
    };
    json!({"type": "image_url", "image_url": {"url": url}})
}

/// A Messages request as a Chat Completions request.
pub fn messages_to_chat(r: &Value, openai: bool, gemini: bool) -> Res<Value> {
    let mut messages: Vec<Value> = Vec::new();
    let system = joined(&r["system"]);
    if !system.is_empty() {
        messages.push(json!({"role": "system", "content": system}));
    }
    for m in list(&r["messages"]) {
        let role = text(&m["role"]);
        if m["content"].is_string() {
            messages.push(json!({"role": role, "content": m["content"]}));
            continue;
        }
        let (mut parts, mut calls) = (Vec::new(), Vec::new());
        for b in list(&m["content"]) {
            match text(&b["type"]) {
                "text" => parts.push(json!({"type": "text", "text": b["text"]})),
                "image" => parts.push(image(b)),
                "tool_use" => {
                    let (id, signature) = unsign(text(&b["id"]));
                    let mut call = json!({
                        "id": id, "type": "function",
                        "function": {"name": b["name"], "arguments": b["input"].to_string()},
                    });
                    if let Some(s) = signature.filter(|_| gemini) {
                        call["extra_content"] = json!({"google": {"thought_signature": s}});
                    }
                    calls.push(call);
                }
                "tool_result" => {
                    messages.push(json!({
                        "role": "tool", "tool_call_id": unsign(text(&b["tool_use_id"])).0,
                        "content": joined(&b["content"]),
                    }));
                    // a tool can only answer with text, so pictures follow as a message
                    let all = list(&b["content"]).iter();
                    parts.extend(all.filter(|c| c["type"] == "image").map(image));
                }
                // the thoughts of another model
                "thinking" | "redacted_thinking" => {}
                o => {
                    return Err(format!(
                        "this model does not take a content block of type '{o}'"
                    ));
                }
            }
        }
        if role == "assistant" {
            let said = joined(&Value::Array(parts));
            let mut one = json!({"role": role, "content": said});
            if said.is_empty() {
                one["content"] = Value::Null;
            }
            if !calls.is_empty() {
                one["tool_calls"] = calls.into();
            } else if one["content"].is_null() {
                continue;
            }
            messages.push(one);
        } else if !parts.is_empty() {
            // the simple form where it will do, small servers know no other
            let plain = parts.iter().all(|p| p["type"] == "text");
            let content = Value::Array(parts);
            let content = if plain {
                joined(&content).into()
            } else {
                content
            };
            messages.push(json!({"role": role, "content": content}));
        }
    }
    let mut out = json!({"model": r["model"], "messages": messages});
    let max = if openai {
        "max_completion_tokens"
    } else {
        "max_tokens"
    };
    set(&mut out, max, &r["max_tokens"]);
    for k in ["temperature", "top_p", "stream"] {
        set(&mut out, k, &r[k]);
    }
    set(&mut out, "stop", &r["stop_sequences"]);
    if r["stream"] == true {
        out["stream_options"] = json!({"include_usage": true});
    }
    let format = &r["output_config"]["format"];
    if format["type"] == "json_schema" {
        out["response_format"] = json!({"type": "json_schema", "json_schema": {
            "name": "answer", "schema": format["schema"], "strict": true,
        }});
    }
    let mut tools = Vec::new();
    for t in list(&r["tools"]) {
        if !matches!(text(&t["type"]), "" | "custom") {
            return Err(format!("this model has no tool of type {}", t["type"]));
        }
        let mut f = json!({"name": t["name"], "parameters": schema(&t["input_schema"])});
        set(&mut f, "description", &t["description"]);
        set(&mut f, "strict", &t["strict"]);
        tools.push(json!({"type": "function", "function": f}));
    }
    if tools.is_empty() {
        return Ok(out);
    }
    out["tools"] = tools.into();
    let choice = &r["tool_choice"];
    match text(&choice["type"]) {
        "" => {}
        "any" => out["tool_choice"] = "required".into(),
        "tool" => {
            out["tool_choice"] = json!({"type": "function", "function": {"name": choice["name"]}})
        }
        t => out["tool_choice"] = t.into(),
    }
    if choice["disable_parallel_tool_use"] == true {
        out["parallel_tool_calls"] = false.into();
    }
    Ok(out)
}

// ---- answers ----

/// Gemini wants a signature back with each tool call, which the Messages API has no place
/// for. The client returns the id of a call as it is, so the signature travels in there.
const SIGNED: &str = "_sig_";
/// What it begins with, since the id of a provider may look like that by itself.
const OURS: &str = "sig:";

fn signed(call: &Value) -> String {
    let id = text(&call["id"]);
    match text(&call["extra_content"]["google"]["thought_signature"]) {
        "" => id.into(),
        s => format!(
            "{id}{SIGNED}{}",
            URL_SAFE_NO_PAD.encode(format!("{OURS}{s}"))
        ),
    }
}

/// The id as the provider gave it, and the signature if there is one.
fn unsign(id: &str) -> (&str, Option<String>) {
    let found = id.match_indices(SIGNED).find_map(|(at, _)| {
        let s = URL_SAFE_NO_PAD.decode(&id[at + SIGNED.len()..]).ok()?;
        let s = String::from_utf8(s).ok()?;
        Some((&id[..at], Some(s.strip_prefix(OURS)?.to_string())))
    });
    found.unwrap_or((id, None))
}

/// Some providers say `stop` also when they want a tool to be called, and a client that
/// goes by the reason would not call it.
fn called(stop: &'static str) -> &'static str {
    if stop == "end_turn" { "tool_use" } else { stop }
}

fn finish(stop: &str) -> &'static str {
    match stop {
        "max_tokens" | "model_context_window_exceeded" | "schema_enforcement_failed" => "length",
        "tool_use" => "tool_calls",
        "refusal" => "content_filter",
        _ => "stop",
    }
}

fn stop(finish: &str) -> &'static str {
    match finish {
        "length" => "max_tokens",
        "tool_calls" | "function_call" => "tool_use",
        "content_filter" => "refusal",
        _ => "end_turn",
    }
}

/// Anthropic counts what came from a cache apart from the input, OpenAI as a part of it.
fn usage_to_chat(u: &Value) -> Value {
    let (read, wrote) = (
        num(&u["cache_read_input_tokens"]),
        num(&u["cache_creation_input_tokens"]),
    );
    let (input, output) = (
        num(&u["input_tokens"]) + read + wrote,
        num(&u["output_tokens"]),
    );
    json!({
        "prompt_tokens": input, "completion_tokens": output, "total_tokens": input + output,
        "prompt_tokens_details": {"cached_tokens": read, "cache_write_tokens": wrote},
    })
}

fn usage_to_message(u: &Value) -> Value {
    let d = &u["prompt_tokens_details"];
    let (read, wrote) = (num(&d["cached_tokens"]), num(&d["cache_write_tokens"]));
    json!({
        "input_tokens": num(&u["prompt_tokens"]).saturating_sub(read + wrote),
        "cache_read_input_tokens": read,
        "cache_creation_input_tokens": wrote,
        "output_tokens": num(&u["completion_tokens"]),
    })
}

fn now() -> u64 {
    std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs())
}

/// A Messages answer as a Chat Completions answer.
pub fn message_to_chat(r: &Value) -> Value {
    let (mut said, mut calls) = (String::new(), Vec::new());
    for b in list(&r["content"]) {
        match text(&b["type"]) {
            "text" => said += text(&b["text"]),
            "tool_use" => calls.push(json!({
                "id": b["id"], "type": "function",
                "function": {"name": b["name"], "arguments": b["input"].to_string()},
            })),
            _ => {}
        }
    }
    let mut m = json!({"role": "assistant", "content": said, "refusal": null});
    if !calls.is_empty() {
        if said.is_empty() {
            m["content"] = Value::Null;
        }
        m["tool_calls"] = calls.into();
    }
    json!({
        "id": r["id"], "object": "chat.completion", "created": now(), "model": r["model"],
        "choices": [{
            "index": 0, "message": m, "logprobs": null,
            "finish_reason": finish(text(&r["stop_reason"])),
        }],
        "usage": usage_to_chat(&r["usage"]),
    })
}

fn input(arguments: &str) -> Value {
    match serde_json::from_str(arguments) {
        Ok(v @ Value::Object(_)) => v,
        _ if arguments.trim().is_empty() => json!({}),
        _ => json!({"arguments": arguments}),
    }
}

/// A Chat Completions answer as a Messages answer.
pub fn chat_to_message(r: &Value) -> Value {
    let c = &r["choices"][0];
    let mut content = Vec::new();
    let said = joined(&c["message"]["content"]);
    if !said.is_empty() {
        content.push(json!({"type": "text", "text": said}));
    }
    let mut stop = stop(text(&c["finish_reason"]));
    let no = text(&c["message"]["refusal"]);
    if !no.is_empty() {
        content.push(json!({"type": "text", "text": no}));
        stop = "refusal";
    }
    for t in list(&c["message"]["tool_calls"]) {
        let f = &t["function"];
        content.push(json!({
            "type": "tool_use", "id": signed(t), "name": f["name"],
            "input": input(text(&f["arguments"])),
        }));
        stop = called(stop);
    }
    json!({
        "id": r["id"], "type": "message", "role": "assistant", "model": r["model"],
        "content": content, "stop_reason": stop,
        "stop_sequence": null, "usage": usage_to_message(&r["usage"]),
    })
}

// ---- streams ----

fn line(v: &Value) -> Bytes {
    format!("data: {v}\n\n").into()
}

fn event(v: &Value) -> Bytes {
    format!("event: {}\ndata: {v}\n\n", text(&v["type"])).into()
}

/// The events of a Messages stream as those of a Chat Completions stream.
#[derive(Default)]
pub struct ToChat {
    id: Value,
    model: Value,
    created: u64,
    usage: Map<String, Value>,
    stop: String,
    /// How many tools were called, and in which block the last one is.
    calls: u64,
    /// The client asked for the usage.
    count: bool,
    done: bool,
}

impl ToChat {
    pub fn new(count: bool) -> ToChat {
        ToChat {
            count,
            ..Default::default()
        }
    }

    fn chunk(&self, delta: Value, finish: Value) -> Value {
        json!({
            "id": self.id, "object": "chat.completion.chunk", "created": self.created,
            "model": self.model,
            "choices": [{"index": 0, "delta": delta, "logprobs": null, "finish_reason": finish}],
        })
    }

    pub fn event(&mut self, v: &Value, out: &mut Vec<Bytes>) {
        match text(&v["type"]) {
            "message_start" => {
                let m = &v["message"];
                (self.id, self.model) = (m["id"].clone(), m["model"].clone());
                self.created = now();
                self.add(&m["usage"]);
                let first = json!({"role": "assistant", "content": ""});
                out.push(line(&self.chunk(first, Value::Null)));
            }
            "content_block_start" if v["content_block"]["type"] == "tool_use" => {
                let b = &v["content_block"];
                let call = json!({"tool_calls": [{
                    "index": self.calls, "id": b["id"], "type": "function",
                    "function": {"name": b["name"], "arguments": ""},
                }]});
                self.calls += 1;
                out.push(line(&self.chunk(call, Value::Null)));
            }
            "content_block_delta" => {
                let d = &v["delta"];
                let delta = match text(&d["type"]) {
                    "text_delta" => json!({"content": d["text"]}),
                    // blocks come one after the other, so it belongs to the last call
                    "input_json_delta" if self.calls > 0 => json!({"tool_calls": [{
                        "index": self.calls - 1, "function": {"arguments": d["partial_json"]},
                    }]}),
                    // it thinks. The client gets a sign of life at least.
                    _ => return out.push(Bytes::from_static(b": ping\n\n")),
                };
                out.push(line(&self.chunk(delta, Value::Null)));
            }
            "ping" => out.push(Bytes::from_static(b": ping\n\n")),
            "message_delta" => {
                self.add(&v["usage"]);
                if let Some(s) = v["delta"]["stop_reason"].as_str() {
                    self.stop = s.into();
                }
            }
            "message_stop" => {
                out.push(line(&self.chunk(json!({}), finish(&self.stop).into())));
                if self.count {
                    let mut last = self.chunk(json!({}), Value::Null);
                    last["choices"] = json!([]);
                    last["usage"] = usage_to_chat(&Value::Object(self.usage.clone()));
                    out.push(line(&last));
                }
                out.push(Bytes::from_static(b"data: [DONE]\n\n"));
                self.done = true;
            }
            _ => {}
        }
    }

    /// The numbers are totals, the later one counts.
    fn add(&mut self, u: &Value) {
        for (k, v) in u.as_object().into_iter().flatten() {
            if !v.is_null() {
                self.usage.insert(k.clone(), v.clone());
            }
        }
    }

    pub fn is_done(&self) -> bool {
        self.done
    }
}

/// The chunks of a Chat Completions stream as the events of a Messages stream.
#[derive(Default)]
pub struct ToMessages {
    /// Calls that came while another one was open, with their index, id, name and arguments.
    /// The pieces of parallel calls can be mixed, and here one has to end before the next.
    later: Vec<(u64, String, String, String)>,
    started: bool,
    tools: bool,
    refused: bool,
    /// The block that is open: None, text, or the tool call with this index.
    open: Option<Option<u64>>,
    /// The id of that call.
    call: String,
    blocks: u64,
    stop: Option<&'static str>,
    usage: Value,
    done: bool,
}

impl ToMessages {
    fn close(&mut self, out: &mut Vec<Bytes>) {
        if self.open.take().is_some() {
            out.push(event(
                &json!({"type": "content_block_stop", "index": self.blocks - 1}),
            ));
        }
    }

    fn block(&mut self, what: Option<u64>, b: Value, out: &mut Vec<Bytes>) {
        self.close(out);
        out.push(event(&json!({
            "type": "content_block_start", "index": self.blocks, "content_block": b,
        })));
        self.open = Some(what);
        self.blocks += 1;
    }

    fn delta(&self, d: Value, out: &mut Vec<Bytes>) {
        out.push(event(&json!({
            "type": "content_block_delta", "index": self.blocks - 1, "delta": d,
        })));
    }

    fn tool(&mut self, i: u64, id: &str, name: &str, out: &mut Vec<Bytes>) {
        self.tools = true;
        self.block(
            Some(i),
            json!({"type": "tool_use", "id": id, "name": name, "input": {}}),
            out,
        );
    }

    fn args(&self, args: &str, out: &mut Vec<Bytes>) {
        self.delta(
            json!({"type": "input_json_delta", "partial_json": args}),
            out,
        );
    }

    pub fn event(&mut self, v: &Value, out: &mut Vec<Bytes>) {
        if !self.started {
            self.started = true;
            out.push(event(&json!({"type": "message_start", "message": {
                "id": v["id"], "type": "message", "role": "assistant", "model": v["model"],
                "content": [], "stop_reason": null, "stop_sequence": null,
                // the real numbers come at the end
                "usage": {"input_tokens": 0, "output_tokens": 0},
            }})));
        }
        if v["usage"].is_object() {
            self.usage = usage_to_message(&v["usage"]);
        }
        let c = &v["choices"][0];
        let no = text(&c["delta"]["refusal"]);
        self.refused |= !no.is_empty();
        for said in [text(&c["delta"]["content"]), no] {
            if said.is_empty() {
                continue;
            }
            if self.open != Some(None) {
                self.block(None, json!({"type": "text", "text": ""}), out);
            }
            self.delta(json!({"type": "text_delta", "text": said}), out);
        }
        let thinks = |k: &str| !text(&c["delta"][k]).is_empty();
        if thinks("reasoning") || thinks("reasoning_content") {
            out.push(event(&json!({"type": "ping"})));
        }
        for t in list(&c["delta"]["tool_calls"]) {
            let i = num(&t["index"]);
            let f = &t["function"];
            // some servers give every call the index 0, others repeat the id with each piece
            let id = text(&t["id"]);
            let args = text(&f["arguments"]);
            let same = |i2: u64, id2: &str| i2 == i && (id.is_empty() || id == unsign(id2).0);
            // the last one with this index
            if let Some(l) = self.later.iter_mut().rev().find(|l| same(l.0, &l.1)) {
                l.3 += args;
                continue;
            }
            let ours = matches!(self.open, Some(Some(o)) if same(o, &self.call));
            if !ours {
                let name = text(&f["name"]).to_string();
                if let Some(Some(_)) = self.open {
                    self.later.push((i, signed(t), name, args.into()));
                    continue;
                }
                self.call = signed(t);
                self.tool(i, &signed(t), &name, out);
            }
            if !args.is_empty() {
                self.args(args, out);
            }
        }
        if let Some(f) = c["finish_reason"].as_str() {
            self.stop = Some(stop(f));
        }
    }

    /// The stream is over. False if it broke off before the answer was complete.
    pub fn end(&mut self, out: &mut Vec<Bytes>) -> bool {
        if self.done {
            return true;
        }
        let Some(stop) = self.stop else {
            return false;
        };
        self.done = true;
        for (i, id, name, args) in std::mem::take(&mut self.later) {
            self.tool(i, &id, &name, out);
            if !args.is_empty() {
                self.args(&args, out);
            }
        }
        self.close(out);
        let stop = match (self.refused, self.tools) {
            (true, _) => "refusal",
            (_, true) => called(stop),
            _ => stop,
        };
        let mut u = std::mem::take(&mut self.usage);
        if u.is_null() {
            u = json!({"output_tokens": 0});
        }
        out.push(event(&json!({
            "type": "message_delta", "usage": u,
            "delta": {"stop_reason": stop, "stop_sequence": null},
        })));
        out.push(event(&json!({"type": "message_stop"})));
        true
    }

    pub fn is_done(&self) -> bool {
        self.done
    }
}

/// The JSON of an event, if it is some.
pub fn read(e: &Event) -> Option<Value> {
    serde_json::from_str(&e.data).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_client_goes_by_when_an_answer_ends() {
        let call = json!({"index": 0, "id": "x", "function": {"name": "f", "arguments": "{}"},
            "extra_content": {"google": {"thought_signature": "a+b/c=="}}});
        let whole = |m: Value| {
            chat_to_message(&json!({"choices": [{"finish_reason": "stop", "message": m}]}))
        };
        let streamed = |d: Value| {
            let (mut m, mut out) = (ToMessages::default(), Vec::new());
            m.event(
                &json!({"choices": [{"finish_reason": "stop", "delta": d}]}),
                &mut out,
            );
            assert!(m.end(&mut out));
            String::from_utf8(out.concat()).unwrap()
        };
        let v = whole(json!({"tool_calls": [call]}));
        assert_eq!(v["stop_reason"], "tool_use");
        let id = v["content"][0]["id"].as_str().unwrap();
        let all = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
        assert!(id.bytes().all(all), "{id}");
        let s = streamed(json!({"tool_calls": [call]}));
        assert!(
            s.contains("\"stop_reason\":\"tool_use\"") && s.contains(id),
            "{s}"
        );

        // Gemini gets the signature back, others only their id
        let ask = json!({"messages": [
            {"role": "assistant", "content": [{"type": "tool_use", "id": id, "name": "f", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": id, "content": "1"}]},
        ]});
        for gemini in [true, false] {
            let r = messages_to_chat(&ask, false, gemini).unwrap();
            let c = &r["messages"][0]["tool_calls"][0];
            let s = &c["extra_content"]["google"]["thought_signature"];
            assert_eq!(s.as_str(), gemini.then_some("a+b/c=="));
            assert_eq!(
                (&c["id"], &r["messages"][1]["tool_call_id"]),
                (&json!("x"), &json!("x"))
            );
        }

        let v = whole(json!({"content": null, "refusal": "no"}));
        assert_eq!(
            (&v["stop_reason"], &v["content"][0]["text"]),
            (&json!("refusal"), &json!("no"))
        );
        let s = streamed(json!({"refusal": "no"}));
        assert!(
            s.contains("\"text\":\"no\"") && s.contains("\"stop_reason\":\"refusal\""),
            "{s}"
        );
    }

    #[test]
    fn ids_that_look_signed() {
        let call =
            |id: &str| json!({"id": id, "extra_content": {"google": {"thought_signature": "s/1"}}});
        for id in ["call_1", "call_sig_eA", "a_sig_b_sig_eA"] {
            assert_eq!(unsign(id), (id, None));
            assert_eq!(unsign(&signed(&call(id))), (id, Some("s/1".into())));
        }
    }

    #[test]
    fn a_second_call_with_the_same_index() {
        let mut m = ToMessages::default();
        let mut out = Vec::new();
        for (id, args, stop) in [
            (json!("x"), "{}", Value::Null),
            (json!("y"), "", Value::Null),
            (Value::Null, "{\"b\":2}", json!("tool_calls")),
        ] {
            let v = json!({"id": "c", "model": "m", "choices": [{"finish_reason": stop, "delta":
                {"tool_calls": [{"index": 0, "id": id, "function": {"name": "f", "arguments": args}}]}}]});
            m.event(&v, &mut out);
        }
        assert!(m.end(&mut out));
        let all: Vec<u8> = out.concat();
        let all = String::from_utf8(all).unwrap();
        let (x, y) = all.split_once("\"y\"").unwrap();
        assert!(!x.contains("{\\\"b"), "{all}");
        assert!(y.contains("{\\\"b\\\":2}"), "{all}");
    }

    #[test]
    fn mixed_pieces_of_parallel_calls() {
        let mut m = ToMessages::default();
        let mut out = Vec::new();
        let mut piece = |i: u64, id: Value, name: Value, args: &str, stop: Value| {
            let v = json!({"id": "c", "model": "m", "choices": [{"finish_reason": stop, "delta":
                {"tool_calls": [{"index": i, "id": id, "function": {"name": name, "arguments": args}}]}}]});
            m.event(&v, &mut out);
        };
        let no = Value::Null;
        piece(0, json!("x"), json!("f"), "", no.clone());
        piece(1, json!("y"), json!("g"), "", no.clone());
        piece(0, no.clone(), no.clone(), "{\"a\":", no.clone());
        piece(1, no.clone(), no.clone(), "{\"b\":", no.clone());
        piece(0, no.clone(), no.clone(), "1}", no.clone());
        piece(1, no.clone(), no, "2}", json!("tool_calls"));
        assert!(m.end(&mut out));
        let mut calls: Vec<(String, String)> = Vec::new();
        for e in &out {
            let e = String::from_utf8(e.to_vec()).unwrap();
            let v: Value = serde_json::from_str(e.split_once("data: ").unwrap().1).unwrap();
            if v["type"] == "content_block_start" {
                calls.push((text(&v["content_block"]["id"]).into(), String::new()));
            }
            if v["type"] == "content_block_delta" {
                assert_eq!(v["index"], calls.len() as u64 - 1);
                calls.last_mut().unwrap().1 += text(&v["delta"]["partial_json"]);
            }
        }
        let want = [("x", "{\"a\":1}"), ("y", "{\"b\":2}")];
        assert_eq!(calls, want.map(|(a, b)| (a.to_string(), b.to_string())));
    }

    #[test]
    fn a_chat_request_for_claude() {
        let r = json!({
            "model": "m", "stream": true, "temperature": 0.2, "stop": "END", "user": "u1",
            "messages": [
                {"role": "system", "content": "Be brief"},
                {"role": "user", "content": [
                    {"type": "text", "text": "What is this?"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAA"}},
                    {"type": "image_url", "image_url": {"url": "https://a.test/b.png"}},
                ]},
                {"role": "assistant", "content": null, "tool_calls": [
                    {"id": "x", "type": "function", "function": {"name": "f", "arguments": "{\"b\":1,\"a\":2}"}},
                    {"id": "y", "type": "function", "function": {"name": "g", "arguments": "{}"}},
                ]},
                {"role": "tool", "tool_call_id": "x", "content": "one"},
                {"role": "tool", "tool_call_id": "y", "content": "two"},
                {"role": "user", "content": "go on"},
            ],
            "tools": [{"type": "function", "function": {"name": "f", "parameters": {
                "type": "object", "properties": {"b": {}, "a": {}}}}}],
            "tool_choice": "required", "parallel_tool_calls": false,
        });
        let m = chat_to_messages(&r).unwrap();
        assert_eq!(
            m,
            json!({
                "model": "m",
                "messages": [
                    {"role": "user", "content": [
                        {"type": "text", "text": "What is this?"},
                        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAA"}},
                        {"type": "image", "source": {"type": "url", "url": "https://a.test/b.png"}},
                    ]},
                    {"role": "assistant", "content": [
                        {"type": "tool_use", "id": "x", "name": "f", "input": {"b": 1, "a": 2}},
                        {"type": "tool_use", "id": "y", "name": "g", "input": {}},
                    ]},
                    {"role": "user", "content": [
                        {"type": "tool_result", "tool_use_id": "x", "content": [{"type": "text", "text": "one"}]},
                        {"type": "tool_result", "tool_use_id": "y", "content": [{"type": "text", "text": "two"}]},
                        {"type": "text", "text": "go on"},
                    ]},
                ],
                "system": [{"type": "text", "text": "Be brief"}],
                "max_tokens": 8192, "stream": true, "stop_sequences": ["END"],
                "metadata": {"user_id": "u1"},
                "tools": [{"name": "f", "input_schema": {
                    "type": "object", "properties": {"b": {}, "a": {}}}}],
                "tool_choice": {"type": "any", "disable_parallel_tool_use": true},
            })
        );
        // a model fills the fields of a schema in their order
        let s = m.to_string();
        assert!(s.find("\"b\":{}").unwrap() < s.find("\"a\":{}").unwrap());
        // and back again it says the same
        let back = messages_to_chat(&m, false, false).unwrap();
        for k in ["stream", "tool_choice", "parallel_tool_calls", "tools"] {
            assert_eq!(back[k], r[k], "{k}");
        }
        for (i, m) in list(&back["messages"]).iter().enumerate() {
            assert_eq!(*m, r["messages"][i], "{i}");
        }
        for bad in [
            json!({"messages": [], "n": 2}),
            json!({"messages": [{"role": "user", "content": [{"type": "input_audio"}]}]}),
            json!({"messages": [{"role": "robot", "content": "x"}]}),
            json!({"messages": [], "tools": [{"type": "web_search"}]}),
        ] {
            assert!(chat_to_messages(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn answers_both_ways() {
        let m = json!({
            "id": "msg_1", "type": "message", "role": "assistant", "model": "c",
            "content": [
                {"type": "text", "text": "Hi"},
                {"type": "tool_use", "id": "x", "name": "f", "input": {"a": 1}},
            ],
            "stop_reason": "tool_use", "stop_sequence": null,
            "usage": {"input_tokens": 5, "cache_read_input_tokens": 90,
                "cache_creation_input_tokens": 5, "output_tokens": 7},
        });
        let c = message_to_chat(&m);
        assert_eq!(c["usage"]["prompt_tokens"], 100);
        assert_eq!(c["usage"]["total_tokens"], 107);
        assert_eq!(c["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(c["choices"][0]["message"]["content"], "Hi");
        assert_eq!(chat_to_message(&c), m);
    }

    fn run(events: &[Value], mut f: impl FnMut(&Value, &mut Vec<Bytes>)) -> Vec<Value> {
        let mut out = Vec::new();
        for e in events {
            f(e, &mut out);
        }
        values(out)
    }

    fn values(out: Vec<Bytes>) -> Vec<Value> {
        let mut r = super::super::sse::Reader::default();
        for b in out {
            assert!(r.push(&b));
        }
        std::iter::from_fn(|| r.next())
            .filter(|e| !e.data.is_empty())
            .map(|e| read(&e).unwrap_or(e.data.into()))
            .collect()
    }

    #[test]
    fn streams_there_and_back() {
        let events = [
            json!({"type": "message_start", "message": {"id": "m1", "model": "c",
                "usage": {"input_tokens": 9, "output_tokens": 1}}}),
            json!({"type": "ping"}),
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking"}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "hm"}}),
            json!({"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}}),
            json!({"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Hi"}}),
            json!({"type": "content_block_stop", "index": 1}),
            json!({"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "x", "name": "f", "input": {}}}),
            json!({"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": "{\"a\""}}),
            json!({"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": ":1}"}}),
            json!({"type": "content_block_start", "index": 3, "content_block": {"type": "tool_use", "id": "y", "name": "g", "input": {}}}),
            json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 20, "input_tokens": null}}),
            json!({"type": "message_stop"}),
        ];
        let mut a = ToChat::new(true);
        let chat = run(&events, |v, o| a.event(v, o));
        assert!(a.is_done());
        assert_eq!(chat.last().unwrap(), "[DONE]");
        let n = chat.len();
        assert_eq!(chat[n - 2]["usage"]["total_tokens"], 29);
        assert_eq!(chat[n - 2]["choices"], json!([]));
        assert_eq!(chat[n - 3]["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(chat[1]["choices"][0]["delta"]["content"], "Hi");
        let call = &chat[n - 4]["choices"][0]["delta"]["tool_calls"][0];
        assert_eq!((&call["index"], &call["id"]), (&json!(1), &json!("y")));

        let mut b = ToMessages::default();
        let mut out = Vec::new();
        for c in &chat[..n - 1] {
            b.event(c, &mut out);
        }
        assert!(b.end(&mut out) && b.is_done());
        let back = values(out);
        let kinds: Vec<_> = back.iter().map(|v| text(&v["type"])).collect();
        assert_eq!(
            kinds,
            [
                "message_start",
                "content_block_start",
                "content_block_delta",
                "content_block_stop",
                "content_block_start",
                "content_block_delta",
                "content_block_delta",
                "content_block_stop",
                "content_block_start",
                "content_block_stop",
                "message_delta",
                "message_stop",
            ]
        );
        assert_eq!(back[4]["content_block"]["name"], "f");
        assert_eq!(back[4]["index"], 1);
        assert_eq!(back[10]["usage"]["input_tokens"], 9);
        assert_eq!(back[10]["delta"]["stop_reason"], "tool_use");
        // one that breaks off does not look complete
        let mut c = ToMessages::default();
        c.event(&chat[0], &mut Vec::new());
        assert!(!c.end(&mut Vec::new()));
    }
}
