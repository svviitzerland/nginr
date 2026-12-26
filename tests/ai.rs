//! `ai`: the providers are played by small servers here.

use nginr::server::Server;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod common;
use common::{Start, free_port};

/// A provider that answers with what `f` makes of the head and the body.
struct Fake {
    port: u16,
    got: Arc<Mutex<Vec<(String, Value)>>>,
}

impl Fake {
    async fn new(f: impl Fn(&str, &Value) -> String + Send + Sync + 'static) -> Fake {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let got = Arc::new(Mutex::new(Vec::new()));
        let (f, all) = (Arc::new(f), got.clone());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let (f, all) = (f.clone(), all.clone());
                tokio::spawn(async move {
                    let (head, body) = read(&mut s).await;
                    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
                    let r = f(&head, &v);
                    all.lock().unwrap().push((head.to_ascii_lowercase(), v));
                    // `~` is a pause
                    for part in r.split('~') {
                        if s.write_all(part.as_bytes()).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                });
            }
        });
        Fake { port, got }
    }
    fn count(&self) -> usize {
        self.got.lock().unwrap().len()
    }
    fn last(&self) -> (String, Value) {
        self.got.lock().unwrap().last().unwrap().clone()
    }
}

async fn read(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut b = [0u8; 8192];
    loop {
        let text = String::from_utf8_lossy(&buf).into_owned();
        if let Some((head, _)) = text.split_once("\r\n\r\n") {
            let len: usize = head
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                .unwrap_or(0);
            if buf.len() >= head.len() + 4 + len {
                return (head.into(), buf[head.len() + 4..].to_vec());
            }
        }
        match s.read(&mut b).await {
            Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
            _ => return (text, vec![]),
        }
    }
}

fn whole(status: &str, more: &str, v: Value) -> String {
    let v = v.to_string();
    format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{more}\r\n{v}",
        v.len()
    )
}

fn stream(events: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{events}"
    )
}

fn chat(text: &str) -> Value {
    json!({
        "id": "c1", "object": "chat.completion", "created": 1, "model": "real",
        "choices": [{"index": 0, "finish_reason": "stop",
            "message": {"role": "assistant", "content": text}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    })
}

fn message(text: &str) -> Value {
    json!({
        "id": "m1", "type": "message", "role": "assistant", "model": "real",
        "content": [{"type": "text", "text": text}], "stop_reason": "end_turn",
        "stop_sequence": null, "usage": {"input_tokens": 10, "output_tokens": 5},
    })
}

struct Nginr {
    port: u16,
    _server: Arc<Server>,
}

fn config(port: u16, ai: &str) -> String {
    let dir = tempfile::tempdir().unwrap().keep();
    format!(
        "{{\n\tadmin off\n\tstorage {}\n}}\n:{port} {{\n\tai {{\n{ai}\n\t}}\n\trespond /hello hi\n}}\n",
        dir.display()
    )
}

async fn nginr(ai: &str) -> Nginr {
    nginr::init_crypto();
    let port = free_port();
    let src = config(port, ai);
    let rt = nginr::config::build::load_str(&src, "test").unwrap_or_else(|e| panic!("{e}\n{src}"));
    let s = Server::new(rt, None);
    s.start().await.unwrap();
    Nginr { port, _server: s }
}

fn refuses(ai: &str) -> String {
    nginr::init_crypto();
    match nginr::config::build::load_str(&config(1, ai), "test") {
        Ok(_) => panic!("this loads:\n{ai}"),
        Err(e) => e,
    }
}

impl Nginr {
    async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String, String) {
        let mut r = format!(
            "{method} {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in headers {
            r += &format!("{k}: {v}\r\n");
        }
        let r = r + "\r\n" + body;
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        s.write_all(r.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out))
            .await
            .expect("an answer in time")
            .unwrap();
        let out = String::from_utf8(out).unwrap();
        let (head, body) = out.split_once("\r\n\r\n").expect("a head");
        let body = match head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            true => unchunk(body),
            false => body.into(),
        };
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, head.to_ascii_lowercase(), body)
    }

    async fn ask(&self, path: &str, key: &str, body: Value) -> (u16, Value) {
        let k = format!("Bearer {key}");
        let (s, _, b) = self
            .send("POST", path, &[("Authorization", &k)], &body.to_string())
            .await;
        (s, serde_json::from_str(&b).unwrap_or(b.into()))
    }
}

fn unchunk(mut b: &str) -> String {
    let mut out = String::new();
    while let Some((n, rest)) = b.split_once("\r\n") {
        let n = usize::from_str_radix(n, 16).unwrap();
        out += &rest[..n];
        b = rest[n..].trim_start_matches("\r\n");
    }
    out
}

fn events(s: &str) -> Vec<Value> {
    s.lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .map(|d| serde_json::from_str(d).unwrap_or(d.into()))
        .collect()
}

const CHAT: &str = "/v1/chat/completions";
const MESSAGES: &str = "/v1/messages";

fn hello(model: &str) -> Value {
    json!({"model": model, "messages": [{"role": "user", "content": "hi"}]})
}

#[tokio::test(flavor = "multi_thread")]
async fn only_with_a_key_and_nothing_else_gets_through() {
    let up = Fake::new(|_, _| {
        whole(
            "200 OK",
            "set-cookie: a=b\r\nopenai-organization: secret-org\r\n",
            chat("yes"),
        )
    })
    .await;
    let (key, hash) = nginr::ai::keys::create().unwrap();
    let (other, other_hash) = nginr::ai::keys::create().unwrap();
    let n = nginr(&format!(
        "key web {hash}\nkey small {other_hash} {{\nmodels local\n}}\n\
         model smart up/big\nmodel local up/little\nmodel free-* up/*\n\
         provider up http://127.0.0.1:{} {{\nkey sk-provider\n}}",
        up.port
    ))
    .await;
    // no key, a wrong one, on each path
    for path in [
        CHAT,
        MESSAGES,
        "/v1/responses",
        "/v1/embeddings",
        "/v1/messages/count_tokens",
    ] {
        let (s, h, b) = n.send("POST", path, &[], &hello("smart").to_string()).await;
        assert_eq!(s, 401, "{path} {b}");
        assert!(
            h.contains("www-authenticate") && b.contains("\"error\""),
            "{h}"
        );
        assert_eq!(n.ask(path, "nginr-wrong", hello("smart")).await.0, 401);
    }
    assert_eq!(n.send("GET", "/v1/models", &[], "").await.0, 401);
    assert_eq!(up.count(), 0);

    let bearer = format!("Bearer {key}");
    let headers = [
        ("Authorization", bearer.as_str()),
        ("Cookie", "session=1"),
        ("X-Forwarded-For", "1.1.1.1"),
        ("OpenAI-Organization", "mine"),
        ("X-Secret", "2"),
    ];
    let body = r#"{"model":"smart","messages":[{"role":"user","content":"hi"}],"top_p":1.0}"#;
    let (s, h, b) = n.send("POST", CHAT, &headers, body).await;
    assert_eq!(s, 200, "{b}");
    assert!(b.contains("yes"));
    assert!(
        !h.contains("set-cookie") && !h.contains("secret-org"),
        "{h}"
    );
    assert!(h.contains("cache-control: no-store"), "{h}");
    let (head, got) = up.last();
    assert!(head.starts_with("post /v1/chat/completions "), "{head}");
    assert!(head.contains("authorization: bearer sk-provider"), "{head}");
    for no in [
        "cookie",
        "forwarded",
        "organization",
        "x-secret",
        &key.to_lowercase(),
    ] {
        assert!(!head.contains(no), "{no}: {head}");
    }
    assert_eq!(got["model"], "big");

    // the models of a key, and no difference between forbidden and missing
    let (s, v) = n.ask(CHAT, &other, hello("smart")).await;
    let missing = n.ask(CHAT, &other, hello("nothing")).await;
    assert_eq!((s, v), missing);
    assert_eq!(s, 404);
    assert_eq!(n.ask(CHAT, &other, hello("free-x")).await.0, 404);
    assert_eq!(n.ask(CHAT, &other, hello("local")).await.0, 200);
    let k = format!("Bearer {other}");
    let (_, _, b) = n
        .send("GET", "/v1/models", &[("authorization", &k)], "")
        .await;
    let v: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["data"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["data"][0]["id"], "local");
    let get = |p: &'static str| n.send("GET", p, &headers[..1], "");
    assert_eq!(get("/v1/models/smart").await.0, 200);
    assert_eq!(get("/v1/models/none").await.0, 404);

    // a star takes the name along
    assert_eq!(n.ask(CHAT, &key, hello("free-x")).await.0, 200);
    assert_eq!(up.last().1["model"], "x");

    let before = up.count();
    for bad in [
        r#"{"model":"smart","model":"local"}"#,
        r#"{"messages":[]}"#,
        r#"{"model":7}"#,
        "nonsense",
        r#"{"model":"smart","background":true}"#,
    ] {
        assert_eq!(
            n.send("POST", CHAT, &headers[..1], bad).await.0,
            400,
            "{bad}"
        );
    }
    let zipped = [headers[0], ("Content-Encoding", "gzip")];
    assert_eq!(n.send("POST", CHAT, &zipped, body).await.0, 415);
    assert_eq!(n.send("GET", CHAT, &headers[..1], "").await.0, 405);
    // what is not ours is the site's
    assert_eq!(n.send("GET", "/hello", &[], "").await.2, "hi");
    assert_eq!(
        n.send("POST", "/v1/files", &headers[..1], "{}").await.0,
        404
    );
    assert_eq!(up.count(), before);
}

/// Ollama speaks the language of Anthropic but can not count, and has no page for it.
#[tokio::test(flavor = "multi_thread")]
async fn counts_for_those_who_can_not() {
    let up = Fake::new(|_, _| {
        "HTTP/1.1 404 Not Found\r\ncontent-type: text/plain\r\ncontent-length: 18\r\nconnection: close\r\n\r\n404 page not found".into()
    })
    .await;
    let (key, hash) = nginr::ai::keys::create().unwrap();
    let n = nginr(&format!(
        "key web {hash}\nmodel own up/little\n\
         provider up http://127.0.0.1:{} {{\nformat openai anthropic\n}}",
        up.port
    ))
    .await;
    let (s, v) = n.ask("/v1/messages/count_tokens", &key, hello("own")).await;
    assert_eq!((s, up.count()), (200, 1), "{v}");
    assert!(v["input_tokens"].as_u64().unwrap() > 0, "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_next_one_takes_over() {
    let down = free_port();
    let busy = Fake::new(|_, _| {
        whole(
            "429 Too Many Requests",
            "retry-after: 60\r\n",
            json!({"error": {"message": "slow down"}}),
        )
    })
    .await;
    let locked = Fake::new(|_, _| {
        whole(
            "401 Unauthorized",
            "",
            json!({"error": {"message": "bad key sk-1234"}}),
        )
    })
    .await;
    // says yes first and fails then
    let late = Fake::new(|_, _| {
        stream("event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"x\"}}\n\n")
    })
    .await;
    let moved = Fake::new(|_, _| {
        "HTTP/1.1 307 Moved\r\nlocation: http://127.0.0.1:1/\r\ncontent-length: 0\r\n\r\n".into()
    })
    .await;
    let good = Fake::new(|_, b| match b["stream"] == true {
        true => stream("data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"good\"}}]}\n\ndata: [DONE]\n\n"),
        false => whole("200 OK", "", chat("good")),
    })
    .await;
    let picky = Fake::new(|_, _| {
        whole(
            "400 Bad Request",
            "",
            json!({"error": {"message": "too long", "code": "context_length_exceeded"}}),
        )
    })
    .await;
    let n = nginr(&format!(
        "public\n\
         provider down http://127.0.0.1:{down}\nprovider busy http://127.0.0.1:{}\n\
         provider locked http://127.0.0.1:{}\nprovider late http://127.0.0.1:{} {{\nformat anthropic\n}}\n\
         provider moved http://127.0.0.1:{}\nprovider good http://127.0.0.1:{}\nprovider picky http://127.0.0.1:{}\n\
         model all down/a busy/b locked/c moved/d good/e\nmodel stream late/a good/b\n\
         model picky picky/a good/b\nmodel busy busy/x\nmodel locked locked/x",
        busy.port, locked.port, late.port, moved.port, good.port, picky.port
    ))
    .await;
    let (s, v) = n.ask(CHAT, "", hello("all")).await;
    assert_eq!(
        (s, &v["choices"][0]["message"]["content"]),
        (200, &json!("good")),
        "{v}"
    );
    assert_eq!((busy.count(), locked.count(), moved.count()), (1, 1, 1));
    // those that failed are left alone now
    assert_eq!(n.ask(CHAT, "", hello("all")).await.0, 200);
    assert_eq!((busy.count(), locked.count(), moved.count()), (1, 1, 1));

    let mut r = hello("stream");
    r["stream"] = true.into();
    let (s, _, b) = n.send("POST", CHAT, &[], &r.to_string()).await;
    assert!(
        s == 200 && b.contains("good") && !b.contains("overloaded"),
        "{b}"
    );
    assert_eq!(late.count(), 1);

    // a mistake in the request is the client's to hear about
    let before = good.count();
    let (s, v) = n.ask(CHAT, "", hello("picky")).await;
    assert_eq!(
        (s, &v["error"]["code"]),
        (400, &json!("context_length_exceeded")),
        "{v}"
    );
    assert_eq!(v["error"]["message"], "too long");
    assert_eq!(good.count(), before);

    // nobody left: the reason, but nothing the provider said about our key
    let (s, h, _) = n.send("POST", CHAT, &[], &hello("busy").to_string()).await;
    assert!(s == 429 && h.contains("retry-after: 60"), "{h}");
    let (s, v) = n.ask(MESSAGES, "", hello("locked")).await;
    assert_eq!((s, &v["error"]["type"]), (502, &json!("api_error")));
    assert!(!v.to_string().contains("sk-1234"), "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn each_client_speaks_its_own_language() {
    let claude = Fake::new(|_, b| match b["stream"] == true {
        true => stream(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"model\":\"c\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n~\
             event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n\
             event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"from \"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,~\"delta\":{\"type\":\"text_delta\",\"text\":\"claude\"}}\n\n\
             event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":4}}\n\n\
             event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        ),
        false => whole("200 OK", "", message("from claude")),
    })
    .await;
    let gpt = Fake::new(|_, b| match b["stream"] == true {
        true => stream(
            "data: {\"id\":\"c\",\"model\":\"g\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"from \"},\"finish_reason\":null}]}\n\n~\
             data: {\"id\":\"c\",\"model\":\"g\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"gpt\"},\"finish_reason\":null}]}\n\n\
             data: {\"id\":\"c\",\"model\":\"g\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"id\":\"c\",\"model\":\"g\",\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n",
        ),
        false => whole("200 OK", "", chat("from gpt")),
    })
    .await;
    let cut = Fake::new(|_, _| {
        stream("data: {\"id\":\"c\",\"model\":\"g\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"half\"}}]}\n\n")
    })
    .await;
    let n = nginr(&format!(
        "public\nprovider claude http://127.0.0.1:{} {{\nkey k1\nformat anthropic\n}}\n\
         provider gpt http://127.0.0.1:{}/api/ {{\nkey k2\n}}\nprovider both http://127.0.0.1:{} {{\nformat openai anthropic\n}}\n\
         provider cut http://127.0.0.1:{}\n\
         model claude claude/c\nmodel gpt gpt/g\nmodel both both/b\nmodel cut cut/c",
        claude.port, gpt.port, claude.port, cut.port
    ))
    .await;
    let (s, v) = n.ask(CHAT, "", hello("claude")).await;
    assert_eq!(
        (s, &v["choices"][0]["message"]["content"]),
        (200, &json!("from claude")),
        "{v}"
    );
    let (head, b) = claude.last();
    assert!(
        head.starts_with("post /v1/messages ") && head.contains("x-api-key: k1"),
        "{head}"
    );
    assert!(head.contains("anthropic-version: 2023-06-01"), "{head}");
    assert_eq!((&b["max_tokens"], &b["model"]), (&json!(8192), &json!("c")));

    let mut r = hello("gpt");
    r["max_tokens"] = 50.into();
    let (s, v) = n.ask(MESSAGES, "", r.clone()).await;
    assert_eq!(
        (s, &v["content"][0]["text"]),
        (200, &json!("from gpt")),
        "{v}"
    );
    let (head, b) = gpt.last();
    assert!(
        head.starts_with("post /api/chat/completions ") && head.contains("bearer k2"),
        "{head}"
    );
    assert_eq!(b["max_tokens"], 50);

    // streams, in both directions
    r["stream"] = true.into();
    let (_, h, b) = n.send("POST", MESSAGES, &[], &r.to_string()).await;
    assert!(h.contains("content-type: text/event-stream"), "{h}");
    let ev = events(&b);
    let said: String = ev
        .iter()
        .filter_map(|e| e["delta"]["text"].as_str())
        .collect();
    assert_eq!(said, "from gpt");
    assert_eq!(ev.last().unwrap()["type"], "message_stop");
    assert_eq!(ev[ev.len() - 2]["usage"]["output_tokens"], 2);
    let mut r = hello("claude");
    r["stream"] = true.into();
    let (_, _, b) = n.send("POST", CHAT, &[], &r.to_string()).await;
    let ev = events(&b);
    let said: String = ev
        .iter()
        .filter_map(|e| e["choices"][0]["delta"]["content"].as_str())
        .collect();
    assert_eq!(
        (said.as_str(), ev.last().unwrap()),
        ("from claude", &json!("[DONE]"))
    );
    // nobody asked for the usage
    assert!(!b.contains("usage"), "{b}");

    // the same language is passed on as it is, but the usage is asked for and taken out
    let mut r = hello("gpt");
    r["stream"] = true.into();
    let (_, _, b) = n.send("POST", CHAT, &[], &r.to_string()).await;
    assert_eq!(gpt.last().1["stream_options"]["include_usage"], true);
    assert!(
        b.ends_with("data: [DONE]\n\n") && !b.contains("usage"),
        "{b}"
    );
    r["stream_options"] = json!({"include_usage": true});
    let (_, _, b) = n.send("POST", CHAT, &[], &r.to_string()).await;
    assert!(b.contains("\"prompt_tokens\":3"), "{b}");

    // one that speaks both gets what the client speaks
    n.ask(MESSAGES, "", hello("both")).await;
    assert!(claude.last().0.starts_with("post /v1/messages "));
    n.ask(CHAT, "", hello("both")).await;
    assert!(claude.last().0.starts_with("post /v1/chat/completions "));

    // half an answer does not look like a whole one
    let mut r = hello("cut");
    r["stream"] = true.into();
    let (_, _, b) = n.send("POST", MESSAGES, &[], &r.to_string()).await;
    assert!(
        b.contains("half") && b.contains("event: error") && !b.contains("message_stop"),
        "{b}"
    );

    // nobody to count, so it is a guess
    let (s, v) = n.ask("/v1/messages/count_tokens", "", hello("gpt")).await;
    assert!(s == 200 && v["input_tokens"].as_u64().unwrap() > 0, "{v}");
    assert_eq!(n.ask("/v1/embeddings", "", hello("claude")).await.0, 400);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_comes_as_it_is_made() {
    let up = Fake::new(|_, _| {
        stream("data: {\"choices\":[{\"delta\":{\"content\":\"one\"}}]}\n\n~~~~data: {\"choices\":[{\"delta\":{\"content\":\"two\"}}]}\n\ndata: [DONE]\n\n")
    })
    .await;
    let n = nginr(&format!(
        "public\nprovider up http://127.0.0.1:{}\nmodel m up/m",
        up.port
    ))
    .await;
    let mut s = TcpStream::connect(("127.0.0.1", n.port)).await.unwrap();
    let body = r#"{"model":"m","stream":true,"messages":[]}"#;
    let r = format!(
        "POST {CHAT} HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(r.as_bytes()).await.unwrap();
    let mut got = String::new();
    let mut b = [0u8; 4096];
    while !got.contains("one") {
        let k = s.read(&mut b).await.unwrap();
        got += &String::from_utf8_lossy(&b[..k]);
    }
    assert!(!got.contains("two"), "{got}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limit_holds() {
    let up = Fake::new(|_, b| match b["stream"] == true {
        true => stream("data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\n~~~~~~~~~~~~"),
        false => whole("200 OK", "", chat("yes")),
    })
    .await;
    let (key, hash) = nginr::ai::keys::create().unwrap();
    let (busy, busy_hash) = nginr::ai::keys::create().unwrap();
    // each answer takes 15
    let n = nginr(&format!(
        "key web {hash} 30/week\nkey busy {busy_hash} 1k/week\nprovider up http://127.0.0.1:{}\nmodel m up/m",
        up.port
    ))
    .await;
    assert_eq!(n.ask(CHAT, &key, hello("m")).await.0, 200);
    assert_eq!(n.ask(CHAT, &key, hello("m")).await.0, 200);
    let k = format!("Bearer {key}");
    let (s, h, b) = n
        .send(
            "POST",
            CHAT,
            &[("authorization", &k)],
            &hello("m").to_string(),
        )
        .await;
    assert!(
        s == 429 && h.contains("retry-after: ") && b.contains("limit"),
        "{h} {b}"
    );
    assert_eq!(up.count(), 2);

    // one that runs counts with what it may take
    let mut r = hello("m");
    r["max_tokens"] = 5000.into();
    r["stream"] = true.into();
    let text = r.to_string();
    let mut s = TcpStream::connect(("127.0.0.1", n.port)).await.unwrap();
    let head = format!(
        "POST {CHAT} HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer {busy}\r\nContent-Length: {}\r\n\r\n{text}",
        text.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut b = [0u8; 1024];
    assert!(s.read(&mut b).await.unwrap() > 0);
    assert_eq!(n.ask(CHAT, &busy, hello("m")).await.0, 429);
    // and gives it back when the client leaves
    drop(s);
    for _ in 0..50 {
        if n.ask(CHAT, &busy, hello("m")).await.0 == 200 {
            let m = nginr::metrics::render();
            let line =
                "nginr_ai_tokens_total{key=\"web\",model=\"m\",target=\"up/m\",kind=\"output\"} 10";
            assert!(m.contains(line), "{m}");
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("what was set aside never came back");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_takes_too_long_counts_too() {
    let up = Fake::new(|_, _| "~~~~~~~~~~~~~~".into()).await;
    let (key, hash) = nginr::ai::keys::create().unwrap();
    let n = nginr(&format!(
        "key web {hash} 10/week\ntimeout 300ms\nprovider up http://127.0.0.1:{}\nmodel m up/m",
        up.port
    ))
    .await;
    assert_eq!(n.ask(CHAT, &key, hello("m")).await.0, 504);
    assert_eq!(n.ask(CHAT, &key, hello("m")).await.0, 429);
}

#[test]
fn a_config_that_is_not_safe_does_not_load() {
    let (key, hash) = nginr::ai::keys::create().unwrap();
    let e = refuses(&format!("key web {key}\nmodel m ollama/x"));
    assert!(!e.contains(&key), "{e}");
    for bad in [
        format!("public\nkey web {hash}\nmodel m ollama/x"),
        "public\nmodel m ollama".into(),
        "public\nmodel m ollama/*".into(),
        "public\nmodel m ollama/x\nmodel m ollama/y".into(),
        "public\nprovider p ftp://a\nmodel m p/x".into(),
        "public\nprovider p http://u:p@a\nmodel m p/x".into(),
        "public\nprovider p http://a {\nkey \"\"\n}\nmodel m p/x".into(),
        "public\nprovider p http://a {\nkey_file /none\n}\nmodel m p/x".into(),
        "public\nprovider p\nmodel m p/x".into(),
        "public yes\nmodel m ollama/x".into(),
    ] {
        refuses(&bad);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_not_set_up_lets_nobody_in() {
    // no key: nobody, and not everybody
    let n = nginr("model m ollama/x").await;
    assert_eq!(n.ask(CHAT, "", hello("m")).await.0, 401);
    assert_eq!(n.ask(CHAT, "nginr-x", hello("m")).await.0, 401);
    // SAFETY: no other test of this file reads this variable.
    unsafe { std::env::remove_var("MISTRAL_API_KEY") };
    let n = nginr("public\nmodel a mistral/x\nmodel b nobody/x").await;
    for m in ["a", "b"] {
        let (s, v) = n.ask(CHAT, "", hello(m)).await;
        assert!(s == 502 && v.to_string().contains("not set up"), "{v}");
    }
}

/// A server of its own, and the commands that talk to it.
struct Real {
    dir: tempfile::TempDir,
    port: u16,
    admin: u16,
    child: std::process::Child,
}

impl Real {
    fn new(ai: &str) -> Real {
        let dir = tempfile::tempdir().unwrap();
        let (port, admin) = (free_port(), free_port());
        let src = format!(
            "{{\n\tadmin localhost:{admin}\n\tstorage {}\n}}\n:{port} {{\n\t{ai}\n}}\n",
            dir.path().join("data").display()
        );
        std::fs::write(dir.path().join("Nginrfile"), src).unwrap();
        let child = Real::start(dir.path());
        Real {
            dir,
            port,
            admin,
            child,
        }
    }
    fn start(dir: &std::path::Path) -> std::process::Child {
        common::nginr()
            .args(["run", "--config"])
            .arg(dir.join("Nginrfile"))
            .stdout(std::fs::File::create(dir.join("log")).unwrap())
            .start()
    }
    async fn up(&self) {
        for _ in 0..200 {
            let a = TcpStream::connect(("127.0.0.1", self.admin)).await.is_ok();
            if a && TcpStream::connect(("127.0.0.1", self.port)).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("it does not start");
    }
    fn stop(&mut self) {
        // SAFETY: a signal to a child that has not been waited for.
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        self.child.wait().unwrap();
    }
    /// `nginr ai …` with something typed in.
    async fn ai(&self, args: &[&str], input: &str) -> (bool, String) {
        use std::io::Write;
        let mut c = common::nginr();
        c.arg("ai").args(args);
        c.arg("--address").arg(format!("localhost:{}", self.admin));
        c.stdin(std::process::Stdio::piped());
        c.stdout(std::process::Stdio::piped());
        c.stderr(std::process::Stdio::piped());
        let input = input.to_string();
        tokio::task::spawn_blocking(move || {
            let mut p = c.start();
            let _ = writeln!(p.stdin.take().unwrap(), "{input}");
            let o = p.wait_with_output().unwrap();
            let all = [o.stdout, o.stderr].concat();
            (o.status.success(), String::from_utf8(all).unwrap())
        })
        .await
        .unwrap()
    }
    async fn ask(&self, key: &str, model: &str) -> (u16, Value) {
        let n = reqwest::Client::new();
        let r = n.post(format!("http://127.0.0.1:{}{CHAT}", self.port));
        let r = r.bearer_auth(key).body(hello(model).to_string());
        let r = r.send().await.unwrap();
        let s = r.status().as_u16();
        (s, serde_json::from_str(&r.text().await.unwrap()).unwrap())
    }
}

impl Drop for Real {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn key_in(out: &str) -> String {
    let k = out.split_whitespace().find(|w| w.starts_with("nginr-"));
    k.expect(out).to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn everything_by_command() {
    const SECRET: &str = "sk-right-0123456789-0123456789";
    // knows two models and one key
    let up = Fake::new(|h, b| {
        let h = h.to_ascii_lowercase();
        if !h.contains(&format!("bearer {SECRET}")) {
            return whole("401 Unauthorized", "", json!({"error": {"message": "no"}}));
        }
        match h.starts_with("get /v1/models ") {
            true => whole(
                "200 OK",
                "",
                json!({"data": [{"id": "big"}, {"id": "little"}]}),
            ),
            false => whole("200 OK", "", chat(b["model"].as_str().unwrap())),
        }
    })
    .await;
    let mut n = Real::new("ai");
    n.up().await;
    let url = format!("http://127.0.0.1:{}", up.port);

    let (ok, out) = n.ai(&["add", "nobody"], "").await;
    assert!(!ok && out.contains("does not know nobody"), "{out}");
    let (ok, out) = n.ai(&["add", "gpu", &url], "sk-wrong").await;
    assert!(!ok && out.contains("does not accept this key"), "{out}");
    assert!(!n.dir.path().join("data/saved.json").exists());
    let (ok, out) = n.ai(&["add", "gpu", &url], SECRET).await;
    assert!(
        ok && out.contains("2 models") && out.contains("gpu/big"),
        "{out}"
    );
    // one that is not there now is kept, and says so
    let gone = format!("http://127.0.0.1:{}", free_port());
    let (ok, out) = n.ai(&["add", "later", &gone], "").await;
    assert!(ok && out.contains("could not be checked"), "{out}");

    // still nobody gets in without a key
    assert_eq!(n.ask("", "gpu/big").await.0, 401);
    let (ok, out) = n.ai(&["key", "web", "--limit", "1k/week"], "").await;
    assert!(ok && out.contains("OPENAI_BASE_URL"), "{out}");
    let web = key_in(&out);
    let (ok, _) = n.ai(&["key", "web"], "").await;
    assert!(!ok, "a second one of that name");
    let (ok, _) = n.ai(&["key", "bad", "--limit", "x/day"], "").await;
    assert!(!ok);

    // no list of models needed
    let (s, v) = n.ask(&web, "gpu/big").await;
    assert_eq!(
        (s, &v["choices"][0]["message"]["content"]),
        (200, &json!("big")),
        "{v}"
    );
    // a name alone is not guessed at
    let (s, v) = n.ask(&web, "big").await;
    assert!(s == 404 && v.to_string().contains("gpu/big"), "{v}");
    assert_eq!(n.ask(&web, "gpu/").await.0, 404);

    let (ok, _) = n.ai(&["model", "smart", "later/x", "gpu/little"], "").await;
    assert!(ok);
    let (_, v) = n.ask(&web, "smart").await;
    assert_eq!(v["choices"][0]["message"]["content"], "little");
    let (ok, out) = n.ai(&["model", "bad", "none/x"], "").await;
    assert!(!ok && out.contains("no provider none"), "{out}");
    let (_, out) = n
        .ai(&["key", "small", "--models", "smart,gpu/little"], "")
        .await;
    let small = key_in(&out);
    assert_eq!(n.ask(&small, "smart").await.0, 200);
    assert_eq!(n.ask(&small, "gpu/little").await.0, 200);
    let (s, v) = n.ask(&small, "gpu/big").await;
    assert_eq!(s, 404);
    assert!(
        !n.ask(&small, "big").await.1.to_string().contains("gpu/big"),
        "{v}"
    );

    // all of it is there after a restart, and none of it can be read
    n.stop();
    n.child = Real::start(n.dir.path());
    n.up().await;
    assert_eq!(n.ask(&web, "gpu/big").await.0, 200);
    let (ok, out) = n.ai(&["list"], "").await;
    for has in [
        "gpu",
        "…6789",
        "2 models",
        "smart",
        "later/x, then gpu/little",
        "web",
        "of 1k/week",
    ] {
        assert!(ok && out.contains(has), "{has}: {out}");
    }
    let shown = reqwest::Client::new().get(format!("http://127.0.0.1:{}/ai", n.admin));
    let shown = shown
        .header("host", "localhost")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let file = std::fs::read_to_string(n.dir.path().join("data/saved.json")).unwrap();
    let log = std::fs::read_to_string(n.dir.path().join("log")).unwrap();
    for text in [&out, &shown, &file, &log] {
        for secret in [SECRET, &web, &small] {
            assert!(!text.contains(secret), "{text}");
        }
    }

    // and what is removed is gone at once
    assert!(n.ai(&["key", "web", "--remove"], "").await.0);
    assert_eq!(n.ask(&web, "smart").await.0, 401);
    assert!(n.ai(&["remove", "gpu"], "").await.0);
    assert!(!n.ai(&["remove", "gpu"], "").await.0);
    assert_eq!(n.ask(&small, "gpu/little").await.0, 404);
    assert_eq!(n.ask(&small, "smart").await.0, 502);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_was_used_survives_a_restart_and_keys_stay_hidden() {
    let up = Fake::new(|_, _| whole("200 OK", "", chat("yes"))).await;
    let (key, hash) = nginr::ai::keys::create().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (port, admin) = (free_port(), free_port());
    let file = dir.path().join("Nginrfile");
    // a directory that does not exist yet
    let data = dir.path().join("data");
    let src = format!(
        "{{\n\tadmin localhost:{admin}\n\tstorage {}\n}}\n:{port} {{\n\tai {{\n\t\tkey web {hash} 10/week\n\t\tmodel m up/m\n\t\tprovider up http://127.0.0.1:{} {{\n\t\t\tkey {{$AI_TEST_KEY}}\n\t\t}}\n\t}}\n}}\n",
        data.display(),
        up.port
    );
    std::fs::write(&file, src).unwrap();
    for (round, want) in [200, 429].into_iter().enumerate() {
        let mut p = common::nginr()
            .args(["run", "--config"])
            .arg(&file)
            .env("AI_TEST_KEY", "sk-hidden-one")
            .stdout(std::process::Stdio::null())
            .start();
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let b = hello("m").to_string();
        let r = format!(
            "POST {CHAT} HTTP/1.1\r\nHost: a\r\nConnection: close\r\nx-api-key: {key}\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        );
        s.write_all(r.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(
            out.starts_with(&format!("HTTP/1.1 {want}")),
            "{round}: {out}"
        );
        let mut s = TcpStream::connect(("localhost", admin)).await.unwrap();
        s.write_all(b"GET /config.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(
            out.contains("(hidden)") && !out.contains("sk-hidden-one"),
            "{out}"
        );
        // SAFETY: a signal to a child that has not been waited for.
        unsafe { libc::kill(p.id() as i32, libc::SIGTERM) };
        p.wait().unwrap();
    }
    assert!(up.last().0.contains("bearer sk-hidden-one"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_was_cut_does_not_look_whole() {
    let up = Fake::new(|_, v| match v["model"].as_str() {
        Some("cut") => stream("data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"half\"},\"finish_reason\":null}]}\n\n"),
        // no [DONE], but it says that it is over
        _ => stream("data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"all\"},\"finish_reason\":\"stop\"}]}\n\n"),
    })
    .await;
    let (key, hash) = nginr::ai::keys::create().unwrap();
    let n = nginr(&format!(
        "key web {hash}\nprovider up http://127.0.0.1:{}\nmodel cut up/cut\nmodel ok up/ok",
        up.port
    ))
    .await;
    let auth = format!("Bearer {key}");
    for (model, broken) in [("cut", true), ("ok", false)] {
        let mut v = hello(model);
        v["stream"] = json!(true);
        let head = [("authorization", auth.as_str())];
        let (status, _, body) = n.send("POST", CHAT, &head, &v.to_string()).await;
        assert_eq!(status, 200);
        assert_eq!(body.contains("\"error\""), broken, "{body}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_provider_that_says_it_is_alive_gets_time() {
    // about a second of comments, one every 150 ms
    let slow = Fake::new(|_, _| {
        let last = "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"late\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
        stream(&format!("{}{last}", ": alive\n\n~".repeat(7)))
    })
    .await;
    let (key, hash) = nginr::ai::keys::create().unwrap();
    let n = nginr(&format!(
        "key web {hash}\ntimeout 500ms\nprovider up http://127.0.0.1:{}\nmodel m up/m",
        slow.port
    ))
    .await;
    let mut v = hello("m");
    v["stream"] = json!(true);
    let auth = format!("Bearer {key}");
    let head = [("authorization", auth.as_str())];
    let (status, _, body) = n.send("POST", CHAT, &head, &v.to_string()).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("late"), "{body}");
    assert_eq!(slow.count(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn trouble_with_our_account_is_not_the_clients() {
    let sick = Fake::new(|_, v| match v["model"].as_str().unwrap_or("") {
        "in200" => whole(
            "200 OK",
            "",
            json!({"error": {"code": 502, "message": "no"}}),
        ),
        "key" => whole(
            "400 Bad Request",
            "",
            json!({"error": {"message": "API key not valid. sk-12"}}),
        ),
        "credit" => whole(
            "400 Bad Request",
            "",
            json!({"error": {"message": "Your credit balance is too low"}}),
        ),
        _ => whole(
            "400 Bad Request",
            "",
            json!({"error": {"message": "messages: too long, says my API key"}}),
        ),
    })
    .await;
    let well = Fake::new(|_, _| whole("200 OK", "", chat("fine"))).await;
    let (key, hash) = nginr::ai::keys::create().unwrap();
    let models = ["in200", "key", "credit", "theirs"];
    let lines: String = models
        .iter()
        .map(|m| format!("model {m} a/{m} b/x\n"))
        .collect();
    let n = nginr(&format!(
        "key web {hash}\nprovider a http://127.0.0.1:{}\nprovider b http://127.0.0.1:{}\n{lines}",
        sick.port, well.port
    ))
    .await;
    for m in models {
        let (status, v) = n.ask(CHAT, &key, hello(m)).await;
        let want = if m == "theirs" { 400 } else { 200 };
        assert_eq!(status, want, "{m} {v}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limit_that_running_requests_hold_is_soon_free() {
    let up = Fake::new(|_, _| format!("~~~~~~{}", whole("200 OK", "", chat("x")))).await;
    let (key, hash) = nginr::ai::keys::create().unwrap();
    let n = nginr(&format!(
        "key web {hash} 100/week\nprovider up http://127.0.0.1:{}\nmodel m up/m",
        up.port
    ))
    .await;
    let mut v = hello("m");
    v["max_tokens"] = json!(1000);
    let auth = format!("Bearer {key}");
    let head = [("authorization", auth.as_str())];
    let v = v.to_string();
    let second = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        n.send("POST", CHAT, &head, &v).await
    };
    let (first, second) = tokio::join!(n.send("POST", CHAT, &head, &v), second);
    assert_eq!((first.0, second.0), (200, 429));
    assert!(
        second.1.contains("retry-after: 5\r\n") || second.1.ends_with("retry-after: 5"),
        "{}",
        second.1
    );
}

/// Tools, pictures and the reasons for an end, for clients of one language and models of
/// the other.
#[tokio::test(flavor = "multi_thread")]
async fn tools_and_pictures_in_the_other_language() {
    let claude = Fake::new(|_, b| {
        if b["stream"] == true {
            return stream(
                "data: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"model\":\"c\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n\
                 data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"redacted_thinking\",\"data\":\"zz\"}}\n\n\
                 data: {\"type\":\"content_block_stop\",\"index\":0}\n\n\
                 data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"f\",\"input\":{}}}\n\n\
                 data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"a\\\":\"}}\n\n~\
                 data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"1}\"}}\n\n\
                 data: {\"type\":\"content_block_stop\",\"index\":1}\n\n\
                 data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":4}}\n\n\
                 data: {\"type\":\"message_stop\"}\n\n",
            );
        }
        let mut m = message("ok");
        // the test says which end it wants
        if let Some(why) = b["metadata"]["user_id"].as_str() {
            m["stop_reason"] = why.into();
        }
        m["content"] = json!([
            {"type": "thinking", "thinking": "hm", "signature": "s"},
            {"type": "text", "text": "ok"},
            {"type": "tool_use", "id": "t1", "name": "f", "input": {"a": 1}},
        ]);
        whole("200 OK", "", m)
    })
    .await;
    let gpt = Fake::new(|_, b| {
        let why = b["messages"][0]["content"].as_str().unwrap_or("tool_calls");
        let mut c = chat("ok");
        c["choices"][0]["finish_reason"] = why.into();
        if why == "tool_calls" {
            c["choices"][0]["message"]["tool_calls"] = json!([
                {"id": "t1", "type": "function", "function": {"name": "f", "arguments": "{\"a\":1}"}},
            ]);
        }
        whole("200 OK", "", c)
    })
    .await;
    let n = nginr(&format!(
        "public\nprovider claude http://127.0.0.1:{} {{\nkey k1\nformat anthropic\n}}\nprovider gpt http://127.0.0.1:{}\nmodel claude claude/c\nmodel gpt gpt/g",
        claude.port, gpt.port
    ))
    .await;
    let form = json!({"type": "object", "properties": {"a": {"type": "integer"}}});
    let mut r = json!({
        "model": "claude", "reasoning_effort": "minimal",
        "messages": [
            {"role": "developer", "content": "Be brief"},
            {"role": "user", "content": [
                {"type": "text", "text": "look"},
                {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
            ]},
            {"role": "assistant", "tool_calls": [
                {"id": "t0", "type": "function", "function": {"name": "f", "arguments": "{\"a\":0}"}}]},
            {"role": "tool", "tool_call_id": "t0", "content": "zero"},
        ],
        "tools": [{"type": "function", "function": {"name": "f", "parameters": form}}],
        "tool_choice": {"type": "function", "function": {"name": "f"}},
        "response_format": {"type": "json_schema", "json_schema": {"name": "x", "schema": form}},
    });
    let (s, v) = n.ask(CHAT, "", r.clone()).await;
    assert_eq!(s, 200, "{v}");
    let m = &v["choices"][0]["message"];
    assert_eq!(m["content"], "ok");
    assert_eq!(m["tool_calls"][0]["id"], "t1");
    assert_eq!(m["tool_calls"][0]["function"]["arguments"], "{\"a\":1}");
    let (_, b) = claude.last();
    assert_eq!(b["system"][0]["text"], "Be brief");
    let source = json!({"type": "base64", "media_type": "image/png", "data": "AAAA"});
    assert_eq!(b["messages"][0]["content"][1]["source"], source);
    assert_eq!(b["messages"][1]["content"][0]["input"], json!({"a": 0}));
    assert_eq!(b["messages"][2]["content"][0]["type"], "tool_result");
    assert_eq!(b["tools"][0]["input_schema"], form);
    assert_eq!(b["tool_choice"], json!({"type": "tool", "name": "f"}));
    assert_eq!(b["output_config"]["effort"], "low");
    assert_eq!(b["output_config"]["format"]["schema"], form);
    r["response_format"] = json!({"type": "json_object"});
    n.ask(CHAT, "", r.clone()).await;
    let system = claude.last().1["system"].to_string();
    assert!(system.contains("JSON"), "{system}");
    for (theirs, ours) in [
        ("tool_use", "tool_calls"),
        ("max_tokens", "length"),
        ("model_context_window_exceeded", "length"),
        ("schema_enforcement_failed", "length"),
        ("refusal", "content_filter"),
    ] {
        r["user"] = theirs.into();
        let (_, v) = n.ask(CHAT, "", r.clone()).await;
        assert_eq!(v["choices"][0]["finish_reason"], ours, "{theirs}: {v}");
    }
    r["stream"] = true.into();
    let (_, _, b) = n.send("POST", CHAT, &[], &r.to_string()).await;
    let ev = events(&b);
    let calls = || {
        ev.iter()
            .filter_map(|e| e["choices"][0]["delta"]["tool_calls"].get(0))
    };
    let args: String = calls()
        .filter_map(|c| c["function"]["arguments"].as_str())
        .collect();
    assert_eq!(
        (calls().next().unwrap()["id"].as_str(), &*args),
        (Some("t1"), "{\"a\":1}")
    );
    assert!(
        b.contains("\"finish_reason\":\"tool_calls\"") && !b.contains("zz"),
        "{b}"
    );

    // and the other way
    let r = json!({
        "model": "gpt", "max_tokens": 9,
        "messages": [
            {"role": "user", "content": [
                {"type": "image", "source": source},
                {"type": "text", "text": "look"},
            ]},
            {"role": "assistant", "content": [
                {"type": "redacted_thinking", "data": "zz"},
                {"type": "tool_use", "id": "t0", "name": "f", "input": {"a": 0}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t0", "content": "zero"}]},
        ],
        "tools": [{"name": "f", "input_schema": form}],
        "tool_choice": {"type": "tool", "name": "f"},
    });
    let (s, v) = n.ask(MESSAGES, "", r).await;
    assert_eq!((s, &v["stop_reason"]), (200, &json!("tool_use")), "{v}");
    let call = v["content"].as_array().unwrap().last().unwrap();
    assert_eq!(
        (&call["name"], &call["input"]),
        (&json!("f"), &json!({"a": 1}))
    );
    let (_, b) = gpt.last();
    let picture = &b["messages"][0]["content"][0]["image_url"]["url"];
    assert_eq!(picture, "data:image/png;base64,AAAA");
    assert_eq!(
        b["messages"][1]["tool_calls"][0]["function"]["arguments"],
        "{\"a\":0}"
    );
    assert_eq!(b["messages"][2]["role"], "tool");
    assert_eq!(b["tool_choice"]["function"]["name"], "f");
    assert!(!b.to_string().contains("zz"), "{b}");
    for (theirs, ours) in [
        ("stop", "end_turn"),
        ("length", "max_tokens"),
        ("function_call", "tool_use"),
        ("content_filter", "refusal"),
    ] {
        let r = json!({"model": "gpt", "max_tokens": 9, "messages": [{"role": "user", "content": theirs}]});
        let (_, v) = n.ask(MESSAGES, "", r).await;
        assert_eq!(v["stop_reason"], ours, "{theirs}: {v}");
    }
}
