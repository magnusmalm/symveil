//! Gemini provider. Synthetic canaries only. The upstream is a local mock.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use bytes::Bytes;
use serde_json::{json, Value};
use symveil::audit::AuditLog;
use symveil::build_engine;
use symveil::config::RedactSection;
use symveil::proxy::AppState;
use symveil::vault::Vault;
use tokio::net::TcpListener;

const AWS: &str = "AKIAIOSFODNN7EXAMPLE";
const PEM: &str = "-----BEGIN PRIVATE KEY-----\nbm90LWEtcmVhbC1rZXk=\n-----END PRIVATE KEY-----";
const HOST: &str = "db1.internal";
const IP: &str = "10.1.2.3";
const TERM: &str = "zephyrmarkerqq";
const SIGNATURE: &str = "c2lnLmJ5dGVzL3NpZy8rPQ==";

fn canary() -> String {
    format!("key {AWS}\n{PEM}\nhost {HOST} addr {IP} term {TERM}")
}

fn canaries() -> [&'static str; 5] {
    [AWS, PEM, HOST, IP, TERM]
}

fn assert_canaries_absent(label: &str, body: &str) {
    for canary in canaries() {
        assert!(!body.contains(canary), "{label} forwarded a canary\n{body}");
    }
}

fn assert_canaries_present(label: &str, body: &str) {
    for canary in canaries() {
        assert!(body.contains(canary), "{label} dropped a canary\n{body}");
    }
}

fn joined_text(body: &str) -> String {
    let mut out = String::new();
    if body.contains("data:") {
        for line in body.lines() {
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data.is_empty() || data == "[DONE]" {
                continue;
            }
            if let Ok(value) = serde_json::from_str::<Value>(data) {
                out.push_str(&part_text(&value));
            }
        }
        return out;
    }
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        return part_text(&value);
    }
    body.to_string()
}

fn part_text(value: &Value) -> String {
    let mut out = String::new();
    let docs: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    for doc in docs {
        let root = doc.get("response").unwrap_or(doc);
        let Some(candidates) = root.get("candidates").and_then(Value::as_array) else {
            continue;
        };
        for candidate in candidates {
            let Some(parts) = candidate
                .pointer("/content/parts")
                .and_then(Value::as_array)
            else {
                continue;
            };
            for part in parts {
                if part.get("thought").and_then(Value::as_bool) == Some(true) {
                    continue;
                }
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    out.push_str(text);
                }
            }
        }
    }
    out
}

fn request_body() -> Value {
    json!({
        "systemInstruction": {"parts": [{"text": canary()}]},
        "contents": [
            {
                "role": "user",
                "parts": [
                    {"text": canary()},
                    {
                        "functionResponse": {
                            "name": "read_file",
                            "response": {"body": canary()}
                        }
                    }
                ]
            },
            {
                "role": "model",
                "parts": [{
                    "thought": true,
                    "text": "ordinary thought",
                    "thoughtSignature": SIGNATURE,
                    "functionCall": {
                        "name": "read_file",
                        "args": {"path": canary()}
                    }
                }]
            }
        ],
        "tools": [{
            "functionDeclarations": [{
                "name": "read_file",
                "description": canary(),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": canary()}
                    }
                }
            }]
        }],
        "generationConfig": {"stopSequences": [canary()], "temperature": 0}
    })
}

struct Recorded {
    path: String,
    query: String,
    body: Vec<u8>,
    goog_key: Option<String>,
    authorization: Option<String>,
}

#[derive(Clone)]
struct MockState {
    hits: Arc<Mutex<Vec<Recorded>>>,
    mode: &'static str,
}

async fn spawn_mock(mode: &'static str) -> (String, Arc<Mutex<Vec<Recorded>>>) {
    let hits = Arc::new(Mutex::new(Vec::new()));
    let state = MockState {
        hits: Arc::clone(&hits),
        mode,
    };
    let app = Router::new().fallback(any(mock_handler)).with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), hits)
}

async fn mock_handler(State(state): State<MockState>, req: Request<Body>) -> Response {
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let headers = req.headers().clone();
    let body = axum::body::to_bytes(req.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let text = String::from_utf8_lossy(&body).into_owned();
    let tokens = placeholders(&text);
    let placeholder = tokens
        .first()
        .cloned()
        .unwrap_or_else(|| "@@sv:0123abcd@@".to_string());
    state.hits.lock().unwrap().push(Recorded {
        path,
        query,
        body: body.to_vec(),
        goog_key: header_string(&headers, "x-goog-api-key"),
        authorization: header_string(&headers, "authorization"),
    });
    let (content_type, payload, chunked) = match state.mode {
        "sse" => ("text/event-stream", sse_split(&tokens).into_bytes(), true),
        "json-array" => (
            "application/json",
            json_array_split(&tokens).into_bytes(),
            false,
        ),
        _ => (
            "application/json",
            object_reply(&tokens, &placeholder).into_bytes(),
            false,
        ),
    };
    let builder = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", content_type);
    if chunked {
        let chunks = stream_chunks(payload, 5);
        builder.body(Body::from_stream(chunks)).unwrap()
    } else {
        builder.body(Body::from(payload)).unwrap()
    }
}

fn first_placeholder(body: &str) -> Option<String> {
    let start = body.find("@@sv:")?;
    let rest = &body[start + 5..];
    let hex = rest.find("@@")?;
    if hex != 8 && hex != 16 {
        return None;
    }
    Some(body[start..start + 5 + hex + 2].to_string())
}

fn placeholders(body: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = body;
    while let Some(token) = first_placeholder(rest) {
        let start = rest.find(&token).unwrap_or(0);
        if !found.contains(&token) {
            found.push(token.clone());
        }
        rest = &rest[start + token.len()..];
    }
    found
}

fn split_reply(tokens: &[String]) -> (String, String, String) {
    let token = tokens
        .first()
        .map(String::as_str)
        .unwrap_or("@@sv:0123abcd@@");
    let mid = token.len() / 2;
    let left = format!("pre {}", &token[..mid]);
    let mut right = token[mid..].to_string();
    if tokens.len() > 1 {
        right.push(' ');
        right.push_str(&tokens[1..].join(" "));
    }
    right.push_str(" post");
    (left, right, token.to_string())
}

fn sse_split(tokens: &[String]) -> String {
    let (left, right, token) = split_reply(tokens);
    let first = json!({
        "candidates": [{"content": {"parts": [{"text": left}]}}]
    });
    let second = json!({
        "candidates": [{
            "content": {"parts": [
                {"text": right},
                {"thought": true, "text": "ordinary thought", "thoughtSignature": token}
            ]},
            "finishReason": "STOP"
        }]
    });
    format!("data: {first}\n\ndata: {second}\n\n")
}

fn json_array_split(tokens: &[String]) -> String {
    let (left, right, token) = split_reply(tokens);
    json!([
        {"candidates": [{"content": {"parts": [{"text": left}]}}]},
        {"candidates": [{
            "content": {"parts": [
                {"text": right},
                {"thought": true, "text": "ordinary thought", "thoughtSignature": token}
            ]},
            "finishReason": "STOP"
        }]}
    ])
    .to_string()
}

fn object_reply(tokens: &[String], token: &str) -> String {
    json!({
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [
                    {"text": format!("back {}", tokens.join(" "))},
                    {"thought": true, "text": "ordinary thought", "thoughtSignature": token}
                ]
            },
            "finishReason": "STOP"
        }]
    })
    .to_string()
}

fn stream_chunks(
    data: Vec<u8>,
    size: usize,
) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> + Send {
    async_stream::stream! {
        let mut index = 0;
        while index < data.len() {
            let end = (index + size).min(data.len());
            yield Ok(Bytes::copy_from_slice(&data[index..end]));
            index = end;
        }
    }
}

fn header_string(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

fn engine() -> symveil::Engine {
    build_engine(
        Vault::ephemeral(),
        &RedactSection {
            keyword_terms: vec![TERM.to_string()],
            internal_domains: vec!["internal".into(), "corp".into(), "lan".into()],
            ..RedactSection::default()
        },
    )
    .unwrap()
}

async fn proxy_with(api: &str, code_assist: &str) -> (String, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "symveil-gemini-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut state = AppState::new(
        engine(),
        "http://127.0.0.1:9".into(),
        "http://127.0.0.1:9".into(),
        AuditLog::open(&dir.join("audit.jsonl")).unwrap(),
        30,
    )
    .unwrap();
    state.gemini_base = api.to_string();
    state.gemini_code_assist_base = code_assist.to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        symveil::proxy::serve(listener, state).await.unwrap();
    });
    let url = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    for _ in 0..50 {
        if client.get(format!("{url}/health")).send().await.is_ok() {
            return (url, dir);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("proxy did not start");
}

async fn post(proxy: &str, path: &str, body: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{proxy}{path}"))
        .header("content-type", "application/json")
        .header("x-goog-api-key", "synth-goog-key")
        .header("authorization", "Bearer synth-oauth")
        .body(body.to_string())
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn gemini_redacts_canaries_and_keeps_the_signature() {
    let (api, api_hits) = spawn_mock("json").await;
    let (assist, assist_hits) = spawn_mock("json").await;
    let (proxy, dir) = proxy_with(&api, &assist).await;
    let body = request_body().to_string();

    let direct = post(&proxy, "/v1beta/models/gemini-test:generateContent", &body).await;
    assert_eq!(direct.status(), 200);
    let text = direct.text().await.unwrap();
    assert_canaries_present("client", &joined_text(&text));
    let value: Value = serde_json::from_str(&text).unwrap();
    let signature = value["candidates"][0]["content"]["parts"][1]["thoughtSignature"]
        .as_str()
        .unwrap();
    assert!(signature.starts_with("@@sv:"), "{signature}");
    assert!(!signature.contains(AWS), "{signature}");
    assert_canaries_absent("client signature", signature);

    {
        let seen = api_hits.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].path, "/v1beta/models/gemini-test:generateContent");
        let forwarded = String::from_utf8_lossy(&seen[0].body);
        assert_canaries_absent("upstream", &forwarded);
        assert!(forwarded.contains(SIGNATURE), "{forwarded}");
        let parsed: Value = serde_json::from_str(&forwarded).unwrap();
        assert_eq!(
            parsed["contents"][1]["parts"][0]["thoughtSignature"].as_str(),
            Some(SIGNATURE)
        );
        assert_eq!(seen[0].goog_key.as_deref(), Some("synth-goog-key"));
        assert_eq!(seen[0].authorization.as_deref(), Some("Bearer synth-oauth"));
    }
    assert!(assist_hits.lock().unwrap().is_empty());

    let wrapped = json!({"model": "gemini-test", "project": "proj", "user_prompt_id": "p1", "request": request_body()});
    let assist_response = post(&proxy, "/v1internal:generateContent", &wrapped.to_string()).await;
    assert_eq!(assist_response.status(), 200);
    let assist_seen = assist_hits.lock().unwrap();
    assert_eq!(assist_seen.len(), 1);
    assert_eq!(assist_seen[0].path, "/v1internal:generateContent");
    assert_canaries_absent(
        "code assist",
        &String::from_utf8_lossy(&assist_seen[0].body),
    );
    drop(assist_seen);

    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(!audit.contains(AWS), "{audit}");
    assert!(!audit.contains("BEGIN PRIVATE KEY"), "{audit}");
    assert!(!audit.contains("synth-goog-key"), "{audit}");
    assert!(!audit.contains("synth-oauth"), "{audit}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gemini_sse_restores_a_placeholder_split_across_chunks() {
    let (api, hits) = spawn_mock("sse").await;
    let (proxy, dir) = proxy_with(&api, "http://127.0.0.1:9").await;
    let response = post(
        &proxy,
        "/v1beta/models/gemini-test:streamGenerateContent?alt=sse",
        &request_body().to_string(),
    )
    .await;
    assert_eq!(response.status(), 200);
    let text = response.text().await.unwrap();
    let joined = joined_text(&text);
    assert_canaries_present("sse client", &joined);
    assert!(
        joined.starts_with("pre "),
        "split placeholder was not joined\n{joined}"
    );
    let seen = hits.lock().unwrap();
    assert_eq!(seen[0].query, "alt=sse");
    let forwarded = String::from_utf8_lossy(&seen[0].body);
    assert_canaries_absent("sse upstream", &forwarded);
    assert!(forwarded.contains(SIGNATURE), "{forwarded}");
    let placeholder = first_placeholder(&forwarded).unwrap();
    assert!(
        text.contains(&placeholder),
        "signature was restored\n{text}"
    );
    assert!(joined.contains(" post"), "{joined}");
    drop(seen);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gemini_json_array_restores_across_elements() {
    let (api, hits) = spawn_mock("json-array").await;
    let (proxy, dir) = proxy_with(&api, "http://127.0.0.1:9").await;
    let response = post(
        &proxy,
        "/v1/models/gemini-test:streamGenerateContent",
        &request_body().to_string(),
    )
    .await;
    assert_eq!(response.status(), 200);
    let text = response.text().await.unwrap();
    let joined = joined_text(&text);
    assert_canaries_present("json array", &joined);
    let seen = hits.lock().unwrap();
    let forwarded = String::from_utf8_lossy(&seen[0].body);
    assert_canaries_absent("json array upstream", &forwarded);
    let placeholder = first_placeholder(&forwarded).unwrap();
    assert!(text.contains(&placeholder), "{text}");
    assert!(
        joined.starts_with("pre ") && joined.contains(" post"),
        "{joined}"
    );
    assert_eq!(seen[0].path, "/v1/models/gemini-test:streamGenerateContent");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gemini_refuses_an_unknown_field_and_does_not_forward_it() {
    let (api, hits) = spawn_mock("json").await;
    let (proxy, dir) = proxy_with(&api, "http://127.0.0.1:9").await;
    let mut body = request_body();
    body["clientNote"] = json!(canary());
    let response = post(
        &proxy,
        "/v1beta/models/gemini-test:generateContent",
        &body.to_string(),
    )
    .await;
    assert_eq!(response.status(), 400);
    let text = response.text().await.unwrap();
    assert!(text.contains("unrecognised"), "{text}");
    assert_canaries_absent("refusal", &text);
    assert!(hits.lock().unwrap().is_empty());

    let inline = json!({
        "contents": [{
            "role": "user",
            "parts": [{"inlineData": {"mimeType": "text/plain", "data": "bm90LWEgcGF5bG9hZA=="}}]
        }]
    });
    let refused = post(
        &proxy,
        "/v1beta/models/gemini-test:generateContent",
        &inline.to_string(),
    )
    .await;
    assert_eq!(refused.status(), 400);
    assert!(hits.lock().unwrap().is_empty());

    let thought = json!({
        "contents": [{
            "role": "model",
            "parts": [{
                "thought": true,
                "text": canary(),
                "thoughtSignature": SIGNATURE
            }]
        }]
    });
    let sealed = post(
        &proxy,
        "/v1beta/models/gemini-test:generateContent",
        &thought.to_string(),
    )
    .await;
    assert_eq!(sealed.status(), 400);
    assert!(hits.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn code_assist_bootstrap_forwards_identifiers_and_refuses_a_term() {
    let (assist, hits) = spawn_mock("json").await;
    let (proxy, dir) = proxy_with("http://127.0.0.1:9", &assist).await;
    let ok = json!({
        "metadata": {"ideType": "GEMINI_CLI", "platform": "LINUX"}
    });
    let response = post(&proxy, "/v1internal:loadCodeAssist", &ok.to_string()).await;
    assert_eq!(response.status(), 200);
    assert_eq!(hits.lock().unwrap().len(), 1);
    let bad = json!({
        "metadata": {"ideType": TERM}
    });
    let refused = post(&proxy, "/v1internal:loadCodeAssist", &bad.to_string()).await;
    assert_eq!(refused.status(), 400);
    assert_eq!(hits.lock().unwrap().len(), 1);
    let method = post(&proxy, "/v1internal:listExperiments", "{}").await;
    assert_eq!(method.status(), 400);
    assert_eq!(hits.lock().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
