//! Grok Build session-title and chat calls on the Responses API.
//!
//! xAI rejects an input item that has no `type` and no `role`: with no `type`
//! the item is a message, and a message requires `role`. These fixtures follow
//! the public grok client: a message has both fields, and a reasoning item or
//! a function call has `type` and no `role`. Learned terms for the words
//! `type` and `role` are installed so object-key redaction would rename those
//! fields. A byte-copying hop sits in front of the validator, the same role
//! the capture forwarder has. The validator answers 422 when an item is not
//! valid.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use serde_json::{json, Value};
use symveil::audit::AuditLog;
use symveil::build_engine;
use symveil::config::{NamesSection, RedactSection};
use symveil::proxy::AppState;
use symveil::vault::Vault;
use tokio::net::TcpListener;

#[derive(Clone)]
struct Record {
    bodies: Arc<Mutex<Vec<Vec<u8>>>>,
}

#[derive(Clone)]
struct Forward {
    bodies: Arc<Mutex<Vec<Vec<u8>>>>,
    upstream: String,
}

#[tokio::test]
async fn grok_responses_items_keep_type_and_role_through_the_proxy() {
    let validator = spawn_validator().await;
    let forwarder = spawn_forwarder(&validator.url).await;
    let dir = temp_dir();
    let engine = build_engine(
        Vault::ephemeral(),
        &RedactSection {
            internal_domains: Vec::new(),
            names: NamesSection {
                terms: vec!["type".into(), "role".into()],
                ..NamesSection::default()
            },
            ..RedactSection::default()
        },
    )
    .unwrap();
    let state = AppState::new(
        engine,
        forwarder.url.clone(),
        forwarder.url.clone(),
        AuditLog::open(&dir.join("audit.jsonl")).unwrap(),
        30,
    )
    .unwrap();
    let proxy = spawn_proxy(state).await;
    let client = reqwest::Client::new();

    for (label, body) in [("title", session_title_body()), ("chat", chat_body())] {
        let response = client
            .post(format!("{proxy}/v1/responses"))
            .header("content-type", "application/json")
            .header("authorization", "Bearer test-token")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert_eq!(status, 200, "{label}: {text}");
    }

    let copied = forwarder.bodies.lock().unwrap().clone();
    let checked = validator.bodies.lock().unwrap().clone();
    assert_eq!(copied.len(), 2);
    assert_eq!(copied, checked, "the forwarder changed a request body");
    for (label, original, forwarded) in [
        ("title", session_title_body(), &copied[0]),
        ("chat", chat_body(), &copied[1]),
    ] {
        let value: Value = serde_json::from_slice(forwarded).unwrap();
        let rendered = String::from_utf8_lossy(forwarded);
        assert!(
            !rendered.contains("AKIAIOSFODNN7EXAMPLE"),
            "{label}: {rendered}"
        );
        let error = validate_responses(&value);
        assert_eq!(error, None, "{label}: {error:?}\n{rendered}");
        assert_same_fields(&original, &value);
    }

    let bare = json!({"model": "grok-4.7", "input": [{"content": "hello only"}]});
    let response = client
        .post(format!("{proxy}/v1/responses"))
        .header("content-type", "application/json")
        .body(bare.to_string())
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(status, 422, "{text}");
    assert!(
        text.contains("missing field `role`"),
        "validator did not apply the xAI rule: {text}"
    );
    let bare_forwarded = &forwarder.bodies.lock().unwrap()[2];
    let bare_value: Value = serde_json::from_slice(bare_forwarded).unwrap();
    assert!(bare_value["input"][0].get("type").is_none());
    assert!(bare_value["input"][0].get("role").is_none());
    assert!(bare_value["input"][0].get("content").is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

fn session_title_body() -> Value {
    json!({
        "model": "grok-4.7",
        "store": false,
        "temperature": 1,
        "max_output_tokens": 100,
        "stream": true,
        "prompt_cache_key": "synthetic-conv",
        "stream_tool_calls": true,
        "input": [
            {
                "type": "message",
                "role": "system",
                "content": "Generate a short session title."
            },
            {
                "type": "message",
                "role": "user",
                "content": "<user_query>\nSummarize the widget.\n</user_query> key AKIAIOSFODNN7EXAMPLE"
            }
        ],
        "tools": [{
            "type": "function",
            "name": "session_title",
            "description": "Generate the session title",
            "parameters": {
                "type": "object",
                "required": ["session_title"],
                "properties": {
                    "session_title": {"type": "string", "description": "A short title"}
                },
                "additionalProperties": false
            }
        }],
        "tool_choice": {"type": "function", "name": "session_title"}
    })
}

fn chat_body() -> Value {
    json!({
        "model": "grok-4.7",
        "input": [
            {"type": "message", "role": "system", "content": "You are a coding agent."},
            {
                "type": "message",
                "role": "user",
                "phase": "final_answer",
                "content": [
                    {"type": "input_text", "text": "Look at the widget. key AKIAIOSFODNN7EXAMPLE"},
                    {"type": "input_text", "text": "second part"}
                ]
            },
            {
                "type": "reasoning",
                "id": "r_synthetic",
                "summary": [{"type": "summary_text", "text": "think"}],
                "content": [{"type": "reasoning_text", "text": "raw thought"}],
                "encrypted_content": "enc-synthetic"
            },
            {"type": "message", "role": "assistant", "content": "hi"},
            {
                "type": "function_call",
                "call_id": "call_synthetic",
                "name": "run_terminal_command",
                "arguments": "{\"cmd\":\"echo hi\"}"
            },
            {
                "type": "function_call_output",
                "call_id": "call_synthetic",
                "output": "hi"
            }
        ]
    })
}

fn validate_responses(body: &Value) -> Option<String> {
    let Some(input) = body.get("input") else {
        return Some("missing field `input`".to_string());
    };
    if input.is_string() {
        return None;
    }
    let Some(items) = input.as_array() else {
        return Some("input is not a string or array".to_string());
    };
    for (index, item) in items.iter().enumerate() {
        if let Some(error) = validate_item(index, item) {
            return Some(error);
        }
    }
    None
}

fn validate_item(index: usize, item: &Value) -> Option<String> {
    let Some(object) = item.as_object() else {
        return Some(format!("input[{index}]: invalid item"));
    };
    match object.get("type").and_then(Value::as_str) {
        None => {
            if object.get("role").and_then(Value::as_str).is_none() {
                return Some(format!(
                    "input[{index}]: invalid item (no `type`, so it must be a message): missing field `role`"
                ));
            }
            if !object.contains_key("content") {
                return Some(format!("input[{index}]: missing field `content`"));
            }
        }
        Some("message") => {
            if object.get("role").and_then(Value::as_str).is_none() {
                return Some(format!("input[{index}]: missing field `role`"));
            }
            if !object.contains_key("content") {
                return Some(format!("input[{index}]: missing field `content`"));
            }
        }
        Some("function_call") => {
            for field in ["call_id", "name", "arguments"] {
                if !object.contains_key(field) {
                    return Some(format!("input[{index}]: missing field `{field}`"));
                }
            }
        }
        Some("function_call_output") => {
            for field in ["call_id", "output"] {
                if !object.contains_key(field) {
                    return Some(format!("input[{index}]: missing field `{field}`"));
                }
            }
        }
        Some("reasoning") => {
            if !object.contains_key("id") {
                return Some(format!("input[{index}]: missing field `id`"));
            }
        }
        Some(other) => return Some(format!("input[{index}]: unknown type {other}")),
    }
    None
}

fn assert_same_fields(before: &Value, after: &Value) {
    match (before, after) {
        (Value::Object(left), Value::Object(right)) => {
            assert_eq!(left.len(), right.len(), "{left:?} vs {right:?}");
            for (key, child) in left {
                let found = right
                    .get(key)
                    .unwrap_or_else(|| panic!("missing field {key} in {right:?}"));
                assert_same_fields(child, found);
            }
        }
        (Value::Array(left), Value::Array(right)) => {
            assert_eq!(left.len(), right.len());
            for (left, right) in left.iter().zip(right.iter()) {
                assert_same_fields(left, right);
            }
        }
        (Value::String(left), Value::String(right)) => {
            if left.contains("AKIAIOSFODNN7EXAMPLE") {
                assert!(!right.contains("AKIA"), "{right}");
            } else {
                assert_eq!(left, right);
            }
        }
        _ => assert_eq!(before, after),
    }
}

struct Listening {
    url: String,
    bodies: Arc<Mutex<Vec<Vec<u8>>>>,
}

async fn spawn_validator() -> Listening {
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let state = Record {
        bodies: Arc::clone(&bodies),
    };
    let app = Router::new()
        .fallback(any(validate_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Listening {
        url: format!("http://{addr}"),
        bodies,
    }
}

async fn validate_handler(State(state): State<Record>, req: Request<Body>) -> Response {
    let bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .unwrap_or_default();
    state.bodies.lock().unwrap().push(bytes.to_vec());
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if let Some(error) = validate_responses(&parsed) {
        return Response::builder()
            .status(StatusCode::UNPROCESSABLE_ENTITY)
            .header("content-type", "text/plain")
            .body(Body::from(format!(
                "Failed to deserialize the JSON body into the target type: {error}"
            )))
            .unwrap();
    }
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap()
}

async fn spawn_forwarder(upstream: &str) -> Listening {
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let state = Forward {
        bodies: Arc::clone(&bodies),
        upstream: upstream.trim_end_matches('/').to_string(),
    };
    let app = Router::new()
        .fallback(any(forward_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Listening {
        url: format!("http://{addr}"),
        bodies,
    }
}

async fn forward_handler(State(state): State<Forward>, req: Request<Body>) -> Response {
    let path = req
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .unwrap_or_default();
    state.bodies.lock().unwrap().push(bytes.to_vec());
    let client = reqwest::Client::new();
    let response = client
        .post(format!("{}{path}", state.upstream))
        .header("content-type", "application/json")
        .body(bytes)
        .send()
        .await
        .unwrap();
    let status =
        StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let payload = response.bytes().await.unwrap_or_default();
    Response::builder()
        .status(status)
        .header("content-type", content_type)
        .body(Body::from(payload))
        .unwrap()
}

async fn spawn_proxy(state: AppState) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        symveil::proxy::serve(listener, state).await.unwrap();
    });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let url = format!("http://{addr}");
    for _ in 0..50 {
        if client.get(format!("{url}/health")).send().await.is_ok() {
            return url;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("proxy did not start");
}

fn temp_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "symveil-responses-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}
