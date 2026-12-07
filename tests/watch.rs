//! Local watch socket. Synthetic canaries only. The upstream is a local mock.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use serde_json::{json, Value};
use symveil::audit::AuditLog;
use symveil::build_engine;
use symveil::config::RedactSection;
use symveil::proxy::AppState;
use symveil::vault::Vault;
use symveil::watch::{self, Snap, WatchHub};
use tokio::net::TcpListener;

const AWS: &str = "AKIAIOSFODNN7EXAMPLE";
const PEM: &str = "-----BEGIN PRIVATE KEY-----\nbm90LWEtcmVhbC1rZXk=\n-----END PRIVATE KEY-----";
const HOST: &str = "db1.internal";
const IP: &str = "10.1.2.3";
const TERM: &str = "zephyrmarkerqq";

fn canaries() -> [&'static str; 5] {
    [AWS, PEM, HOST, IP, TERM]
}

fn canary_text() -> String {
    format!("key {AWS}\n{PEM}\nhost {HOST} addr {IP} term {TERM}")
}

fn assert_canaries_absent(label: &str, body: &str) {
    for canary in canaries() {
        assert!(!body.contains(canary), "{label} showed a canary\n{body}");
    }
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

fn temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "symveil-watch-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn spawn_mock() -> String {
    let app = Router::new().fallback(any(mock_handler)).with_state(());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn mock_handler(State(()): State<()>, req: Request<Body>) -> Response {
    let _ = axum::body::to_bytes(req.into_body(), 1024 * 1024).await;
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap()
}

async fn spawn_proxy(upstream: &str, hub: Option<Arc<WatchHub>>) -> String {
    let dir = temp_dir("audit");
    let mut state = AppState::new(
        engine(),
        upstream.to_string(),
        upstream.to_string(),
        AuditLog::open(&dir.join("audit.jsonl")).unwrap(),
        5,
    )
    .unwrap();
    state.gemini_base = upstream.to_string();
    state.gemini_code_assist_base = upstream.to_string();
    state.watch = hub;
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
            return url;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("proxy did not start");
}

fn read_frame(stream: &mut UnixStream) -> Value {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    assert!(len < 1024 * 1024, "frame {len}");
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).unwrap();
    serde_json::from_slice(&buf).unwrap()
}

async fn wait_attached(hub: &WatchHub) {
    let deadline = Instant::now() + Duration::from_secs(1);
    while !hub.stats().attached {
        if Instant::now() > deadline {
            panic!("watcher did not attach");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn watch_shows_placeholders_and_hides_canaries() {
    let dir = temp_dir("sock");
    let socket = dir.join("watch.sock");
    let hub = WatchHub::bind(&socket).await.unwrap();
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket mode {mode:04o}");

    let upstream = spawn_mock().await;
    let proxy = spawn_proxy(&upstream, Some(Arc::clone(&hub))).await;
    let mut watch = UnixStream::connect(&socket).unwrap();
    wait_attached(&hub).await;

    let payload = json!({
        "model": "claude-test",
        "max_tokens": 16,
        "messages": [{"role": "user", "content": canary_text()}]
    });
    let client = reqwest::Client::new();
    let response = client
        .post(format!("{proxy}/v1/messages"))
        .header("content-type", "application/json")
        .header("x-api-key", "sk-ant-synthetic")
        .body(payload.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    let hello = read_frame(&mut watch);
    assert_eq!(hello["kind"], "hello");
    assert_eq!(hello["body"], "");
    assert_canaries_absent("hello frame", &hello.to_string());
    let frame = read_frame(&mut watch);
    let text = frame.to_string();
    assert_eq!(frame["kind"], "proxied");
    assert_eq!(frame["provider"], "anthropic");
    assert_eq!(frame["path"], "/v1/messages");
    assert_eq!(frame["model"], "claude-test");
    assert!(frame["redactions"].as_u64().unwrap() >= 5, "{frame}");
    let body = frame["body"].as_str().unwrap();
    assert!(body.contains("@@sv:"), "{body}");
    assert_canaries_absent("watch frame", &text);
    let shown = watch::highlight(body);
    assert!(shown.contains("\u{1b}[43;30m@@sv:"), "{shown}");
    assert_canaries_absent("highlighted view", &shown);
    assert!(!text.contains("sk-ant-synthetic"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn watch_withholds_the_body_when_a_shape_is_refused() {
    let dir = temp_dir("refuse");
    let socket = dir.join("watch.sock");
    let hub = WatchHub::bind(&socket).await.unwrap();
    let upstream = spawn_mock().await;
    let proxy = spawn_proxy(&upstream, Some(Arc::clone(&hub))).await;
    let mut watch = UnixStream::connect(&socket).unwrap();
    wait_attached(&hub).await;

    let payload = json!({
        "contents": [{
            "role": "user",
            "parts": [{"text": "hi", "clientNote": canary_text()}]
        }]
    });
    let client = reqwest::Client::new();
    let response = client
        .post(format!("{proxy}/v1beta/models/gemini-test:generateContent"))
        .header("content-type", "application/json")
        .body(payload.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    let client_body = response.text().await.unwrap();
    assert_canaries_absent("refusal response", &client_body);

    let hello = read_frame(&mut watch);
    assert_eq!(hello["kind"], "hello");
    assert_eq!(hello["body"], "");
    assert_canaries_absent("hello frame", &hello.to_string());
    let frame = read_frame(&mut watch);
    assert_eq!(frame["kind"], "refused");
    assert_eq!(frame["body"], "");
    assert_eq!(frame["provider"], "gemini");
    assert_canaries_absent("refused frame", &frame.to_string());
    assert!(hub.stats().refused >= 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn proxying_does_not_wait_on_the_watcher() {
    let dir = temp_dir("idle");
    let hub = WatchHub::bind(&dir.join("watch.sock")).await.unwrap();
    let upstream = spawn_mock().await;
    let proxy = spawn_proxy(&upstream, Some(Arc::clone(&hub))).await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let body =
        r#"{"model":"claude-test","max_tokens":8,"messages":[{"role":"user","content":"hello"}]}"#;

    let started = Instant::now();
    for _ in 0..20 {
        let response = client
            .post(format!("{proxy}/v1/messages"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
    let idle = started.elapsed();
    assert!(
        idle < Duration::from_secs(2),
        "no watcher stalled: {idle:?}"
    );
    assert!(!hub.stats().attached);
    assert_eq!(hub.stats().dropped, 0);
    assert!(hub.stats().proxied >= 20);

    let _watch = UnixStream::connect(hub.path()).unwrap();
    wait_attached(&hub).await;
    let blob = vec![b'x'; 200_000];
    let flooded = Instant::now();
    for _ in 0..40 {
        hub.proxied(&Snap {
            provider: "anthropic",
            host: "127.0.0.1",
            path: "/v1/messages",
            model: "claude-test",
            redactions: 0,
            body: &blob,
        });
    }
    let flood = flooded.elapsed();
    assert!(
        flood < Duration::from_secs(2),
        "full queue stalled: {flood:?}"
    );
    assert!(
        hub.stats().dropped > 0,
        "queue did not drop: {:?}",
        hub.stats()
    );

    let started = Instant::now();
    for _ in 0..10 {
        let response = client
            .post(format!("{proxy}/v1/messages"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
    let behind = started.elapsed();
    assert!(
        behind < Duration::from_secs(2),
        "slow watcher stalled the proxy: {behind:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
