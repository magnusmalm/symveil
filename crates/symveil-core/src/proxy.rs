use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use async_stream::stream;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use futures::StreamExt;
use tokio::net::TcpListener;

use crate::audit::AuditLog;
use crate::config::Action;
use crate::provider::{self, Provider, UpstreamBases};
use crate::redact::{self, Engine};
use crate::stream::SseRestorer;
use crate::watch::{self, Snap, WatchHub};

/// Cap for the on-wire request body and for a decoded request body.
/// A compressed body can be small on the wire and still be refused when the
/// decoded bytes would pass this size.
pub const MAX_BODY: usize = 32 * 1024 * 1024;

const HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
    "accept-encoding",
];

#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<Mutex<Engine>>,
    pub http: reqwest::Client,
    pub openai_base: String,
    pub anthropic_base: String,
    pub gemini_base: String,
    pub gemini_code_assist_base: String,
    pub audit: Arc<Mutex<AuditLog>>,
    /// Learned rules were not loaded. The high-redaction warning then uses
    /// the relative threshold and counts keyword, vault, and detector hits.
    pub learned_off: bool,
    /// Local post-redaction view. Absent unless the proxy bound a watch socket.
    pub watch: Option<Arc<WatchHub>>,
    /// Process id reported by `GET /health`. Zero until the binary sets it.
    pub pid: u32,
    /// Canonical `SYMVEIL_STATE` reported by `GET /health`. Empty when unset.
    pub state_dir: String,
    /// Per-launch client token. `None` in library tests, which do not bind a
    /// port for a launched client. The proxy process always sets this.
    pub launch_token: Option<String>,
}

impl AppState {
    pub fn new(
        engine: Engine,
        openai_base: String,
        anthropic_base: String,
        audit: AuditLog,
        timeout_secs: u64,
    ) -> Result<Self> {
        Ok(Self {
            engine: Arc::new(Mutex::new(engine)),
            http: build_client(timeout_secs)?,
            openai_base,
            anthropic_base,
            gemini_base: "https://generativelanguage.googleapis.com".to_string(),
            gemini_code_assist_base: "https://cloudcode-pa.googleapis.com".to_string(),
            audit: Arc::new(Mutex::new(audit)),
            learned_off: false,
            watch: None,
            pid: 0,
            state_dir: String::new(),
            launch_token: None,
        })
    }

    fn watch_proxied(
        &self,
        provider: Provider,
        host: &str,
        path: &str,
        redactions: usize,
        body: &[u8],
    ) {
        let Some(watch) = &self.watch else {
            return;
        };
        watch.proxied(&Snap {
            provider: provider.id(),
            host,
            path,
            model: &watch::model_from(path, body),
            redactions,
            body,
        });
    }

    fn watch_refused(&self, provider: &str, host: &str, path: &str, bytes: usize) {
        let Some(watch) = &self.watch else {
            return;
        };
        watch.refused(provider, host, path, bytes);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Health,
    OpenAi,
    Anthropic,
    Gemini,
    Unknown,
}

pub fn classify(path: &str) -> Route {
    provider::classify(path)
}

pub async fn serve(listener: TcpListener, state: AppState) -> Result<()> {
    let app = router(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("symveil proxy stopped")?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let term = signal(SignalKind::terminate());
        let mut term = match term {
            Ok(term) => term,
            Err(_) => {
                ctrl_c.await;
                return;
            }
        };
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    ctrl_c.await;
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .fallback(proxy_request)
        .with_state(state)
}

fn upstream_crypto_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // Hybrid first. Classical groups stay so a server that does not select
    // X25519MLKEM768 can still complete the handshake.
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    provider
}

/// rustls config for one root set, with the upstream groups, versions, and ALPN.
///
/// Callers choose the roots. The release path passes the Mozilla set.
/// Invalid certificates and hostnames are still rejected by the default
/// webpki verifier. This function does not install a custom verifier.
fn client_config_from_roots(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig> {
    if roots.is_empty() {
        anyhow::bail!("no TLS roots were loaded");
    }
    let mut config =
        rustls::ClientConfig::builder_with_provider(Arc::new(upstream_crypto_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .context("select TLS versions")?
            .with_root_certificates(roots)
            .with_no_client_auth();
    // A preconfigured config does not inherit reqwest's ALPN list. Without
    // these, the upstream connection stays on HTTP/1.1.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// rustls config for the upstream Anthropic and OpenAI connections.
///
/// Roots are the Mozilla set compiled into the binary.
fn upstream_tls_config() -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if roots.is_empty() {
        anyhow::bail!("Mozilla webpki roots were not loaded");
    }
    client_config_from_roots(roots)
}

fn client_from_tls_config(
    timeout_secs: u64,
    config: rustls::ClientConfig,
) -> Result<reqwest::Client> {
    // gzip/brotli/zstd features stay off. A compressed upstream body has to
    // remain compressed so the Content-Encoding check below can refuse it.
    let mut builder = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(15))
        .tls_backend_preconfigured(config);
    if timeout_secs > 0 {
        builder = builder.timeout(std::time::Duration::from_secs(timeout_secs));
    }
    builder.build().context("build HTTP client")
}

pub fn build_client(timeout_secs: u64) -> Result<reqwest::Client> {
    client_from_tls_config(timeout_secs, upstream_tls_config()?)
}

/// Same builder as [`build_client`], trusting only `root`.
///
/// `cfg(test)` keeps this out of the release binary. There is no runtime
/// switch that can point the shipping client at a different root.
#[cfg(test)]
fn build_client_trusting_only(
    timeout_secs: u64,
    root: rustls::pki_types::CertificateDer<'static>,
) -> Result<reqwest::Client> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).context("test root is not a trust anchor")?;
    client_from_tls_config(timeout_secs, client_config_from_roots(roots)?)
}

async fn health(State(state): State<AppState>) -> Response {
    health_json(&state)
}

/// Header the launch scripts set. Never forwarded and never logged.
pub const LAUNCH_HEADER: &str = "x-symveil-launch";

const LAUNCH_REFUSAL: &str = "symveil refused this request: the launch token is missing or does not match this proxy. A client from another launch is not served.";

/// Write `$SYMVEIL_STATE/launch.token` mode 0600 and return the token.
/// The caller must not print the return value.
pub fn write_launch_token(dir: &std::path::Path) -> Result<String> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let token = generate_launch_token();
    let path = dir.join("launch.token");
    crate::perms::write_atomic_private(&path, format!("{token}\n").as_bytes())?;
    Ok(token)
}

/// A fresh token. Callers that have a state directory use [`write_launch_token`]
/// so the launch scripts can read it. Do not print the result.
pub fn mint_launch_token() -> String {
    generate_launch_token()
}

fn generate_launch_token() -> String {
    use aes_gcm::aead::rand_core::RngCore;
    let mut raw = [0u8; 32];
    aes_gcm::aead::OsRng.fill_bytes(&mut raw);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in raw {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// `Ok` is the path with a `/t/<token>` prefix removed. The token itself is
/// not in the returned strings.
fn admit_launch(
    state: &AppState,
    path_and_query: &str,
    headers: &HeaderMap,
) -> std::result::Result<(String, String), Box<Response>> {
    let Some(expected) = &state.launch_token else {
        let path = path_and_query
            .split_once('?')
            .map(|(path, _)| path)
            .unwrap_or(path_and_query)
            .to_string();
        return Ok((path_and_query.to_string(), path));
    };
    let (stripped, path_token) = strip_launch_prefix(path_and_query);
    let header_token = headers
        .get(LAUNCH_HEADER)
        .map(|value| value.to_str().unwrap_or("").trim().to_string());
    if !launch_presented(expected, header_token.as_deref(), path_token.as_deref()) {
        tracing::warn!("refused a request whose launch token is missing or wrong");
        state.watch_refused("none", "", "launch-token", 0);
        return Err(Box::new(error_response(
            StatusCode::FORBIDDEN,
            LAUNCH_REFUSAL,
        )));
    }
    let path = stripped
        .split_once('?')
        .map(|(path, _)| path)
        .unwrap_or(stripped.as_str())
        .to_string();
    Ok((stripped, path))
}

fn strip_launch_prefix(path_and_query: &str) -> (String, Option<String>) {
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    };
    let Some(rest) = path.strip_prefix("/t/") else {
        return (path_and_query.to_string(), None);
    };
    let Some((token, tail)) = rest.split_once('/') else {
        return (path_and_query.to_string(), Some(rest.to_string()));
    };
    let stripped_path = format!("/{tail}");
    let stripped = match query {
        Some(query) => format!("{stripped_path}?{query}"),
        None => stripped_path,
    };
    (stripped, Some(token.to_string()))
}

fn launch_presented(expected: &str, header: Option<&str>, path: Option<&str>) -> bool {
    match (header, path) {
        (None, None) => false,
        (Some(header), None) => tokens_match(expected, header),
        (None, Some(path)) => tokens_match(expected, path),
        (Some(header), Some(path)) => {
            tokens_match(expected, header) && tokens_match(expected, path)
        }
    }
}

fn tokens_match(expected: &str, got: &str) -> bool {
    let expected = expected.as_bytes();
    let got = got.as_bytes();
    if expected.len() != got.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in expected.iter().zip(got.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

fn health_json(state: &AppState) -> Response {
    let state_dir = serde_json::to_string(&state.state_dir).unwrap_or_else(|_| "\"\"".to_string());
    json_response(
        StatusCode::OK,
        &format!(
            r#"{{"status":"ok","pid":{},"state":{state_dir}}}"#,
            state.pid
        ),
    )
}

async fn proxy_request(State(state): State<AppState>, req: Request<Body>) -> Response {
    let method = req.method().clone();
    let raw_path_and_query = req
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let raw_path = req.uri().path().to_string();
    let headers = req.headers().clone();
    if raw_path == "/health" {
        return health_json(&state);
    }
    let (path_and_query, path) = match admit_launch(&state, &raw_path_and_query, &headers) {
        Ok(parts) => parts,
        Err(response) => return *response,
    };

    let (provider, route) = match provider::resolve(&path) {
        Some(provider) => (provider, provider.route()),
        None if path == "/health" => return health_json(&state),
        None => {
            state.watch_refused("none", "", &path, 0);
            return error_response(StatusCode::NOT_FOUND, "symveil proxies /v1/* only");
        }
    };
    let base = provider
        .upstream(
            &path,
            &UpstreamBases {
                openai: &state.openai_base,
                anthropic: &state.anthropic_base,
                gemini: &state.gemini_base,
                gemini_code_assist: &state.gemini_code_assist_base,
            },
        )
        .to_string();
    let host = watch::origin_host(&base);

    let body = match axum::body::to_bytes(req.into_body(), MAX_BODY).await {
        Ok(body) => body,
        Err(err) => {
            let message = err.to_string();
            let status = if message.to_ascii_lowercase().contains("length") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            state.watch_refused(provider.id(), &host, &path, 0);
            return error_response(status, &format!("read request body: {message}"));
        }
    };
    // Decode first. Redaction runs on the plaintext, and a failure here
    // returns before the upstream client is used.
    let prepared = match crate::encoding::prepare_request(&headers, &body[..], MAX_BODY) {
        Ok(prepared) => prepared,
        Err(reject) => {
            state.watch_refused(provider.id(), &host, &path, body.len());
            return refuse_request(&state, &path, &reject);
        }
    };
    let request_encoding = prepared.coding;
    let decoded = prepared.body;
    let wants_stream = request_wants_stream(&decoded) || provider.expects_stream(&path);

    let (redacted, hits, map, binaries, vault_entries) = {
        let mut engine = state.engine.lock().unwrap_or_else(|err| err.into_inner());
        let redacted = match provider.redact(&mut engine, &decoded, &path) {
            Ok(pair) => pair,
            Err(err) => {
                let message = err.to_string();
                state.watch_refused(provider.id(), &host, &path, decoded.len());
                if let Some(rest) = message.strip_prefix("refused: ") {
                    tracing::warn!(path = %path, "{rest}");
                    return block_response(route, rest);
                }
                return error_response(StatusCode::BAD_REQUEST, &format!("redact: {message}"));
            }
        };
        if let Err(err) = engine.save_if_dirty() {
            tracing::warn!("vault save failed: {err}");
        }
        let map = engine.restore_map();
        let binaries = engine.take_binary_notes();
        let vault_entries = engine.vault_entries();
        (redacted.0, redacted.1, map, binaries, vault_entries)
    };

    if let Ok(mut audit) = state.audit.lock() {
        if let Err(err) = audit.record_request(&path, &hits, &binaries) {
            tracing::warn!("audit log: {err}");
        }
    }

    if !binaries.is_empty() {
        let bytes: usize = binaries.iter().map(|note| note.bytes).sum();
        tracing::warn!(
            path = %path,
            count = binaries.len(),
            bytes,
            "withheld binary content"
        );
    }

    if redact::contains_block(&hits) {
        let message = redact::block_message(&hits);
        tracing::warn!(path = %path, message = %message, "blocked request");
        state.watch_refused(provider.id(), &host, &path, decoded.len());
        return block_response(route, &message);
    }

    for hit in hits.iter().filter(|hit| hit.action == Action::Warn) {
        tracing::warn!(
            path = %path,
            rule = hit.rule.as_deref().unwrap_or(""),
            category = %hit.category,
            len = hit.original.len(),
            "forwarded a match unchanged"
        );
    }
    let redaction_count = redact::redact_count(&hits);
    let tokens = estimate_tokens(&decoded);
    if redaction_is_excessive(redaction_count, tokens, state.learned_off) {
        tracing::warn!(
            path = %path,
            redactions = redaction_count,
            tokens,
            "{}",
            redaction_notice(state.learned_off, vault_entries, &hits)
        );
    }
    // api.x.ai rejects include values the subscription host accepts. The
    // rewrite is structural and runs only for that host, after redaction.
    let redacted = provider.rewrite(&base, &path, redacted);

    let url = join_url(&base, &path_and_query);
    let upstream_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(method) => method,
        Err(_) => {
            state.watch_refused(provider.id(), &host, &path, redacted.len());
            return error_response(StatusCode::BAD_REQUEST, "unsupported method");
        }
    };
    state.watch_proxied(provider, &host, &path, redaction_count, &redacted);
    let upstream_headers = forward_headers(&headers);

    let upstream = match state
        .http
        .request(upstream_method, &url)
        .headers(upstream_headers)
        .body(redacted)
        .send()
        .await
    {
        Ok(response) => response,
        Err(err) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream request failed: {err}"),
            );
        }
    };

    if let Some(label) = crate::encoding::compressed_response(upstream.headers()) {
        tracing::warn!(
            path = %path,
            encoding = %label,
            "upstream sent a compressed body"
        );
        return refuse_response(&state, &path, &label);
    }

    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_ascii_lowercase());
    let streaming = should_stream(content_type.as_deref(), wants_stream);
    let json_escape = should_json_escape(content_type.as_deref());
    tracing::info!(
        method = %method,
        path = %path,
        redactions = redaction_count,
        binaries = binaries.len(),
        streaming,
        status = status.as_u16(),
        request_encoding = request_encoding,
        "proxied"
    );

    let mut builder = Response::builder().status(status);
    for (name, value) in upstream.headers().iter() {
        if is_hop(name.as_str()) || name.as_str().eq_ignore_ascii_case("x-symveil-redactions") {
            continue;
        }
        if let Ok(header_name) = HeaderName::from_bytes(name.as_str().as_bytes()) {
            if let Ok(header_value) = HeaderValue::from_bytes(value.as_bytes()) {
                builder = builder.header(header_name, header_value);
            }
        }
    }
    if let Ok(count) = HeaderValue::from_str(&redaction_count.to_string()) {
        builder = builder.header("x-symveil-redactions", count);
    }

    if streaming {
        let body = stream_body(
            upstream.bytes_stream(),
            map,
            json_escape,
            Arc::clone(&state.audit),
            path,
        );
        return builder.body(body).unwrap_or_else(|_| {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "build stream response")
        });
    }

    let bytes = match upstream.bytes().await {
        Ok(bytes) => bytes,
        Err(err) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("read upstream body: {err}"),
            );
        }
    };
    let (restored, count, unknown) = if route == Route::Gemini {
        crate::stream::restore_gemini_body(&bytes, &map, json_escape)
    } else {
        crate::stream::restore_response_body(&bytes, &map, json_escape)
    };
    log_unknown_placeholders(&path, unknown);
    if count > 0 {
        if let Ok(mut audit) = state.audit.lock() {
            if let Err(err) = audit.record_response(&path, count) {
                tracing::warn!("audit log: {err}");
            }
        }
    }
    builder
        .body(Body::from(restored))
        .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "build response"))
}

/// Whitespace-separated alphanumeric runs. Used only as the denominator for
/// the high-redaction warning. The body is not logged.
fn estimate_tokens(body: &[u8]) -> usize {
    let mut tokens = 0;
    let mut in_token = false;
    for &byte in body {
        let word = byte.is_ascii_alphanumeric();
        if word && !in_token {
            tokens += 1;
            in_token = true;
        } else if !word {
            in_token = false;
        }
    }
    tokens
}

/// More than 500 redactions, or more than 5% of the token estimate once the
/// body is large enough that one secret is not the whole request.
///
/// With learned rules off, only the 5% test applies. A keyword list on a
/// long request can pass 500 replacements and still be a small share of the
/// tokens.
fn redaction_is_excessive(redactions: usize, tokens: usize, learned_off: bool) -> bool {
    let relative = tokens >= 40 && redactions.saturating_mul(20) > tokens;
    if learned_off {
        relative
    } else {
        redactions > 500 || relative
    }
}

/// Count-only text for the high-redaction warning. Matched text is not included.
fn redaction_notice(
    learned_off: bool,
    vault_entries: usize,
    hits: &[crate::redact::Hit],
) -> String {
    if !learned_off {
        return "many redactions in one request; learned symbols or hosts may be ordinary words. symveil check prints common_words and does not print the words"
            .to_string();
    }
    let mut keywords = 0usize;
    let mut detectors = 0usize;
    for hit in hits {
        if hit.action != Action::Redact {
            continue;
        }
        if hit.rule.as_deref() == Some("keyword") {
            keywords += 1;
        } else {
            detectors += 1;
        }
    }
    format!(
        "many redactions in one request; learned off. keywords={keywords} vault={vault_entries} detectors={detectors}. symveil check prints counts and does not print the terms"
    )
}

fn stream_body(
    upstream: impl futures::Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
    map: std::collections::HashMap<String, String>,
    json_escape: bool,
    audit: Arc<Mutex<AuditLog>>,
    path: String,
) -> Body {
    let body = stream! {
        let mut restorer = SseRestorer::new(map, json_escape);
        tokio::pin!(upstream);
        while let Some(item) = upstream.next().await {
            match item {
                Ok(chunk) => {
                    let out = restorer.push(&chunk);
                    if !out.is_empty() {
                        yield Ok::<Bytes, std::io::Error>(Bytes::from(out));
                    }
                }
                Err(err) => {
                    let tail = restorer.finish();
                    if !tail.is_empty() {
                        yield Ok(Bytes::from(tail));
                    }
                    log_unknown_placeholders(&path, restorer.unknown());
                    log_restored(&audit, &path, restorer.restored());
                    yield Err(std::io::Error::other(err));
                    return;
                }
            }
        }
        let tail = restorer.finish();
        if !tail.is_empty() {
            yield Ok(Bytes::from(tail));
        }
        log_unknown_placeholders(&path, restorer.unknown());
        log_restored(&audit, &path, restorer.restored());
    };
    Body::from_stream(body)
}

fn log_unknown_placeholders(path: &str, unknown: usize) {
    if unknown == 0 {
        return;
    }
    tracing::warn!(
        path = %path,
        unknown_placeholders = unknown,
        "response placeholders were not restored"
    );
}

fn log_restored(audit: &Mutex<AuditLog>, path: &str, restored: usize) {
    if restored == 0 {
        return;
    }
    match audit.lock() {
        Ok(mut log) => {
            if let Err(err) = log.record_response(path, restored) {
                tracing::warn!("audit log: {err}");
            }
        }
        Err(err) => {
            if let Err(write_err) = err.into_inner().record_response(path, restored) {
                tracing::warn!("audit log: {write_err}");
            }
        }
    }
}

fn request_wants_stream(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    value
        .get("stream")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn should_stream(content_type: Option<&str>, wants_stream: bool) -> bool {
    if let Some(content_type) = content_type {
        if content_type.contains("text/event-stream") {
            return true;
        }
        if content_type.contains("json") {
            return false;
        }
    }
    wants_stream
}

fn should_json_escape(content_type: Option<&str>) -> bool {
    match content_type {
        None => true,
        Some(content_type) => {
            content_type.contains("json") || content_type.contains("event-stream")
        }
    }
}

fn join_url(base: &str, path_and_query: &str) -> String {
    format!("{}{path_and_query}", base.trim_end_matches('/'))
}

/// Grok Build's subscription backend (`cli-chat-proxy.grok.com`) accepts
/// `include: ["reasoning.encrypted_content"]`. A live `POST /v1/responses` to
/// `api.x.ai` returned 400 `Argument not supported: "reasoning.encrypted_content"
/// in "include" field`. `output.encrypted_content` is the same error shape.
/// Those two entries are removed only when the configured upstream host is
/// `api.x.ai`. Other hosts, including the subscription proxy, keep `include`.
/// Input items, including a reasoning item's `encrypted_content`, are not rewritten.
pub(crate) fn forward_body(base: &str, path: &str, body: Vec<u8>) -> Vec<u8> {
    if path == "/v1/responses" && responses_upstream_is_xai_api(base) {
        normalize_xai_responses_body(body)
    } else {
        body
    }
}

fn responses_upstream_is_xai_api(base: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(base) else {
        return false;
    };
    url.host_str()
        .is_some_and(|host| host.eq_ignore_ascii_case("api.x.ai"))
}

fn xai_drops_include(value: &str) -> bool {
    value == "reasoning.encrypted_content" || value == "output.encrypted_content"
}

fn normalize_xai_responses_body(body: Vec<u8>) -> Vec<u8> {
    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return body;
    };
    let drop_include = {
        let Some(items) = value
            .get_mut("include")
            .and_then(|item| item.as_array_mut())
        else {
            return body;
        };
        let before = items.len();
        items.retain(|item| !item.as_str().is_some_and(xai_drops_include));
        if items.len() == before {
            return body;
        }
        items.is_empty()
    };
    if drop_include {
        if let Some(obj) = value.as_object_mut() {
            obj.remove("include");
        }
    }
    serde_json::to_vec(&value).unwrap_or(body)
}

fn is_hop(name: &str) -> bool {
    HOP.iter().any(|hop| hop.eq_ignore_ascii_case(name))
}

fn forward_headers(headers: &HeaderMap) -> reqwest::header::HeaderMap {
    let mut out = reqwest::header::HeaderMap::new();
    for (name, value) in headers.iter() {
        // Content-Encoding described the client body. The buffer we send is
        // the redacted plaintext, and reqwest sets Content-Length from it.
        // Authorization, Cookie, x-api-key, x-grok-*, anthropic-beta, and
        // anthropic-version are copied as opaque bytes. Their values are not
        // logged, stored, or printed. A claude.ai login puts the OAuth bearer
        // in Authorization and an OAuth capability in anthropic-beta.
        if is_hop(name.as_str())
            || name.as_str().eq_ignore_ascii_case("content-encoding")
            || name.as_str().eq_ignore_ascii_case(LAUNCH_HEADER)
        {
            continue;
        }
        let Ok(name) = reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes()) else {
            continue;
        };
        let Ok(value) = reqwest::header::HeaderValue::from_bytes(value.as_bytes()) else {
            continue;
        };
        out.append(name, value);
    }
    out
}

fn refuse_request(state: &AppState, path: &str, reject: &crate::encoding::Reject) -> Response {
    let status = reject.status();
    record_refusal(
        state,
        path,
        status.as_u16(),
        reject.reason(),
        reject.encoding(),
    );
    error_response(status, &reject.message())
}

fn refuse_response(state: &AppState, path: &str, encoding: &str) -> Response {
    let status = StatusCode::BAD_GATEWAY;
    record_refusal(
        state,
        path,
        status.as_u16(),
        "compressed-response",
        Some(encoding),
    );
    error_response(
        status,
        "upstream sent a compressed body; symveil refused to forward it unrestored",
    )
}

fn record_refusal(
    state: &AppState,
    path: &str,
    status: u16,
    refusal: &str,
    encoding: Option<&str>,
) {
    let write = |audit: &mut AuditLog| {
        if let Err(err) = audit.record_refusal(path, refusal, encoding, status) {
            tracing::warn!("audit log: {err}");
        }
    };
    match state.audit.lock() {
        Ok(mut audit) => write(&mut audit),
        Err(poisoned) => write(&mut poisoned.into_inner()),
    }
    tracing::warn!(
        path = %path,
        refusal,
        encoding = encoding.unwrap_or(""),
        status,
        "body refused"
    );
}

fn error_response(status: StatusCode, message: &str) -> Response {
    let body = serde_json::json!({
        "error": { "message": message, "type": "symveil_error" }
    });
    json_response(status, &body.to_string())
}

fn block_response(route: Route, message: &str) -> Response {
    let mut response = json_response(StatusCode::BAD_REQUEST, &block_body(route, message));
    response
        .headers_mut()
        .insert("x-should-retry", HeaderValue::from_static("false"));
    response
}

/// Error bodies for the OpenAI and Anthropic APIs.
///
/// The Anthropic body repeats the sentence at the top level because the
/// TypeScript SDK uses that field as the exception text. The nested
/// `error.message` is what `apiMessage` reads. The matched secret is not included.
fn block_body(route: Route, message: &str) -> String {
    let value = match route {
        Route::Anthropic => serde_json::json!({
            "type": "error",
            "message": message,
            "error": {
                "type": "invalid_request_error",
                "message": message,
            }
        }),
        Route::Gemini => serde_json::json!({
            "error": {
                "code": 400,
                "message": message,
                "status": "INVALID_ARGUMENT"
            }
        }),
        Route::OpenAi | Route::Health | Route::Unknown => serde_json::json!({
            "error": {
                "message": message,
                "type": "invalid_request_error",
                "param": null,
                "code": "symveil_blocked"
            }
        }),
    };
    value.to_string()
}

fn json_response(status: StatusCode, body: &str) -> Response {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| Response::new(Body::from(body.to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::category::Category;
    use crate::vault::Vault;
    use futures::StreamExt;

    #[test]
    fn a_small_secret_does_not_trip_the_redaction_warning() {
        assert!(!redaction_is_excessive(1, 10, false));
        assert!(!redaction_is_excessive(2, 40, false));
        assert!(redaction_is_excessive(501, 10_000, false));
        assert!(redaction_is_excessive(3, 40, false));
        assert_eq!(estimate_tokens(b"{\"model\":\"claude\"}"), 2);
    }

    #[test]
    fn learned_off_warns_on_the_share_of_tokens_and_counts_only() {
        assert!(!redaction_is_excessive(666, 25_000, true));
        assert!(!redaction_is_excessive(501, 30, true));
        assert!(redaction_is_excessive(2_000, 25_000, true));
        assert!(redaction_is_excessive(501, 10_000, false));
        let term = "zephyrmarkerqq";
        let hits = vec![
            crate::redact::Hit {
                original: term.to_string(),
                placeholder: "@@sv:0123abcd@@".to_string(),
                category: Category::Identifier,
                rule: Some("keyword".to_string()),
                action: crate::config::Action::Redact,
            },
            crate::redact::Hit {
                original: "AKIAIOSFODNN7EXAMPLE".to_string(),
                placeholder: "@@sv:89abcdef@@".to_string(),
                category: Category::Secret,
                rule: Some("aws-access-key-id".to_string()),
                action: crate::config::Action::Redact,
            },
        ];
        let notice = redaction_notice(true, 4, &hits);
        assert!(notice.contains("learned off"), "{notice}");
        assert!(notice.contains("keywords=1"), "{notice}");
        assert!(notice.contains("vault=4"), "{notice}");
        assert!(notice.contains("detectors=1"), "{notice}");
        assert!(!notice.contains(term), "{notice}");
        assert!(!notice.contains("AKIAIOSFODNN7EXAMPLE"), "{notice}");
        assert!(!notice.contains("ordinary words"), "{notice}");
        let learned = redaction_notice(false, 4, &hits);
        assert!(learned.contains("ordinary words"), "{learned}");
        assert!(!learned.contains(term), "{learned}");
    }

    #[test]
    fn upstream_tls_offers_hybrid_key_exchange_first() {
        let config = upstream_tls_config().unwrap();
        let groups: Vec<_> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(
            groups.first().copied(),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        assert!(groups.contains(&rustls::NamedGroup::X25519));
        assert!(groups.contains(&rustls::NamedGroup::secp256r1));
        assert!(groups.contains(&rustls::NamedGroup::secp384r1));
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        // Building the client downcasts this config onto reqwest's rustls.
        // A version mismatch fails here. No socket is opened.
        build_client(0).unwrap();
    }

    /// Self-signed CA and a leaf for 127.0.0.1. The CA is the only trust
    /// anchor the test client is given. Nothing here is a production root.
    fn test_cert() -> (
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        use std::net::{IpAddr, Ipv4Addr};

        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "symveil-test-ca");
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let mut leaf_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf_params.subject_alt_names = vec![rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::new(
            127, 0, 0, 1,
        )))];
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "symveil-test");
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();

        let root = ca.der().clone();
        let leaf_der = leaf.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
        );
        (root, leaf_der, key)
    }

    fn server_config_for_group(
        group: &'static dyn rustls::crypto::SupportedKxGroup,
        leaf: rustls::pki_types::CertificateDer<'static>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> rustls::ServerConfig {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![group];
        let mut config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(provider))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config
    }

    async fn answer_http(
        mut tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    ) -> Result<rustls::NamedGroup, String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let group = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .ok_or_else(|| "handshake finished without a key-exchange group".to_string())?
            .name();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = tls.read(&mut tmp).await.map_err(|err| err.to_string())?;
            if n == 0 {
                return Err("client closed before the request headers".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
            if buf.len() > 16 * 1024 {
                return Err("request headers too large".to_string());
            }
        }
        tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .await
            .map_err(|err| err.to_string())?;
        tls.shutdown().await.map_err(|err| err.to_string())?;
        Ok(group)
    }

    /// Listen on 127.0.0.1. `only_group` is the server's entire key-exchange
    /// list. The task accepts up to `attempts` handshakes and returns the
    /// group from the first one that finishes.
    async fn negotiate_one(
        only_group: &'static dyn rustls::crypto::SupportedKxGroup,
        attempts: usize,
    ) -> (
        reqwest::Client,
        String,
        tokio::task::JoinHandle<Result<rustls::NamedGroup, String>>,
    ) {
        let (root, leaf, key) = test_cert();
        let config = server_config_for_group(only_group, leaf, key);
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            // A rejected handshake is remembered. The first one that
            // finishes returns the group the server selected.
            let mut last_err = String::from("no handshake");
            for _ in 0..attempts {
                let (tcp, _) = listener.accept().await.map_err(|err| err.to_string())?;
                match acceptor.accept(tcp).await {
                    Ok(tls) => return answer_http(tls).await,
                    Err(err) => last_err = err.to_string(),
                }
            }
            Err(last_err)
        });
        let client = build_client_trusting_only(5, root).unwrap();
        (client, format!("https://127.0.0.1:{port}/"), server)
    }

    #[tokio::test]
    async fn upstream_kx_negotiates_x25519mlkem768() {
        let (client, url, server) =
            negotiate_one(rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768, 2).await;
        let wrong_host = url.replace("127.0.0.1", "localhost");
        let wrong = client
            .get(&wrong_host)
            .send()
            .await
            .expect_err("a cert for 127.0.0.1 must not match localhost");
        let wrong_msg = format!("{wrong:?}");
        assert!(
            wrong_msg.contains("NotValidForName") || wrong_msg.contains("InvalidCertificate"),
            "hostname verification did not fail the handshake: {wrong_msg}"
        );
        let response = client
            .get(&url)
            .send()
            .await
            .expect("hybrid-only server rejected the upstream client");
        assert_eq!(response.status(), 200);
        let body = response.text().await.expect("read body");
        assert_eq!(body, "ok");
        let group = server.await.unwrap().expect("server handshake");
        assert_eq!(group, rustls::NamedGroup::X25519MLKEM768);
    }

    #[tokio::test]
    async fn upstream_kx_rejects_unoffered_group() {
        let offered: Vec<_> = upstream_tls_config()
            .unwrap()
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert!(
            !offered.contains(&rustls::NamedGroup::MLKEM768),
            "the negative server must use a group the client does not offer: {offered:?}"
        );
        let (client, url, server) =
            negotiate_one(rustls::crypto::aws_lc_rs::kx_group::MLKEM768, 1).await;
        let client_err = client
            .get(&url)
            .send()
            .await
            .expect_err("handshake should fail");
        let server_err = server
            .await
            .unwrap()
            .expect_err("server should reject the handshake");
        let client_msg = format!("{client_err:?}");
        assert!(
            !client_msg
                .to_ascii_lowercase()
                .contains("connection refused"),
            "server was not reached: {client_msg}"
        );
        assert!(
            server_err.contains("NoKxGroupsInCommon"),
            "expected no shared key-exchange group: {server_err}"
        );
    }

    #[test]
    fn classifies_agent_paths() {
        assert_eq!(classify("/health"), Route::Health);
        assert_eq!(classify("/v1/messages"), Route::Anthropic);
        assert_eq!(classify("/v1/messages/count_tokens"), Route::Anthropic);
        assert_eq!(classify("/v1/chat/completions"), Route::OpenAi);
        assert_eq!(classify("/v1/responses"), Route::OpenAi);
        assert_eq!(classify("/v1/models"), Route::OpenAi);
        assert_eq!(classify("/"), Route::Unknown);
    }

    #[tokio::test]
    async fn upstream_error_flushes_a_held_sse_event() {
        let mut vault = Vault::ephemeral();
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let placeholder = vault.assign(secret, Category::Secret, None).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "symveil-stream-err-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
        let chunk = format!("data: {{\"text\":\"{placeholder}\"}}\n");
        let err = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(500))
            .build()
            .unwrap()
            .get("http://127.0.0.1:1")
            .send()
            .await
            .expect_err("nothing should accept port 1");
        let upstream = futures::stream::iter(vec![Ok(Bytes::from(chunk)), Err(err)]);
        let body = stream_body(
            upstream,
            vault.restore_map(),
            false,
            Arc::new(Mutex::new(audit)),
            "/v1/responses".into(),
        );
        let mut stream = body.into_data_stream();
        let mut collected = String::new();
        let mut saw_err = false;
        while let Some(item) = stream.next().await {
            match item {
                Ok(bytes) => collected.push_str(&String::from_utf8_lossy(&bytes)),
                Err(_) => {
                    saw_err = true;
                    break;
                }
            }
        }
        assert!(saw_err);
        assert!(collected.contains(secret), "{collected}");
        assert!(!collected.contains("@@sv:"), "{collected}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stream_flag_follows_content_type() {
        assert!(should_stream(Some("text/event-stream"), false));
        assert!(!should_stream(Some("application/json"), true));
        assert!(should_stream(None, true));
        assert!(should_json_escape(Some("text/event-stream; charset=utf-8")));
        assert!(!should_json_escape(Some("text/plain")));
    }

    #[test]
    fn block_bodies_match_each_api() {
        let message = "SymVeil blocked this request before sending it upstream. Matched private-key (secret, 12 bytes). Remove the secret or change its action in .symveil.toml.";
        let openai: serde_json::Value =
            serde_json::from_str(&block_body(Route::OpenAi, message)).unwrap();
        assert_eq!(
            openai["error"]["type"].as_str(),
            Some("invalid_request_error")
        );
        assert_eq!(openai["error"]["message"].as_str(), Some(message));
        assert_eq!(openai["error"]["code"].as_str(), Some("symveil_blocked"));
        assert!(openai["error"]["param"].is_null());

        let anthropic: serde_json::Value =
            serde_json::from_str(&block_body(Route::Anthropic, message)).unwrap();
        assert_eq!(anthropic["type"].as_str(), Some("error"));
        assert_eq!(anthropic["message"].as_str(), Some(message));
        assert_eq!(
            anthropic["error"]["type"].as_str(),
            Some("invalid_request_error")
        );
        assert_eq!(anthropic["error"]["message"].as_str(), Some(message));
        assert!(!anthropic.to_string().contains("12 bytes secret"));
    }

    #[test]
    fn xai_include_normalization_is_the_api_host_only() {
        assert!(responses_upstream_is_xai_api("https://api.x.ai"));
        assert!(responses_upstream_is_xai_api("https://API.X.AI/v1"));
        assert!(responses_upstream_is_xai_api("http://api.x.ai:8787"));
        assert!(!responses_upstream_is_xai_api(
            "https://cli-chat-proxy.grok.com"
        ));
        assert!(!responses_upstream_is_xai_api(
            "https://cli-chat-proxy.grok.com/v1"
        ));
        assert!(!responses_upstream_is_xai_api("http://127.0.0.1:8787"));
        assert!(!responses_upstream_is_xai_api("https://api.openai.com"));
        assert!(!responses_upstream_is_xai_api(
            "https://not-api.x.ai.example"
        ));
        assert!(!responses_upstream_is_xai_api("not a url"));

        let body = br#"{"model":"grok-4.7","store":false,"include":["reasoning.encrypted_content","message.output_text.logprobs","output.encrypted_content"],"stream_tool_calls":true,"input":[{"type":"reasoning","encrypted_content":"enc-synthetic","summary":[]},{"type":"message","role":"user","content":[{"type":"input_text","text":"plain"}]}]}"#;
        let kept = forward_body(
            "https://cli-chat-proxy.grok.com",
            "/v1/responses",
            body.to_vec(),
        );
        assert_eq!(kept, body);
        let models = forward_body("https://api.x.ai", "/v1/models", body.to_vec());
        assert_eq!(models, body);

        let stripped = forward_body("https://api.x.ai/v1", "/v1/responses", body.to_vec());
        let value: serde_json::Value = serde_json::from_slice(&stripped).unwrap();
        assert_eq!(
            value["include"],
            serde_json::json!(["message.output_text.logprobs"])
        );
        assert_eq!(value["stream_tool_calls"], true);
        assert_eq!(value["input"][0]["encrypted_content"], "enc-synthetic");
        assert_eq!(
            value["input"][1]["content"][0]["text"], "plain",
            "message text is not rewritten"
        );

        let only = br#"{"include":["reasoning.encrypted_content"],"input":[]}"#;
        let dropped = forward_body("http://api.x.ai:9", "/v1/responses", only.to_vec());
        let value: serde_json::Value = serde_json::from_slice(&dropped).unwrap();
        assert!(value.get("include").is_none(), "{value}");
        assert!(value.get("input").is_some());
    }
}
