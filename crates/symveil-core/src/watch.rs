//! Local view of the request after redaction.
//!
//! The proxy binds a Unix socket and copies a frame onto it only while a
//! watcher is connected. The first frame on connect names the proxy pid and
//! its resolved state directory. Later frames are the body that was handed to
//! the upstream client. A refusal carries the counts and the path, not the
//! body. Nothing in this module opens a network socket or writes the frame
//! to disk.
//!
//! The publish path is a non-blocking `try_reserve`. When no watcher is
//! connected the body is not copied. When the queue is full the frame is
//! dropped and the proxy continues.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

/// Frames waiting for a slow watcher. Past this, the proxy drops the frame.
const QUEUE: usize = 8;
/// Bytes of the forwarded body kept in one frame.
const BODY_CAP: usize = 256 * 1024;
/// Length prefix plus the JSON around a capped body.
const FRAME_CAP: usize = BODY_CAP + 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Hello,
    Proxied,
    Refused,
    Bypass,
}

/// One frame. `body` is empty unless [`Kind::Proxied`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub kind: Kind,
    pub provider: String,
    pub host: String,
    pub path: String,
    pub model: String,
    pub bytes: usize,
    pub redactions: usize,
    pub body: String,
    pub truncated: bool,
    pub proxied: u64,
    pub refused: u64,
    pub dropped: u64,
    pub client: String,
    pub pid: u32,
    pub remote: String,
    /// Canonical state directory. Set on [`Kind::Hello`].
    pub state_dir: String,
}

/// What the proxy is about to forward. `body` is the post-redaction bytes.
pub struct Snap<'a> {
    pub provider: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub model: &'a str,
    pub redactions: usize,
    pub body: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub proxied: u64,
    pub refused: u64,
    pub dropped: u64,
    pub attached: bool,
}

/// Bound socket plus the queue the proxy publishes into.
pub struct WatchHub {
    tx: mpsc::Sender<Event>,
    attached: Arc<AtomicBool>,
    proxied: Arc<AtomicU64>,
    refused: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    path: PathBuf,
}

impl WatchHub {
    /// Bind `path` as a `0600` Unix socket and accept one watcher at a time.
    ///
    /// A leftover socket inode is removed. A non-socket file at `path` is
    /// left in place and this returns an error.
    pub async fn bind(path: &Path) -> Result<Arc<Self>> {
        Self::bind_identified(path, 0, "").await
    }

    /// Bind `path` and identify this process on the first frame of each connection.
    pub async fn bind_identified(path: &Path, pid: u32, state_dir: &str) -> Result<Arc<Self>> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
            }
        }
        prepare_socket_path(path)?;
        let listener = UnixListener::bind(path)
            .with_context(|| format!("bind watch socket {}", path.display()))?;
        set_socket_mode(path)?;
        let (tx, rx) = mpsc::channel(QUEUE);
        let attached = Arc::new(AtomicBool::new(false));
        let proxied = Arc::new(AtomicU64::new(0));
        let refused = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));
        let hub = Arc::new(Self {
            tx,
            attached: Arc::clone(&attached),
            proxied: Arc::clone(&proxied),
            refused: Arc::clone(&refused),
            dropped: Arc::clone(&dropped),
            path: path.to_path_buf(),
        });
        let hello_state = state_dir.to_string();
        tokio::spawn(accept_loop(listener, rx, attached, pid, hello_state));
        Ok(hub)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stats(&self) -> Stats {
        Stats {
            proxied: self.proxied.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            attached: self.attached.load(Ordering::Relaxed),
        }
    }

    /// Count a forwarded request. Copy `body` only when a watcher is connected
    /// and the queue has room.
    pub fn proxied(&self, snap: &Snap<'_>) {
        self.proxied.fetch_add(1, Ordering::Relaxed);
        self.offer(|proxied, refused, dropped| {
            let (body, truncated) = clip_body(snap.body);
            Event {
                kind: Kind::Proxied,
                provider: snap.provider.to_string(),
                host: snap.host.to_string(),
                path: snap.path.to_string(),
                model: snap.model.to_string(),
                bytes: snap.body.len(),
                redactions: snap.redactions,
                body,
                truncated,
                proxied,
                refused,
                dropped,
                client: String::new(),
                pid: 0,
                remote: String::new(),
                state_dir: String::new(),
            }
        });
    }

    /// Count a request that was not forwarded. The body is not copied.
    pub fn refused(&self, provider: &str, host: &str, path: &str, bytes: usize) {
        self.refused.fetch_add(1, Ordering::Relaxed);
        self.offer(|proxied, refused, dropped| Event {
            kind: Kind::Refused,
            provider: provider.to_string(),
            host: host.to_string(),
            path: path.to_string(),
            model: model_from_path(path),
            bytes,
            redactions: 0,
            body: String::new(),
            truncated: false,
            proxied,
            refused,
            dropped,
            client: String::new(),
            pid: 0,
            remote: String::new(),
            state_dir: String::new(),
        });
    }

    /// A client process connected somewhere other than the proxy port.
    /// The scanner also prints this on stderr. The queue may drop it.
    pub fn bypass(&self, client: &str, pid: u32, remote: &str) {
        self.offer(|proxied, refused, dropped| Event {
            kind: Kind::Bypass,
            provider: String::new(),
            host: String::new(),
            path: String::new(),
            model: String::new(),
            bytes: 0,
            redactions: 0,
            body: String::new(),
            truncated: false,
            proxied,
            refused,
            dropped,
            client: client.to_string(),
            pid,
            remote: remote.to_string(),
            state_dir: String::new(),
        });
    }

    fn offer(&self, build: impl FnOnce(u64, u64, u64) -> Event) {
        if !self.attached.load(Ordering::Acquire) {
            return;
        }
        let permit = match self.tx.try_reserve() {
            Ok(permit) => permit,
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let event = build(
            self.proxied.load(Ordering::Relaxed),
            self.refused.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
        );
        permit.send(event);
    }
}

/// Host of an upstream origin, including a port when the origin has one.
pub fn origin_host(base: &str) -> String {
    let rest = base.split_once("://").map(|(_, rest)| rest).unwrap_or(base);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or(rest)
        .to_string()
}

/// Model id from the post-redaction body, then from a Gemini model path.
pub fn model_from(path: &str, body: &[u8]) -> String {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(model) = string_field(&value, "model") {
            return model;
        }
        if let Some(model) = value
            .pointer("/request/model")
            .and_then(serde_json::Value::as_str)
            .and_then(short_label)
        {
            return model;
        }
    }
    model_from_path(path)
}

fn string_field(value: &serde_json::Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .and_then(short_label)
}

fn short_label(text: &str) -> Option<String> {
    if text.is_empty() || text.len() > 128 || text.chars().any(char::is_control) {
        return None;
    }
    Some(text.to_string())
}

fn model_from_path(path: &str) -> String {
    let Some(rest) = path.split("/models/").nth(1) else {
        return String::new();
    };
    let name = rest.split([':', '?', '#']).next().unwrap_or("");
    short_label(name).unwrap_or_default()
}

/// Read frames until the proxy closes the socket. Prints to stdout.
///
/// `expected_state` is the resolved `SYMVEIL_STATE`. When it is set, a hello
/// whose state directory differs exits before any request frame is printed.
pub async fn follow(path: &Path, expected_state: Option<&Path>) -> Result<()> {
    let mut announced = false;
    let stream = loop {
        match UnixStream::connect(path).await {
            Ok(stream) => break stream,
            Err(err) => {
                if !announced {
                    eprintln!(
                        "symveil watch: waiting for {} ({err}). Start the proxy and leave this running.",
                        path.display()
                    );
                    announced = true;
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        }
    };
    eprintln!(
        "symveil watch: connected to {}. Showing the request after redaction. Placeholders are highlighted. This view stays on this machine.",
        path.display()
    );
    let mut stream = stream;
    let payload = read_frame(&mut stream).await?;
    let hello: Event = serde_json::from_slice(&payload).context("watch frame")?;
    if hello.kind != Kind::Hello {
        anyhow::bail!("watch socket {} did not identify its proxy", path.display());
    }
    let shown_state = if hello.state_dir.is_empty() {
        "(none)".to_string()
    } else {
        hello.state_dir.clone()
    };
    eprintln!(
        "symveil watch: attached to pid {} state {}",
        hello.pid, shown_state
    );
    if let Some(expected) = expected_state {
        let wanted = expected.display().to_string();
        if hello.state_dir != wanted {
            anyhow::bail!(
                "watch socket is from pid {} state {}, not {}. Not showing traffic.",
                hello.pid,
                shown_state,
                wanted
            );
        }
    }
    loop {
        let payload = read_frame(&mut stream).await?;
        let event: Event = serde_json::from_slice(&payload).context("watch frame")?;
        print!("{}", render(&event));
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
}

pub fn render(event: &Event) -> String {
    match event.kind {
        Kind::Hello => format!(
            "attached  pid {}  state {}\n\n",
            event.pid,
            if event.state_dir.is_empty() {
                "(none)"
            } else {
                &event.state_dir
            }
        ),
        Kind::Bypass => format!(
            "BYPASS detector  {} pid {}  {}\nThis is a detector, not enforcement. SymVeil does not sandbox the client.\nproxied={} refused={} dropped={}\n\n",
            event.client, event.pid, event.remote, event.proxied, event.refused, event.dropped
        ),
        Kind::Proxied => render_request("proxied", event),
        Kind::Refused => render_request("refused", event),
    }
}

fn render_request(label: &str, event: &Event) -> String {
    let body = if event.kind == Kind::Proxied {
        let mut text = highlight(&event.body);
        if event.truncated {
            text.push_str("\n… truncated");
        }
        text
    } else {
        "(body withheld)".to_string()
    };
    format!(
        "{label}  {provider}  {host}  {path}\nmodel={model}  bytes={bytes}  redactions={redactions}\nproxied={proxied} refused={refused} dropped={dropped}\n{body}\n\n",
        provider = event.provider,
        host = event.host,
        path = event.path,
        model = if event.model.is_empty() { "-" } else { &event.model },
        bytes = event.bytes,
        redactions = event.redactions,
        proxied = event.proxied,
        refused = event.refused,
        dropped = event.dropped,
        body = body,
    )
}

/// Reverse-video around each `@@sv:…@@` placeholder.
pub fn highlight(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len() + 16);
    let mut index = 0;
    while index < bytes.len() {
        if let Some(end) = placeholder_end(bytes, index) {
            out.push_str("\u{1b}[43;30m");
            out.push_str(&text[index..end]);
            out.push_str("\u{1b}[0m");
            index = end;
            continue;
        }
        let ch = match text[index..].chars().next() {
            Some(ch) => ch,
            None => break,
        };
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

fn placeholder_end(bytes: &[u8], index: usize) -> Option<usize> {
    const HEAD: &[u8] = b"@@sv:";
    if index + HEAD.len() + 2 > bytes.len() || &bytes[index..index + HEAD.len()] != HEAD {
        return None;
    }
    let mut cursor = index + HEAD.len();
    let hex = cursor;
    while cursor < bytes.len() && bytes[cursor].is_ascii_hexdigit() {
        cursor += 1;
    }
    if cursor == hex || cursor + 2 > bytes.len() || &bytes[cursor..cursor + 2] != b"@@" {
        return None;
    }
    Some(cursor + 2)
}

fn clip_body(body: &[u8]) -> (String, bool) {
    if body.len() <= BODY_CAP {
        return (String::from_utf8_lossy(body).into_owned(), false);
    }
    let mut end = BODY_CAP;
    while end > 0 && (body[end] & 0b1100_0000) == 0b1000_0000 {
        end -= 1;
    }
    (String::from_utf8_lossy(&body[..end]).into_owned(), true)
}

async fn accept_loop(
    listener: UnixListener,
    mut rx: mpsc::Receiver<Event>,
    attached: Arc<AtomicBool>,
    pid: u32,
    state_dir: String,
) {
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!("watch accept: {err}");
                attached.store(false, Ordering::Release);
                break;
            }
        };
        let hello = Event {
            kind: Kind::Hello,
            provider: String::new(),
            host: String::new(),
            path: String::new(),
            model: String::new(),
            bytes: 0,
            redactions: 0,
            body: String::new(),
            truncated: false,
            proxied: 0,
            refused: 0,
            dropped: 0,
            client: String::new(),
            pid,
            remote: String::new(),
            state_dir: state_dir.clone(),
        };
        if write_one(&mut stream, &hello).await.is_err() {
            continue;
        }
        attached.store(true, Ordering::Release);
        match write_frames(&mut stream, &mut rx).await {
            Ok(()) => {
                attached.store(false, Ordering::Release);
                break;
            }
            Err(_) => {
                attached.store(false, Ordering::Release);
            }
        }
    }
}

async fn write_one(stream: &mut UnixStream, event: &Event) -> Result<()> {
    let payload = serde_json::to_vec(event).unwrap_or_default();
    if payload.is_empty() || payload.len() > FRAME_CAP {
        anyhow::bail!("watch frame is {} bytes", payload.len());
    }
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&payload).await?;
    Ok(())
}

async fn write_frames(stream: &mut UnixStream, rx: &mut mpsc::Receiver<Event>) -> Result<()> {
    loop {
        let Some(event) = rx.recv().await else {
            return Ok(());
        };
        let payload = serde_json::to_vec(&event).unwrap_or_default();
        if payload.len() > FRAME_CAP {
            continue;
        }
        let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(&payload).await?;
    }
}

async fn read_frame(stream: &mut UnixStream) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .context("watch socket closed")?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > FRAME_CAP {
        anyhow::bail!("watch frame is {len} bytes");
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .context("watch frame truncated")?;
    Ok(payload)
}

fn prepare_socket_path(path: &Path) -> Result<()> {
    use std::os::unix::fs::FileTypeExt;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("stat {}", path.display())),
    };
    if !meta.file_type().is_socket() {
        anyhow::bail!("{} exists and is not a socket", path.display());
    }
    std::fs::remove_file(path)
        .with_context(|| format!("remove stale socket {}", path.display()))?;
    Ok(())
}

fn set_socket_mode(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 600 {}", path.display()))?;
    let mode = std::fs::metadata(path)
        .with_context(|| format!("stat {}", path.display()))?
        .permissions()
        .mode()
        & 0o777;
    if mode != 0o600 {
        anyhow::bail!("watch socket mode is {mode:04o}, wanted 0600");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlight_wraps_a_placeholder_and_leaves_the_rest() {
        let text = highlight("pre @@sv:abcd@@ post");
        assert!(text.contains("\u{1b}[43;30m@@sv:abcd@@\u{1b}[0m"), "{text}");
        assert!(text.contains("pre "));
        assert!(text.contains(" post"));
        assert!(!text.contains("AKIA"));
    }

    #[test]
    fn origin_and_model_come_from_the_redacted_body() {
        assert_eq!(
            origin_host("https://api.anthropic.com"),
            "api.anthropic.com"
        );
        assert_eq!(origin_host("http://127.0.0.1:9/v1"), "127.0.0.1:9");
        let body = br#"{"model":"claude-test","messages":[]}"#;
        assert_eq!(model_from("/v1/messages", body), "claude-test");
        assert_eq!(
            model_from("/v1beta/models/gemini-test:generateContent", b"{}"),
            "gemini-test"
        );
        assert_eq!(model_from("/v1/messages", b"not json"), "");
    }
}
