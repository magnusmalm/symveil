//! The launch scripts must fail closed and must not print tokens.

use std::io::{BufRead, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const TOKEN: &str = "synthetic-token-not-a-secret";
/// Health body from a current proxy: pid and state, not status alone.
const PROXY_HEALTH: &str = r#"{"status":"ok","pid":1,"state":"/symveil-state"}"#;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn write_exe(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "symveil-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Health {
    port: u16,
}

fn spawn_health(body: &'static str) -> Health {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else {
                continue;
            };
            read_headers(&mut conn);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(resp.as_bytes());
            let _ = conn.shutdown(Shutdown::Both);
        }
    });
    let health = Health { port };
    wait_health(&health);
    health
}

fn read_headers(conn: &mut TcpStream) {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        match conn.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

fn wait_health(health: &Health) {
    let url = format!("http://127.0.0.1:{}/health", health.port);
    for _ in 0..50 {
        let ok = Command::new("curl")
            .args(["-fsS", "--max-time", "1", &url])
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false);
        if ok {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("health server did not start on port {}", health.port);
}

struct Captured {
    status: i32,
    stdout: String,
    stderr: String,
}

fn run_script(script: &str, args: &[&str], envs: &[(&str, &str)], capture: &Path) -> Captured {
    let mut cmd = Command::new(repo().join("scripts").join(script));
    cmd.args(args)
        .current_dir(repo())
        .env("CAPTURE", capture)
        .env("ANTHROPIC_API_KEY", TOKEN)
        .env("XAI_API_KEY", TOKEN)
        .env(
            "PATH",
            format!(
                "{}:{}",
                capture.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let output = cmd.output().unwrap();
    Captured {
        status: output.status.code().unwrap_or(1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn assert_no_token(captured: &Captured) {
    assert!(
        !captured.stdout.contains(TOKEN),
        "stdout printed a token:\n{}",
        captured.stdout
    );
    assert!(
        !captured.stderr.contains(TOKEN),
        "stderr printed a token:\n{}",
        captured.stderr
    );
}

fn install_fakes(dir: &Path) {
    write_exe(
        &dir.join("claude"),
        "#!/bin/sh\nset -eu\nout=${CAPTURE:?}\nmkdir -p \"${out}\"\nprintf '%s\\n' \"$@\" > \"${out}/args\"\nprintf '%s\\n' \"${ANTHROPIC_BASE_URL:-}\" > \"${out}/anthropic_base\"\nprintf '%s\\n' \"${ANTHROPIC_CUSTOM_HEADERS:-}\" > \"${out}/custom_headers\"\nprintf '%s\\n' \"${GEMINI_CLI_CUSTOM_HEADERS:-}\" > \"${out}/gemini_headers\"\nprintf '%s\\n' \"${CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC:-}\" > \"${out}/traffic\"\nprintf '%s\\n' \"${ENABLE_CLAUDEAI_MCP_SERVERS:-}\" > \"${out}/mcp\"\nprintf '%s\\n' \"${DISABLE_TELEMETRY:-}\" > \"${out}/telemetry\"\nprintf '%s\\n' \"${DISABLE_ERROR_REPORTING:-}\" > \"${out}/errors\"\nprintf '%s\\n' \"${DISABLE_AUTOUPDATER:-}\" > \"${out}/updater\"\nprintf '%s\\n' \"${CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL:-}\" > \"${out}/marketplace\"\nprintf '%s\\n' \"${CLAUDE_CODE_DISABLE_ARTIFACT:-}\" > \"${out}/artifact\"\nif [ -n \"${ANTHROPIC_API_KEY+x}\" ]; then printf '%s\\n' set; else printf '%s\\n' unset; fi > \"${out}/api_key\"\nif [ -n \"${ANTHROPIC_AUTH_TOKEN+x}\" ]; then printf '%s\\n' set; else printf '%s\\n' unset; fi > \"${out}/auth_token\"\nif [ -n \"${CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY+x}\" ]; then printf '%s\\n' set; else printf '%s\\n' unset; fi > \"${out}/discovery\"\nif [ -n \"${CLAUDE_CODE_AUTO_MODE_SERVER+x}\" ]; then printf '%s\\n' \"${CLAUDE_CODE_AUTO_MODE_SERVER}\"; else printf '%s\\n' unset; fi > \"${out}/auto_mode\"\n",
    );
    write_exe(
        &dir.join("grok"),
        "#!/bin/sh\nset -eu\nout=${CAPTURE:?}\nmkdir -p \"${out}\"\nprintf '%s\\n' \"$@\" > \"${out}/args\"\nprintf '%s\\n' \"${GROK_CLI_CHAT_PROXY_BASE_URL:-}\" > \"${out}/chat_base\"\nprintf '%s\\n' \"${GROK_MODELS_LIST_URL:-}\" > \"${out}/models_url\"\nprintf '%s\\n' \"${GROK_REQUEST_COMPRESSION:-}\" > \"${out}/compression\"\n",
    );
}

#[test]
fn shellcheck_launch_scripts() {
    let status = Command::new("shellcheck")
        .args([
            "-s",
            "sh",
            "-x",
            "scripts/symveil-claude",
            "scripts/symveil-up",
            "scripts/symveil-grok",
            "scripts/symveil-common.sh",
            "scripts/grok-smoke.sh",
            "scripts/claude-smoke.sh",
            "contrib/grok-smoke-notify.sh",
            "contrib/claude-smoke-notify.sh",
        ])
        .current_dir(repo())
        .status()
        .expect("shellcheck is installed");
    assert!(status.success());
}

#[test]
fn claude_script_refuses_a_bare_status_body() {
    let dir = temp_dir("launch-claude-bare");
    install_fakes(&dir);
    let health = spawn_health(r#"{"status":"ok"}"#);
    let captured = run_script(
        "symveil-claude",
        &["--print", "hello world"],
        &[
            ("SYMVEIL_HOST", "127.0.0.1"),
            ("SYMVEIL_PORT", &health.port.to_string()),
            ("SYMVEIL_PROXY", ""),
        ],
        &dir,
    );
    assert_ne!(captured.status, 0, "stderr:\n{}", captured.stderr);
    assert!(
        captured.stderr.contains("not starting the client"),
        "{}",
        captured.stderr
    );
    assert!(
        !dir.join("args").exists(),
        "claude started against a bare status"
    );
    assert_no_token(&captured);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn claude_script_points_at_the_proxy_and_forwards_args() {
    let dir = temp_dir("launch-claude");
    install_fakes(&dir);
    let health = spawn_health(PROXY_HEALTH);
    let origin = format!("http://127.0.0.1:{}", health.port);
    let captured = run_script(
        "symveil-claude",
        &["--print", "hello world"],
        &[
            ("SYMVEIL_HOST", "127.0.0.1"),
            ("SYMVEIL_PORT", &health.port.to_string()),
            ("SYMVEIL_PROXY", ""),
        ],
        &dir,
    );
    assert_eq!(captured.status, 0, "stderr:\n{}", captured.stderr);
    assert!(captured.stdout.is_empty(), "{}", captured.stdout);
    assert_no_token(&captured);
    assert_eq!(
        std::fs::read_to_string(dir.join("anthropic_base")).unwrap(),
        format!("{origin}\n")
    );
    assert_eq!(std::fs::read_to_string(dir.join("traffic")).unwrap(), "1\n");
    assert_eq!(std::fs::read_to_string(dir.join("mcp")).unwrap(), "false\n");
    let args = std::fs::read_to_string(dir.join("args")).unwrap();
    assert!(
        args.starts_with("--strict-mcp-config\n--settings\n"),
        "{args}"
    );
    assert!(args.ends_with("--print\nhello world\n"), "{args}");
    let settings_path = args.lines().nth(2).unwrap();
    let settings = std::fs::read_to_string(settings_path).unwrap();
    assert!(settings.contains(&origin), "{settings}");
    assert!(!settings.contains(TOKEN), "{settings}");
    assert!(
        captured.stderr.contains("ANTHROPIC_BASE_URL=set"),
        "{}",
        captured.stderr
    );
    assert!(
        captured.stderr.contains("proxy-match=yes"),
        "{}",
        captured.stderr
    );
    assert!(
        captured.stderr.contains("ANTHROPIC_API_KEY=unset"),
        "{}",
        captured.stderr
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("telemetry")).unwrap(),
        "1\n"
    );
    assert_eq!(std::fs::read_to_string(dir.join("errors")).unwrap(), "1\n");
    assert_eq!(std::fs::read_to_string(dir.join("updater")).unwrap(), "1\n");
    assert_eq!(
        std::fs::read_to_string(dir.join("marketplace")).unwrap(),
        "1\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("artifact")).unwrap(),
        "1\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("api_key")).unwrap(),
        "unset\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("auth_token")).unwrap(),
        "unset\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("discovery")).unwrap(),
        "unset\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn claude_script_refuses_a_cloud_provider_switch() {
    let dir = temp_dir("launch-claude-provider");
    write_exe(
        &dir.join("claude"),
        "#!/bin/sh\nset -eu\nprintf '%s\\n' started > \"${CAPTURE:?}/started\"\n",
    );
    let health = spawn_health(r#"{"status":"ok"}"#);
    let origin = format!("http://127.0.0.1:{}", health.port);
    let mut cmd = Command::new(repo().join("scripts/symveil-claude"));
    cmd.args(["-p", "hello"])
        .current_dir(repo())
        .env("CAPTURE", &dir)
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("SYMVEIL_PROXY", &origin)
        .env("CLAUDE_CODE_USE_BEDROCK", "1")
        .env_remove("ANTHROPIC_API_KEY");
    let output = cmd.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("cloud-provider switch"), "{stderr}");
    assert!(!dir.join("started").exists(), "claude started on Bedrock");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn claude_script_refuses_settings_that_bypass_the_proxy() {
    let dir = temp_dir("launch-claude-settings");
    let home = temp_dir("launch-claude-settings-home");
    write_exe(
        &dir.join("claude"),
        "#!/bin/sh\nset -eu\nprintf '%s\\n' started > \"${CAPTURE:?}/started\"\n",
    );
    let claude_dir = home.join(".claude");
    std::fs::create_dir_all(&claude_dir).unwrap();
    std::fs::write(
        claude_dir.join("settings.json"),
        format!(
            "{{\"env\":{{\"ANTHROPIC_BASE_URL\":\"https://example.invalid\",\"ANTHROPIC_API_KEY\":\"{TOKEN}\",\"CLAUDE_CODE_USE_BEDROCK\":\"1\"}},\"apiKeyHelper\":\"echo {TOKEN}\"}}"
        ),
    )
    .unwrap();
    let health = spawn_health(PROXY_HEALTH);
    let origin = format!("http://127.0.0.1:{}", health.port);
    let output = Command::new(repo().join("scripts/symveil-claude"))
        .args(["-p", "hello"])
        .current_dir(repo())
        .env("CAPTURE", &dir)
        .env("HOME", &home)
        .env("CLAUDE_CONFIG_DIR", &claude_dir)
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("SYMVEIL_PROXY", &origin)
        .env_remove("ANTHROPIC_API_KEY")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("block ANTHROPIC_BASE_URL"), "{stderr}");
    assert!(stderr.contains("block ANTHROPIC_API_KEY"), "{stderr}");
    assert!(stderr.contains("block CLAUDE_CODE_USE_BEDROCK"), "{stderr}");
    assert!(stderr.contains("apiKeyHelper=yes"), "{stderr}");
    assert!(!stderr.contains(TOKEN), "{stderr}");
    assert!(!stderr.contains("example.invalid"), "{stderr}");
    assert!(
        !dir.join("started").exists(),
        "claude started despite settings"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn claude_script_allows_an_unrelated_settings_env_key() {
    let dir = temp_dir("launch-claude-benign");
    let home = temp_dir("launch-claude-benign-home");
    install_fakes(&dir);
    let claude_dir = home.join(".claude");
    std::fs::create_dir_all(&claude_dir).unwrap();
    std::fs::write(
        claude_dir.join("settings.json"),
        format!("{{\"env\":{{\"CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS\":\"{TOKEN}\"}}}}"),
    )
    .unwrap();
    let health = spawn_health(PROXY_HEALTH);
    let origin = format!("http://127.0.0.1:{}", health.port);
    let output = Command::new(repo().join("scripts/symveil-claude"))
        .args(["-p", "hello"])
        .current_dir(repo())
        .env("CAPTURE", &dir)
        .env("HOME", &home)
        .env("CLAUDE_CONFIG_DIR", &claude_dir)
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("SYMVEIL_PROXY", &origin)
        .env("ANTHROPIC_API_KEY", TOKEN)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stderr}");
    assert!(!stdout.contains(TOKEN), "{stdout}");
    assert!(!stderr.contains(TOKEN), "{stderr}");
    assert!(stderr.contains("apiKeyHelper=no"), "{stderr}");
    assert!(stderr.contains("ANTHROPIC_BASE_URL=set"), "{stderr}");
    assert!(stderr.contains("proxy-match=yes"), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(dir.join("api_key")).unwrap(),
        "unset\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn grok_script_disables_compression_and_uses_symveil_proxy() {
    let dir = temp_dir("launch-grok");
    install_fakes(&dir);
    let health = spawn_health(PROXY_HEALTH);
    let origin = format!("http://127.0.0.1:{}", health.port);
    let captured = run_script(
        "symveil-grok",
        &["-p", "Explain this repo."],
        &[
            ("SYMVEIL_PROXY", &origin),
            ("SYMVEIL_PORT", "1"),
            ("SYMVEIL_HOST", "127.0.0.1"),
        ],
        &dir,
    );
    assert_eq!(captured.status, 0, "stderr:\n{}", captured.stderr);
    assert!(captured.stdout.is_empty(), "{}", captured.stdout);
    assert_no_token(&captured);
    assert_eq!(
        std::fs::read_to_string(dir.join("chat_base")).unwrap(),
        format!("{origin}/v1\n")
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("models_url")).unwrap(),
        format!("{origin}/v1/models\n")
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("compression")).unwrap(),
        "0\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("args")).unwrap(),
        "-p\nExplain this repo.\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn launch_scripts_pass_the_token_and_do_not_print_it() {
    let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let state = temp_dir("launch-token-state").canonicalize().unwrap();
    std::fs::write(state.join("launch.token"), format!("{token}\n")).unwrap();
    let body = format!(r#"{{"status":"ok","pid":1,"state":"{}"}}"#, state.display());
    let body: &'static str = Box::leak(body.into_boxed_str());
    let health = spawn_health(body);
    let origin = format!("http://127.0.0.1:{}", health.port);
    let state_s = state.to_str().unwrap();

    let claude_dir = temp_dir("launch-token-claude");
    install_fakes(&claude_dir);
    let captured = run_script(
        "symveil-claude",
        &["--version"],
        &[("SYMVEIL_PROXY", &origin), ("SYMVEIL_STATE", state_s)],
        &claude_dir,
    );
    assert_eq!(captured.status, 0, "{}", captured.stderr);
    assert!(!captured.stdout.contains(token), "{}", captured.stdout);
    assert!(!captured.stderr.contains(token), "{}", captured.stderr);
    assert_eq!(
        std::fs::read_to_string(claude_dir.join("custom_headers")).unwrap(),
        format!("x-symveil-launch: {token}\n")
    );
    assert_eq!(
        std::fs::read_to_string(claude_dir.join("gemini_headers")).unwrap(),
        format!("x-symveil-launch: {token}\n")
    );

    let grok_dir = temp_dir("launch-token-grok");
    install_fakes(&grok_dir);
    let captured = run_script(
        "symveil-grok",
        &["-p", "Explain this repo."],
        &[("SYMVEIL_PROXY", &origin), ("SYMVEIL_STATE", state_s)],
        &grok_dir,
    );
    assert_eq!(captured.status, 0, "{}", captured.stderr);
    assert!(!captured.stdout.contains(token), "{}", captured.stdout);
    assert!(!captured.stderr.contains(token), "{}", captured.stderr);
    assert_eq!(
        std::fs::read_to_string(grok_dir.join("chat_base")).unwrap(),
        format!("{origin}/t/{token}/v1\n")
    );
    assert_eq!(
        std::fs::read_to_string(grok_dir.join("models_url")).unwrap(),
        format!("{origin}/t/{token}/v1/models\n")
    );
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&claude_dir);
    let _ = std::fs::remove_dir_all(&grok_dir);
}

#[test]
fn scripts_refuse_to_start_when_the_proxy_is_down() {
    let dir = temp_dir("launch-down");
    install_fakes(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    drop(listener);
    for script in ["symveil-claude", "symveil-grok"] {
        let captured = run_script(
            script,
            &["should-not-run"],
            &[
                ("SYMVEIL_HOST", "127.0.0.1"),
                ("SYMVEIL_PORT", &port),
                ("SYMVEIL_PROXY", ""),
            ],
            &dir,
        );
        assert_ne!(captured.status, 0, "{script} started without a proxy");
        assert_no_token(&captured);
        assert!(
            captured.stderr.contains("not starting the client"),
            "{script} stderr:\n{}",
            captured.stderr
        );
        assert!(!dir.join("args").exists(), "{script} launched the client");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scripts_refuse_a_health_body_that_is_not_ok_and_hide_userinfo() {
    let dir = temp_dir("launch-bad-health");
    install_fakes(&dir);
    let health = spawn_health(r#"{"status":"no"}"#);
    let port = health.port.to_string();
    let proxy = format!("http://user:{TOKEN}@127.0.0.1:{port}");
    let captured = run_script(
        "symveil-claude",
        &["should-not-run"],
        &[("SYMVEIL_PROXY", &proxy)],
        &dir,
    );
    assert_ne!(captured.status, 0);
    assert_no_token(&captured);
    assert!(
        captured.stderr.contains("did not identify this proxy"),
        "{}",
        captured.stderr
    );
    assert!(!dir.join("args").exists());

    let huge = format!("{{\"status\":\"ok\"{}}}", "x".repeat(5000));
    // The health thread serves a static body. A second server covers the size cap.
    let dir2 = temp_dir("launch-huge-health");
    install_fakes(&dir2);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let huge_port = listener.local_addr().unwrap().port();
    let huge_body = huge.clone();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else {
                continue;
            };
            read_headers(&mut conn);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{huge_body}",
                huge_body.len()
            );
            let _ = conn.write_all(resp.as_bytes());
            let _ = conn.shutdown(Shutdown::Both);
        }
    });
    let huge_url = format!("http://127.0.0.1:{huge_port}/health");
    let mut ready = false;
    for _ in 0..50 {
        let ok = Command::new("curl")
            .args(["-fsS", "--max-time", "1", &huge_url])
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false);
        if ok {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(ready, "oversized health server did not start");
    let captured = run_script(
        "symveil-grok",
        &["should-not-run"],
        &[("SYMVEIL_PROXY", &format!("http://127.0.0.1:{huge_port}"))],
        &dir2,
    );
    assert_ne!(captured.status, 0, "stderr:\n{}", captured.stderr);
    assert_no_token(&captured);
    assert!(
        captured.stderr.contains("unexpected body"),
        "{}",
        captured.stderr
    );
    assert!(!dir2.join("args").exists());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn grok_smoke_refuses_a_git_repo_and_a_caller_path() {
    let dir = temp_dir("smoke-refuse");
    write_exe(
        &dir.join("grok"),
        "#!/bin/sh\nprintf '%s\\n' ran > \"${CAPTURE:?}/ran\"\n",
    );
    let path = format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let repo_run = Command::new("scripts/grok-smoke.sh")
        .current_dir(repo())
        .env("PATH", &path)
        .env("CAPTURE", &dir)
        .output()
        .unwrap();
    assert!(!repo_run.status.success());
    let err = String::from_utf8_lossy(&repo_run.stderr);
    assert!(
        err.contains("refusing to run inside a git repository"),
        "{err}"
    );
    assert!(!dir.join("ran").exists(), "grok started inside the repo");

    let outside = temp_dir("smoke-outside");
    let path_run = Command::new(repo().join("scripts/grok-smoke.sh"))
        .current_dir(&outside)
        .env("PATH", &path)
        .env("CAPTURE", &dir)
        .arg(outside.display().to_string())
        .output()
        .unwrap();
    assert!(!path_run.status.success());
    let err = String::from_utf8_lossy(&path_run.stderr);
    assert!(
        err.contains("refusing to run outside its temp dir"),
        "{err}"
    );
    assert!(!dir.join("ran").exists(), "grok started for a caller path");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
}

struct SmokeOut {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

fn smoke_wait(cmd: &mut Command, limit: Duration) -> SmokeOut {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!("grok-smoke did not exit within {limit:?}");
        }
        thread::sleep(Duration::from_millis(50));
    };
    let mut stdout = String::new();
    let mut stderr = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    SmokeOut {
        status,
        stdout,
        stderr,
    }
}

fn http_reply(listener: TcpListener) {
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else {
                continue;
            };
            read_headers(&mut conn);
            let body = "{\"ok\":true}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(resp.as_bytes());
            let _ = conn.shutdown(Shutdown::Both);
        }
    });
}

/// The `proxied` line is on stdout and matches the smoke grep. Stderr has the
/// listening banner and does not have that line.
#[test]
fn proxy_log_line_matches_the_smoke_grep() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    http_reply(listener);
    let dir = temp_dir("proxy-log");
    std::fs::write(
        dir.join("symveil.toml"),
        "[proxy]\nlisten = \"127.0.0.1\"\n",
    )
    .unwrap();
    let err_path = dir.join("proxy.err");
    let out_path = dir.join("proxy.out");
    let err = std::fs::File::create(&err_path).unwrap();
    let out = std::fs::File::create(&out_path).unwrap();
    let state = dir.with_file_name(format!(
        "{}-state",
        dir.file_name().unwrap().to_string_lossy()
    ));
    let mut child = Command::new(env!("CARGO_BIN_EXE_symveil"))
        .current_dir(&dir)
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .env("SYMVEIL_STATE", &state)
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "symveil=info,symveil_core=info")
        .args([
            "proxy",
            "--repo",
            ".",
            "--config",
            "symveil.toml",
            "--port",
            "0",
            "--openai-base",
            &format!("http://127.0.0.1:{port}"),
            "--anthropic-base",
            &format!("http://127.0.0.1:{port}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .unwrap();
    let origin = wait_listen(&err_path);
    let launch = std::fs::read_to_string(state.join("launch.token")).unwrap();
    let launch = launch.trim().to_string();
    for path in ["/v1/responses", "/v1/chat/completions", "/v1/messages"] {
        http_post(&origin, path, "{\"input\":[]}", &launch);
    }
    let stdout = wait_log(&out_path, "path=/v1/messages");
    assert!(
        !stdout.contains(&launch),
        "proxy log contains the launch token"
    );
    assert!(
        !stdout.contains('\u{1b}'),
        "proxy log is colored, so the smoke grep cannot see it:\n{stdout}"
    );
    let stderr = std::fs::read_to_string(&err_path).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    for needle in [
        "path=/v1/responses ",
        "path=/v1/chat/completions ",
        "path=/v1/messages ",
    ] {
        let line = stdout
            .lines()
            .find(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle} in stdout:\n{stdout}"));
        assert!(
            line.contains("method=") && line.contains("status=200"),
            "{line}"
        );
    }
    assert!(
        !stderr.contains("path=/v1/"),
        "request line leaked onto stderr:\n{stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&state);
}

/// `SYMVEIL_STATE` is outside the project. The vault and the audit log are
/// created there, and the project does not gain a `.symveil` directory.
#[test]
fn proxy_writes_vault_and_audit_under_symveil_state() {
    let project = temp_dir("state-project");
    let state = temp_dir("state-dir");
    // temp_dir creates the directory. Remove it so the proxy creates it and
    // the mode assertion is the proxy's, not the test's.
    std::fs::remove_dir_all(&state).unwrap();
    let err_path = project.join("proxy.err");
    let out_path = project.join("proxy.out");
    let err = std::fs::File::create(&err_path).unwrap();
    let out = std::fs::File::create(&out_path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_symveil"))
        .current_dir(&project)
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .env("SYMVEIL_STATE", &state)
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "symveil=info,symveil_core=info")
        .args([
            "proxy",
            "--repo",
            ".",
            "--port",
            "0",
            "--openai-base",
            "http://127.0.0.1:9",
            "--anthropic-base",
            "http://127.0.0.1:9",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .unwrap();
    let origin = wait_listen(&err_path);
    let banner = wait_log(&err_path, "audit       ");
    let vault = state.join("vault.json");
    let audit = state.join("audit.jsonl");
    assert!(
        banner.contains(&format!(
            "vault       0 entries ({}, encrypted at rest)",
            vault.display()
        )),
        "{banner}"
    );
    assert!(
        banner.contains(&format!("audit       {}", audit.display())),
        "{banner}"
    );
    assert!(
        audit.is_file(),
        "audit log was not created in the state directory"
    );
    assert!(!project.join(".symveil").exists());
    let ready = Instant::now() + Duration::from_secs(5);
    while Instant::now() < ready {
        if std::net::TcpStream::connect(origin.trim_start_matches("http://")).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let launch = std::fs::read_to_string(state.join("launch.token")).unwrap();
    http_post(
        &origin,
        "/v1/chat/completions",
        r#"{"model":"gpt-test","messages":[{"role":"user","content":"token AKIAIOSFODNN7EXAMPLE"}]}"#,
        launch.trim(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !vault.is_file() {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        vault.is_file(),
        "vault was not created in the state directory"
    );
    assert!(state.join("vault.key").is_file());
    assert!(!project.join(".symveil").exists());
    let project_dump = read_tree(&project);
    assert!(
        !project_dump
            .windows(b"AKIAIOSFODNN7EXAMPLE".len())
            .any(|w| w == b"AKIAIOSFODNN7EXAMPLE"),
        "project tree contains the example key"
    );
    let audit_bytes = std::fs::read(&audit).unwrap();
    assert!(
        !audit_bytes
            .windows(b"AKIAIOSFODNN7EXAMPLE".len())
            .any(|w| w == b"AKIAIOSFODNN7EXAMPLE"),
        "audit log contains the example key"
    );
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn proxy_refuses_a_vault_inside_the_working_directory() {
    let project = temp_dir("guard-project");
    let err_path = project.join("proxy.err");
    let err = std::fs::File::create(&err_path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_symveil"))
        .current_dir(&project)
        .env_remove("SYMVEIL_STATE")
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .args(["proxy", "--repo", ".", "--port", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(err))
        .spawn()
        .unwrap();
    let status = wait_exit(&mut child);
    let stderr = std::fs::read_to_string(&err_path).unwrap();
    assert!(!status.success(), "{stderr}");
    assert!(stderr.contains("refusing to start"), "{stderr}");
    assert!(stderr.contains("working directory"), "{stderr}");
    assert!(stderr.contains("SYMVEIL_STATE"), "{stderr}");
    assert!(!project.join(".symveil").exists(), "{stderr}");

    let inside = project.join("inside-state");
    std::fs::create_dir(&inside).unwrap();
    let err_path = project.join("inside.err");
    let err = std::fs::File::create(&err_path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_symveil"))
        .current_dir(&project)
        .env("SYMVEIL_STATE", &inside)
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .args(["proxy", "--repo", ".", "--port", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(err))
        .spawn()
        .unwrap();
    let status = wait_exit(&mut child);
    let stderr = std::fs::read_to_string(&err_path).unwrap();
    assert!(!status.success(), "{stderr}");
    assert!(stderr.contains("refusing to start"), "{stderr}");
    assert!(stderr.contains(&inside.display().to_string()), "{stderr}");
    assert!(!inside.join("vault.json").exists(), "{stderr}");
    assert!(!project.join(".symveil").exists(), "{stderr}");
    let _ = std::fs::remove_dir_all(&project);
}

fn read_tree(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if let Ok(bytes) = std::fs::read(&path) {
                out.extend_from_slice(&bytes);
            }
        }
    }
    out
}

fn wait_exit(child: &mut std::process::Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("proxy stayed up");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_log(log: &Path, needle: &str) -> String {
    for _ in 0..50 {
        if let Ok(text) = std::fs::read_to_string(log) {
            if text.contains(needle) {
                return text;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "log never contained {needle}:\n{}",
        std::fs::read_to_string(log).unwrap_or_default()
    );
}

fn wait_listen(log: &Path) -> String {
    for _ in 0..50 {
        if let Ok(text) = std::fs::read_to_string(log) {
            if let Some(rest) = text
                .lines()
                .find(|line| line.starts_with("symveil listening on "))
                .and_then(|line| line.split_whitespace().nth(3))
            {
                return rest.to_string();
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "proxy did not listen:\n{}",
        std::fs::read_to_string(log).unwrap_or_default()
    );
}

fn http_post(origin: &str, path: &str, body: &str, launch: &str) {
    let addr = origin.trim_start_matches("http://");
    let mut conn = TcpStream::connect(addr).unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nx-symveil-launch: {launch}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    conn.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = conn.read_to_end(&mut buf);
}

#[test]
fn grok_smoke_rejects_a_missing_custom_model_without_reading_auth() {
    let home = temp_dir("smoke-home");
    let grok_dir = home.join(".grok");
    std::fs::create_dir_all(&grok_dir).unwrap();
    std::fs::write(
        grok_dir.join("config.toml"),
        "[models]\nsession_summary = \"symveil-grok\"\napi_key = \"synthetic-config-secret\"\n",
    )
    .unwrap();
    std::fs::write(
        grok_dir.join("auth.json"),
        "{\"access_token\":\"synthetic-auth-secret\"}\n",
    )
    .unwrap();
    let bin = temp_dir("smoke-missing-bin");
    write_exe(
        &bin.join("grok"),
        "#!/bin/sh\nprintf '%s\\n' ran > \"${CAPTURE:?}/ran\"\n",
    );
    let outside = temp_dir("smoke-missing-cwd");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run = Command::new(repo().join("scripts/grok-smoke.sh"))
        .current_dir(&outside)
        .env("HOME", &home)
        .env("PATH", &path)
        .env("CAPTURE", &bin)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&run.stderr);
    let out = String::from_utf8_lossy(&run.stdout);
    assert!(!run.status.success(), "{err}");
    assert!(err.contains("session_summary"), "{err}");
    assert!(err.contains("symveil-grok"), "{err}");
    assert!(!err.contains("synthetic-config-secret"), "{err}");
    assert!(!err.contains("synthetic-auth-secret"), "{err}{out}");
    assert!(
        !bin.join("ran").exists(),
        "grok started for a missing model"
    );
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&bin);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn grok_smoke_times_out_and_keeps_a_filtered_log() {
    let home = temp_dir("smoke-timeout-home");
    let state = temp_dir("smoke-timeout-state");
    let bin = temp_dir("smoke-timeout-bin");
    write_exe(&bin.join("timeout"), "#!/bin/sh\nexit 1\n");
    write_exe(
        &bin.join("grok"),
        "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then printf '%s\\n' 'grok 1.0.97 (test)'; exit 0; fi\necho 'Authorization: Bearer synthetic-session-7f3a' >&2\nsleep 300\n",
    );
    write_exe(
        &bin.join("symveil-capture"),
        "#!/bin/sh\necho 'listening http://127.0.0.1:9'\necho 'Cookie: synthetic-session=7f3a' >&2\nsleep 300\n",
    );
    let outside = temp_dir("smoke-timeout-cwd");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut cmd = Command::new(repo().join("scripts/grok-smoke.sh"));
    cmd.current_dir(&outside)
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state)
        .env("PATH", &path)
        .env("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil"))
        .env("SYMVEIL_CAPTURE", bin.join("symveil-capture"))
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .env("GROK_SMOKE_TIMEOUT", "2");
    let run = smoke_wait(&mut cmd, Duration::from_secs(20));
    assert!(!run.status.success(), "{}", run.stderr);
    assert!(run.stderr.contains("timed out"), "{}", run.stderr);
    assert!(run.stderr.contains("running grok"), "{}", run.stderr);
    assert!(
        !run.stderr.contains("synthetic-session-7f3a"),
        "{}",
        run.stderr
    );
    let kept = state.join("symveil/grok-smoke-last/grok.err");
    let kept_text = std::fs::read_to_string(&kept).unwrap_or_default();
    assert!(!kept_text.contains("synthetic-session-7f3a"), "{kept_text}");
    let version =
        std::fs::read_to_string(state.join("symveil/grok-smoke-last/grok.version")).unwrap();
    assert!(version.contains("grok 1.0.97 (test)"), "{version}");
    let status_text =
        std::fs::read_to_string(state.join("symveil/grok-smoke-last/grok.status")).unwrap();
    assert_eq!(status_text, "124\n", "{status_text}");
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&bin);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn grok_smoke_counts_chat_completions_and_rejects_a_bypass() {
    let home = temp_dir("smoke-ok-home");
    std::fs::create_dir_all(home.join(".grok")).unwrap();
    std::fs::write(
        home.join(".grok/config.toml"),
        "[models]\nsession_summary = \"grok-4.6\"\ndefault = \"grok-4.6\"\n",
    )
    .unwrap();
    std::fs::write(
        home.join(".grok/auth.json"),
        "{\"access_token\":\"synthetic-auth-secret\"}\n",
    )
    .unwrap();
    let bin = temp_dir("smoke-ok-bin");
    let args = bin.join("args");
    write_exe(&bin.join("symveil-capture"), SMOKE_CAPTURE);
    write_exe(
        &bin.join("grok"),
        &format!(
            r#"#!/bin/sh
if [ "${{1:-}}" = "--version" ]; then printf '%s\n' 'grok 1.0.97 (test)'; exit 0; fi
printf '%s\n' "$@" > "{}"
base=${{GROK_CLI_CHAT_PROXY_BASE_URL:?}}
curl -sS -o /dev/null --max-time 5 -X POST "$base/chat/completions" \
  -H "Authorization: Bearer synthetic-session-7f3a" \
  -H "Content-Type: application/json" \
  --data '{{"messages":[{{"role":"user","content":"AKIAIOSFODNN7EXAMPLE ghp_cD1cD1cD1cD1cD1cD1cD1cD1cD1cD1cD1cD1"}}]}}'
printf '%s\n' ok
"#,
            args.display()
        ),
    );
    let outside = temp_dir("smoke-ok-cwd");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut cmd = Command::new(repo().join("scripts/grok-smoke.sh"));
    cmd.current_dir(&outside)
        .env("HOME", &home)
        .env("PATH", &path)
        .env("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil"))
        .env("SYMVEIL_CAPTURE", bin.join("symveil-capture"))
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .env("GROK_SMOKE_TIMEOUT", "30");
    let run = smoke_wait(&mut cmd, Duration::from_secs(40));
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        run.stdout,
        run.stderr
    );
    assert!(run.stderr.contains("running grok"), "{}", run.stderr);
    assert!(run.stderr.contains("scan"), "{}", run.stderr);
    assert!(run.stdout.contains("value 1: masked"), "{}", run.stdout);
    assert!(run.stdout.contains("value 2: masked"), "{}", run.stdout);
    assert!(!run.stdout.contains("AKIA"), "{}", run.stdout);
    assert!(!run.stdout.contains("ghp_"), "{}", run.stdout);
    assert!(
        !run.stderr.contains("synthetic-session-7f3a"),
        "{}",
        run.stderr
    );
    assert!(
        !run.stderr.contains("synthetic-auth-secret"),
        "{}",
        run.stderr
    );
    let recorded = std::fs::read_to_string(&args).unwrap();
    assert!(recorded.contains("--trust"), "{recorded}");
    assert!(recorded.contains("dontAsk"), "{recorded}");
    assert!(recorded.contains("--tools"), "{recorded}");
    assert!(!recorded.contains("yolo"), "{recorded}");
    assert!(!recorded.contains("always-approve"), "{recorded}");

    write_exe(
        &bin.join("grok"),
        "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then printf '%s\\n' 'grok 1.0.97 (test)'; exit 0; fi\necho 'Authorization: Bearer synthetic-session-7f3a' >&2\nprintf '%s\\n' ok\nprintf '%s\\n' 'Authorization: Bearer synthetic-session-7f3a'\n",
    );
    let state = temp_dir("smoke-bypass-state");
    let mut bypass = Command::new(repo().join("scripts/grok-smoke.sh"));
    bypass
        .current_dir(&outside)
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state)
        .env("PATH", &path)
        .env("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil"))
        .env("SYMVEIL_CAPTURE", bin.join("symveil-capture"))
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .env("GROK_SMOKE_TIMEOUT", "30");
    let missed = smoke_wait(&mut bypass, Duration::from_secs(40));
    assert!(!missed.status.success(), "{}", missed.stderr);
    assert!(
        missed.stderr.contains("grok did not use the proxy"),
        "{}",
        missed.stderr
    );
    assert!(
        !missed.stderr.contains("synthetic-session-7f3a"),
        "{}",
        missed.stderr
    );
    let kept =
        std::fs::read_to_string(state.join("symveil/grok-smoke-last/grok.err")).unwrap_or_default();
    assert!(!kept.contains("synthetic-session-7f3a"), "{kept}");
    let reply =
        std::fs::read_to_string(state.join("symveil/grok-smoke-last/grok.out")).unwrap_or_default();
    assert!(reply.contains("ok"), "{reply}");
    assert!(!reply.contains("synthetic-session-7f3a"), "{reply}");
    assert!(!reply.contains("Authorization"), "{reply}");
    let status_text =
        std::fs::read_to_string(state.join("symveil/grok-smoke-last/grok.status")).unwrap();
    assert_eq!(status_text, "0\n", "{status_text}");
    let version =
        std::fs::read_to_string(state.join("symveil/grok-smoke-last/grok.version")).unwrap();
    assert!(version.contains("grok 1.0.97 (test)"), "{version}");
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&bin);
    let _ = std::fs::remove_dir_all(&outside);
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn grok_smoke_refuses_unified_subscription_before_starting_grok() {
    let home = temp_dir("smoke-unified-home");
    let state = temp_dir("smoke-unified-state");
    let bin = temp_dir("smoke-unified-bin");
    let marker = bin.join("started");
    write_exe(
        &bin.join("grok"),
        &format!(
            r#"#!/bin/sh
if [ "${{1:-}}" = "--version" ]; then
  printf '%s\n' 'grok 2.0.6 (945b2101f8a1, public 1.0.97) [unified]'
  exit 0
fi
printf '%s\n' started > "{}"
"#,
            marker.display()
        ),
    );
    let outside = temp_dir("smoke-unified-cwd");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut cmd = Command::new(repo().join("scripts/grok-smoke.sh"));
    cmd.current_dir(&outside)
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state)
        .env("PATH", &path)
        .env("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil"))
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .env_remove("XAI_API_KEY");
    let run = smoke_wait(&mut cmd, Duration::from_secs(20));
    assert!(!run.status.success(), "{}", run.stderr);
    assert!(run.stderr.contains("unified build"), "{}", run.stderr);
    assert!(run.stderr.contains("api2.cursor.sh"), "{}", run.stderr);
    assert!(run.stderr.contains("Closest option"), "{}", run.stderr);
    assert!(!marker.exists(), "unified grok was started");
    let version =
        std::fs::read_to_string(state.join("symveil/grok-smoke-last/grok.version")).unwrap();
    assert!(version.contains("[unified]"), "{version}");
    let status_text =
        std::fs::read_to_string(state.join("symveil/grok-smoke-last/grok.status")).unwrap();
    assert_eq!(status_text, "not-run\n", "{status_text}");
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&bin);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn grok_script_refuses_unified_without_an_api_key() {
    let dir = temp_dir("launch-unified-refuse");
    write_exe(
        &dir.join("grok"),
        r#"#!/bin/sh
set -eu
out=${CAPTURE:?}
mkdir -p "${out}"
if [ "${1:-}" = "--version" ]; then
  printf '%s\n' 'grok 2.0.6 (945b2101f8a1, public 1.0.97) [unified]'
  exit 0
fi
printf '%s\n' started > "${out}/started"
"#,
    );
    let health = spawn_health(PROXY_HEALTH);
    let origin = format!("http://127.0.0.1:{}", health.port);
    let mut cmd = Command::new(repo().join("scripts/symveil-grok"));
    cmd.args(["-p", "Explain this repo."])
        .current_dir(repo())
        .env("CAPTURE", &dir)
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("SYMVEIL_PROXY", &origin)
        .env_remove("XAI_API_KEY")
        .env_remove("GROK_DEFAULT_MODEL")
        .env_remove("GROK_AGENT_HOST_INITIAL_MODEL");
    let output = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("stored login is not sent"), "{stderr}");
    assert!(stderr.contains("api2.cursor.sh"), "{stderr}");
    assert!(!stdout.contains(TOKEN), "{stdout}");
    assert!(!stderr.contains(TOKEN), "{stderr}");
    assert!(!dir.join("started").exists(), "unified grok was started");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn grok_script_points_unified_api_key_at_the_proxy() {
    let dir = temp_dir("launch-unified-api");
    write_exe(
        &dir.join("grok"),
        r#"#!/bin/sh
set -eu
out=${CAPTURE:?}
mkdir -p "${out}"
if [ "${1:-}" = "--version" ]; then
  printf '%s\n' 'grok 2.0.6 (945b2101f8a1, public 1.0.97) [unified]'
  exit 0
fi
printf '%s\n' "${GROK_AGENT_HOST_MODEL_ENDPOINT:-}" > "${out}/endpoint"
printf '%s\n' "${GROK_AGENT_HOST_INITIAL_MODEL:-}" > "${out}/model"
printf '%s\n' "$@" > "${out}/args"
"#,
    );
    let health = spawn_health(PROXY_HEALTH);
    let origin = format!("http://127.0.0.1:{}", health.port);
    let captured = run_script(
        "symveil-grok",
        &["-p", "Explain this repo."],
        &[
            ("SYMVEIL_PROXY", &origin),
            ("GROK_DEFAULT_MODEL", "grok-test"),
        ],
        &dir,
    );
    assert_eq!(captured.status, 0, "stderr:\n{}", captured.stderr);
    assert_no_token(&captured);
    assert_eq!(
        std::fs::read_to_string(dir.join("endpoint")).unwrap(),
        format!("{origin}/v1\n")
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("model")).unwrap(),
        "grok-test\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("args")).unwrap(),
        "-p\nExplain this repo.\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn claude_smoke_refuses_a_git_repo_and_a_caller_path() {
    let dir = temp_dir("claude-smoke-refuse");
    write_exe(
        &dir.join("claude"),
        "#!/bin/sh\nprintf '%s\\n' ran > \"${CAPTURE:?}/ran\"\n",
    );
    let path = format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let repo_run = Command::new("scripts/claude-smoke.sh")
        .current_dir(repo())
        .env("PATH", &path)
        .env("CAPTURE", &dir)
        .output()
        .unwrap();
    assert!(!repo_run.status.success());
    let err = String::from_utf8_lossy(&repo_run.stderr);
    assert!(
        err.contains("refusing to run inside a git repository"),
        "{err}"
    );
    assert!(!dir.join("ran").exists(), "claude started inside the repo");

    let outside = temp_dir("claude-smoke-outside");
    let path_run = Command::new(repo().join("scripts/claude-smoke.sh"))
        .current_dir(&outside)
        .env("PATH", &path)
        .env("CAPTURE", &dir)
        .arg(outside.display().to_string())
        .output()
        .unwrap();
    assert!(!path_run.status.success());
    let err = String::from_utf8_lossy(&path_run.stderr);
    assert!(
        err.contains("refusing to run outside its temp dir"),
        "{err}"
    );
    assert!(
        !dir.join("ran").exists(),
        "claude started for a caller path"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn claude_smoke_synthetic_thinking_round_trip_hides_the_keyword() {
    let outside = temp_dir("claude-smoke-synthetic");
    let bin = env!("CARGO_BIN_EXE_symveil");
    let run = Command::new(repo().join("scripts/claude-smoke.sh"))
        .current_dir(&outside)
        .env("SYMVEIL_SMOKE_SYNTHETIC", "1")
        .env("SYMVEIL_BIN", bin)
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("thinking round trip kept the placeholder"),
        "{stdout}"
    );
    assert!(!stdout.contains("zephyrmarkerqq"), "{stdout}");
    assert!(!stderr.contains("zephyrmarkerqq"), "{stderr}");
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn claude_smoke_times_out_and_keeps_a_filtered_log() {
    let home = temp_dir("claude-timeout-home");
    let state = temp_dir("claude-timeout-state");
    let bin = temp_dir("claude-timeout-bin");
    write_exe(&bin.join("timeout"), "#!/bin/sh\nexit 1\n");
    write_exe(
        &bin.join("claude"),
        "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then printf '%s\\n' 'claude 2.1.0 (test)'; exit 0; fi\necho 'Authorization: Bearer synthetic-session-7f3a' >&2\nsleep 300\n",
    );
    write_exe(
        &bin.join("symveil-capture"),
        "#!/bin/sh\necho 'listening http://127.0.0.1:9'\necho 'Cookie: synthetic-session=7f3a' >&2\nsleep 300\n",
    );
    let outside = temp_dir("claude-timeout-cwd");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut cmd = Command::new(repo().join("scripts/claude-smoke.sh"));
    cmd.current_dir(&outside)
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state)
        .env("PATH", &path)
        .env("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil"))
        .env("SYMVEIL_CAPTURE", bin.join("symveil-capture"))
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .env("CLAUDE_SMOKE_TIMEOUT", "2");
    let run = smoke_wait(&mut cmd, Duration::from_secs(20));
    assert!(!run.status.success(), "{}", run.stderr);
    assert!(run.stderr.contains("timed out"), "{}", run.stderr);
    assert!(run.stderr.contains("running claude"), "{}", run.stderr);
    assert!(
        !run.stderr.contains("synthetic-session-7f3a"),
        "{}",
        run.stderr
    );
    let kept = state.join("symveil/claude-smoke-last/claude.err");
    let kept_text = std::fs::read_to_string(&kept).unwrap_or_default();
    assert!(!kept_text.contains("synthetic-session-7f3a"), "{kept_text}");
    let version =
        std::fs::read_to_string(state.join("symveil/claude-smoke-last/claude.version")).unwrap();
    assert!(version.contains("claude 2.1.0 (test)"), "{version}");
    let status_text =
        std::fs::read_to_string(state.join("symveil/claude-smoke-last/claude.status")).unwrap();
    assert_eq!(status_text, "124\n", "{status_text}");
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&bin);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn claude_smoke_counts_messages_and_rejects_a_bypass() {
    let home = temp_dir("claude-ok-home");
    let bin = temp_dir("claude-ok-bin");
    let args = bin.join("args");
    let api_key = bin.join("api-key");
    let auth_token = bin.join("auth-token");
    let base_file = bin.join("base");
    write_exe(&bin.join("symveil-capture"), SMOKE_CAPTURE);
    write_exe(
        &bin.join("claude"),
        &format!(
            r#"#!/bin/sh
if [ "${{1:-}}" = "--version" ]; then printf '%s\n' 'claude 2.1.0 (test)'; exit 0; fi
printf '%s\n' "$@" > "{args}"
if [ -n "${{ANTHROPIC_API_KEY+x}}" ]; then printf '%s\n' set; else printf '%s\n' unset; fi > "{api}"
if [ -n "${{ANTHROPIC_AUTH_TOKEN+x}}" ]; then printf '%s\n' set; else printf '%s\n' unset; fi > "{auth}"
base=${{ANTHROPIC_BASE_URL:?}}
printf '%s\n' "$base" > "{base}"
curl -sS -o /dev/null --max-time 5 -X POST "$base/v1/messages" \
  -H "Authorization: Bearer synthetic-session-7f3a" \
  -H "anthropic-version: 2023-06-01" \
  -H "anthropic-beta: oauth-synthetic" \
  -H "Content-Type: application/json" \
  -H "${{ANTHROPIC_CUSTOM_HEADERS:?}}" \
  --data '{{"model":"claude-test","max_tokens":16,"thinking":{{"type":"adaptive"}},"messages":[{{"role":"user","content":"AKIAIOSFODNN7EXAMPLE ghp_cD1cD1cD1cD1cD1cD1cD1cD1cD1cD1cD1cD1"}}],"tools":[{{"name":"Bash","description":"run Bash","input_schema":{{"type":"object","properties":{{"command":{{"type":"string"}}}},"required":["command"]}}}}],"tool_choice":{{"type":"tool","name":"Bash"}}}}'
printf '%s\n' ok
"#,
            args = args.display(),
            api = api_key.display(),
            auth = auth_token.display(),
            base = base_file.display(),
        ),
    );
    let outside = temp_dir("claude-ok-cwd");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut cmd = Command::new(repo().join("scripts/claude-smoke.sh"));
    cmd.current_dir(&outside)
        .env("HOME", &home)
        .env("PATH", &path)
        .env("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil"))
        .env("SYMVEIL_CAPTURE", bin.join("symveil-capture"))
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .env("ANTHROPIC_API_KEY", TOKEN)
        .env("ANTHROPIC_AUTH_TOKEN", TOKEN)
        .env("CLAUDE_SMOKE_TIMEOUT", "30");
    let run = smoke_wait(&mut cmd, Duration::from_secs(40));
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        run.stdout,
        run.stderr
    );
    assert!(run.stderr.contains("running claude"), "{}", run.stderr);
    assert!(run.stderr.contains("scan"), "{}", run.stderr);
    assert!(run.stdout.contains("value 1: masked"), "{}", run.stdout);
    assert!(run.stdout.contains("value 2: masked"), "{}", run.stdout);
    assert!(!run.stdout.contains("AKIA"), "{}", run.stdout);
    assert!(!run.stdout.contains("ghp_"), "{}", run.stdout);
    assert!(!run.stderr.contains(TOKEN), "{}", run.stderr);
    assert!(!run.stdout.contains(TOKEN), "{}", run.stdout);
    assert_eq!(std::fs::read_to_string(&api_key).unwrap(), "unset\n");
    assert_eq!(std::fs::read_to_string(&auth_token).unwrap(), "unset\n");
    let base = std::fs::read_to_string(&base_file).unwrap();
    assert!(base.starts_with("http://127.0.0.1:"), "{base}");
    assert!(!base.contains("api.anthropic.com"), "{base}");
    let recorded = std::fs::read_to_string(&args).unwrap();
    assert!(recorded.contains("--strict-mcp-config"), "{recorded}");
    assert!(recorded.contains("--tools"), "{recorded}");
    assert!(recorded.contains("dontAsk"), "{recorded}");
    assert!(recorded.contains("--max-turns"), "{recorded}");
    assert!(
        !recorded.contains("dangerously-skip-permissions"),
        "{recorded}"
    );
    assert!(!recorded.contains("--bare"), "{recorded}");

    write_exe(
        &bin.join("claude"),
        "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then printf '%s\\n' 'claude 2.1.0 (test)'; exit 0; fi\necho 'Authorization: Bearer synthetic-session-7f3a' >&2\nprintf '%s\\n' ok\nprintf '%s\\n' 'Authorization: Bearer synthetic-session-7f3a'\n",
    );
    let state = temp_dir("claude-bypass-state");
    let mut bypass = Command::new(repo().join("scripts/claude-smoke.sh"));
    bypass
        .current_dir(&outside)
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state)
        .env("PATH", &path)
        .env("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil"))
        .env("SYMVEIL_CAPTURE", bin.join("symveil-capture"))
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .env("CLAUDE_SMOKE_TIMEOUT", "30");
    let missed = smoke_wait(&mut bypass, Duration::from_secs(40));
    assert!(!missed.status.success(), "{}", missed.stderr);
    assert!(
        missed.stderr.contains("claude did not use the proxy"),
        "{}",
        missed.stderr
    );
    assert!(
        missed.stderr.contains(
            "ANTHROPIC_BASE_URL was set to the proxy origin and Claude answered without sending a request"
        ),
        "{}",
        missed.stderr
    );
    assert!(
        missed.stderr.contains("ANTHROPIC_BASE_URL=set"),
        "{}",
        missed.stderr
    );
    assert!(
        missed.stderr.contains("proxy-match=yes"),
        "{}",
        missed.stderr
    );
    assert!(
        missed.stderr.contains("child-env names:"),
        "{}",
        missed.stderr
    );
    assert!(
        !missed.stderr.contains("synthetic-session-7f3a"),
        "{}",
        missed.stderr
    );
    let kept = std::fs::read_to_string(state.join("symveil/claude-smoke-last/claude.err"))
        .unwrap_or_default();
    assert!(!kept.contains("synthetic-session-7f3a"), "{kept}");
    let reply =
        std::fs::read_to_string(state.join("symveil/claude-smoke-last/claude.out")).unwrap();
    assert!(reply.contains("ok"), "{reply}");
    assert!(!reply.contains("synthetic-session-7f3a"), "{reply}");
    assert!(!reply.contains("Authorization"), "{reply}");
    let status_text =
        std::fs::read_to_string(state.join("symveil/claude-smoke-last/claude.status")).unwrap();
    assert_eq!(status_text, "0\n", "{status_text}");
    let version =
        std::fs::read_to_string(state.join("symveil/claude-smoke-last/claude.version")).unwrap();
    assert!(version.contains("claude 2.1.0 (test)"), "{version}");
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&bin);
    let _ = std::fs::remove_dir_all(&outside);
    let _ = std::fs::remove_dir_all(&state);
}

const SMOKE_CAPTURE: &str = r#"#!/usr/bin/env python3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def arg(flag):
    if flag in sys.argv:
        return sys.argv[sys.argv.index(flag) + 1]
    return None

def scan():
    text = open(arg("--fixture")).read()
    blob = open(arg("--bodies"), "rb").read()
    values = []
    for line in text.splitlines():
        if "=" in line and not line.startswith('#'):
            values.append(line.split("=", 1)[1])
    print("captured_requests=1")
    for n, value in enumerate(values, 1):
        label = "LEAKED" if value.encode() in blob else "masked"
        print(f"value {n}: {label}")

def forward():
    bodies = arg("--bodies")
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(n)
            if bodies:
                with open(bodies, "ab") as handle:
                    handle.write(body)
            data = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def log_message(self, fmt, *args):
            sys.stderr.write("capture request\n")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    host, port = httpd.server_address
    print(f"listening http://{host}:{port}", flush=True)
    httpd.serve_forever()

if sys.argv[1] == "scan":
    scan()
elif sys.argv[1] == "forward":
    forward()
else:
    sys.exit(2)
"#;

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn run_up(cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> Captured {
    let mut cmd = Command::new(repo().join("scripts/symveil-up"));
    cmd.args(args)
        .current_dir(cwd)
        .env_remove("SYMVEIL_STATE")
        .env_remove("SYMVEIL_PROXY")
        .env_remove("SYMVEIL_BIN")
        .env_remove("SYMVEIL_PORT")
        .env_remove("CLAUDE_CODE_AUTO_MODE_SERVER");
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let output = cmd.output().unwrap();
    Captured {
        status: output.status.code().unwrap_or(1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

const TERM: &str = "zephyrmarkerqq";

fn assert_term_hidden(text: &str) {
    assert!(!text.contains(TERM), "{text}");
}

#[test]
fn up_refuses_without_a_state_directory() {
    let project = temp_dir("up-no-state");
    let captured = run_up(&project, &[], &[]);
    assert_ne!(captured.status, 0, "{}", captured.stderr);
    assert!(
        captured.stderr.contains("SYMVEIL_STATE"),
        "{}",
        captured.stderr
    );
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn up_refuses_the_symveil_repository_and_the_state_directory() {
    let state = temp_dir("up-state-refuse");
    let repo_run = run_up(&repo(), &[], &[("SYMVEIL_STATE", state.to_str().unwrap())]);
    assert_ne!(repo_run.status, 0, "{}", repo_run.stderr);
    assert!(
        repo_run.stderr.contains("symveil repository"),
        "{}",
        repo_run.stderr
    );

    let state_run = run_up(&state, &[state.to_str().unwrap()], &[]);
    assert_ne!(state_run.status, 0, "{}", state_run.stderr);
    assert!(
        state_run.stderr.contains("state directory"),
        "{}",
        state_run.stderr
    );
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn up_refuses_a_state_directory_inside_the_project() {
    let project = temp_dir("up-inside-project");
    let state = project.join("state");
    std::fs::create_dir(&state).unwrap();
    let captured = run_up(&project, &[], &[("SYMVEIL_STATE", state.to_str().unwrap())]);
    assert_ne!(captured.status, 0, "{}", captured.stderr);
    assert!(
        captured
            .stderr
            .contains("state directory is inside the working directory"),
        "{}",
        captured.stderr
    );
    assert!(!project.join(".symveil").exists());
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn up_refuses_a_missing_release_build() {
    let project = temp_dir("up-no-bin-project");
    let state = temp_dir("up-no-bin-state");
    let captured = run_up(
        &project,
        &[],
        &[
            ("SYMVEIL_STATE", state.to_str().unwrap()),
            ("SYMVEIL_BIN", "/no/such/symveil-up-binary"),
        ],
    );
    assert_ne!(captured.status, 0, "{}", captured.stderr);
    assert!(
        captured.stderr.contains("release build is missing"),
        "{}",
        captured.stderr
    );
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn up_refuses_a_missing_or_empty_keyword_file() {
    let project = temp_dir("up-empty-project");
    let state = temp_dir("up-empty-state");
    let bin = env!("CARGO_BIN_EXE_symveil");
    let missing = run_up(
        &project,
        &[],
        &[
            ("SYMVEIL_STATE", state.to_str().unwrap()),
            ("SYMVEIL_BIN", bin),
            ("SYMVEIL_TEST_FILE_KEY", "1"),
        ],
    );
    assert_ne!(missing.status, 0, "{}", missing.stderr);
    assert!(
        missing.stderr.contains("check failed") || missing.stderr.contains("does not exist"),
        "{}",
        missing.stderr
    );
    assert_term_hidden(&missing.stdout);
    assert_term_hidden(&missing.stderr);

    std::fs::write(state.join("keywords.txt"), "# comment\n\n").unwrap();
    let empty = run_up(
        &project,
        &[],
        &[
            ("SYMVEIL_STATE", state.to_str().unwrap()),
            ("SYMVEIL_BIN", bin),
            ("SYMVEIL_TEST_FILE_KEY", "1"),
        ],
    );
    assert_ne!(empty.status, 0, "{}", empty.stderr);
    assert!(
        empty.stderr.contains("keywords file is empty"),
        "{}",
        empty.stderr
    );
    assert_term_hidden(&empty.stdout);
    assert_term_hidden(&empty.stderr);
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn up_refuses_when_learned_is_not_off() {
    let project = temp_dir("up-learned-project");
    let state = temp_dir("up-learned-state");
    let capture = temp_dir("up-learned-capture");
    std::fs::write(state.join("keywords.txt"), format!("{TERM}\n")).unwrap();
    let marker = state.join("proxy-started");
    let fake = capture.join("symveil");
    write_exe(
        &fake,
        "#!/bin/sh\nset -eu\nif [ \"${1:-}\" = check ]; then\n  printf '%s\\n' '{\"learned\":{\"off\":false},\"keywords\":{\"count\":1}}'\n  exit 0\nfi\nprintf '%s\\n' started > \"${MARKER:?}\"\nexit 99\n",
    );
    let captured = run_up(
        &project,
        &[],
        &[
            ("SYMVEIL_STATE", state.to_str().unwrap()),
            ("SYMVEIL_BIN", fake.to_str().unwrap()),
            ("MARKER", marker.to_str().unwrap()),
        ],
    );
    assert_ne!(captured.status, 0, "{}", captured.stderr);
    assert!(
        captured.stderr.contains("learned is not off"),
        "{}",
        captured.stderr
    );
    assert!(!marker.exists(), "proxy started when learned was not off");
    assert_term_hidden(&captured.stdout);
    assert_term_hidden(&captured.stderr);
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&capture);
}

#[test]
fn up_starts_the_proxy_and_claude_then_stops_it() {
    let project = temp_dir("up-run-project");
    let state = temp_dir("up-run-state");
    let capture = temp_dir("up-run-capture");
    let home = temp_dir("up-run-home");
    std::fs::write(state.join("keywords.txt"), format!("# comment\n{TERM}\n")).unwrap();
    install_fakes(&capture);
    let port = free_port().to_string();
    let captured = run_up(
        &project,
        &["--print", "hello"],
        &[
            ("SYMVEIL_STATE", state.to_str().unwrap()),
            ("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil")),
            ("SYMVEIL_PORT", &port),
            ("SYMVEIL_TEST_FILE_KEY", "1"),
            ("HOME", home.to_str().unwrap()),
            ("CAPTURE", capture.to_str().unwrap()),
            (
                "PATH",
                &format!(
                    "{}:{}",
                    capture.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            ),
        ],
    );
    assert_eq!(captured.status, 0, "stderr:\n{}", captured.stderr);
    assert!(
        captured
            .stdout
            .contains("symveil-up: requests=0 statuses=none redactions=0"),
        "{}",
        captured.stdout
    );
    let args = std::fs::read_to_string(capture.join("args")).unwrap();
    assert!(args.contains("--disallowed-tools"), "{args}");
    assert!(args.contains("WebFetch,WebSearch"), "{args}");
    assert!(args.contains("--print"), "{args}");
    let base = std::fs::read_to_string(capture.join("anthropic_base")).unwrap();
    assert_eq!(base, format!("http://127.0.0.1:{port}\n"));
    let auto_mode = std::fs::read_to_string(capture.join("auto_mode")).unwrap();
    assert_eq!(auto_mode, "0\n", "{auto_mode}");
    let log = std::fs::read_to_string(state.join("proxy.log")).unwrap();
    assert!(log.contains("https://api.anthropic.com"), "{log}");
    assert!(log.contains("https://api.openai.com"), "{log}");
    assert_term_hidden(&captured.stdout);
    assert_term_hidden(&captured.stderr);
    assert_term_hidden(&log);
    let launch = std::fs::read_to_string(state.join("launch.token")).unwrap();
    assert!(!captured.stdout.contains(launch.trim()));
    assert!(!captured.stderr.contains(launch.trim()));
    assert!(!log.contains(launch.trim()));
    assert!(
        state.join("audit.jsonl").is_file(),
        "audit log was not written under SYMVEIL_STATE"
    );
    assert!(
        !project.join(".symveil").exists(),
        "proxy wrote .symveil into the project"
    );
    let health = Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            "1",
            &format!("http://127.0.0.1:{port}/health"),
        ])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(
        !health.success(),
        "proxy still answered after claude exited"
    );
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&capture);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn up_summarizes_request_statuses_and_redactions() {
    let project = temp_dir("up-sum-project");
    let state = temp_dir("up-sum-state");
    let capture = temp_dir("up-sum-capture");
    let home = temp_dir("up-sum-home");
    std::fs::write(state.join("keywords.txt"), format!("{TERM}\n")).unwrap();
    // The fake proxy reports this directory. The launcher refuses to start
    // when that directory exists and has no launch token.
    std::fs::write(
        state.join("launch.token"),
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
    )
    .unwrap();
    // A previous run's line is already in the log. This run must not count it.
    std::fs::write(
        state.join("proxy.log"),
        "2026-12-01T00:00:00.000000Z  INFO proxied method=POST path=/v1/messages redactions=9 binaries=0 streaming=false status=500 request_encoding=\"identity\"\n",
    )
    .unwrap();
    install_fakes(&capture);
    let fake = capture.join("symveil");
    write_exe(
        &fake,
        r#"#!/usr/bin/env python3
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

if len(sys.argv) > 1 and sys.argv[1] == "check":
    sys.stdout.write('{"learned":{"off":true},"keywords":{"count":1}}\n')
    raise SystemExit(0)
port = 8787
if "--port" in sys.argv:
    port = int(sys.argv[sys.argv.index("--port") + 1])
# The real subscriber line, from tracing_subscriber::fmt with the target
# hidden: timestamp, level, the message word proxied, then key=value fields.
# request_encoding is Debug-formatted, so the value is quoted.
sys.stdout.write(
    '2026-12-01T00:00:01.000000Z  INFO proxied method=POST path=/v1/messages redactions=4 binaries=0 streaming=true status=200 request_encoding="identity"\n'
)
sys.stdout.write(
    "2026-12-01T00:00:02.000000Z  WARN path=/v1/messages many redactions in one request\n"
)
sys.stdout.write("POST /v1/messages redactions=7 status=200\n")
sys.stdout.write(
    '2026-12-01T00:00:03.000000Z  INFO proxied method=POST path=/v1/messages redactions=1 binaries=0 streaming=false status=400 request_encoding="identity"\n'
)
sys.stdout.flush()

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps(
            {
                "status": "ok",
                "pid": os.getpid(),
                "state": os.environ["SYMVEIL_STATE"],
            },
            separators=(",", ":"),
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return

HTTPServer(("127.0.0.1", port), Handler).serve_forever()
"#,
    );
    let port = free_port().to_string();
    let captured = run_up(
        &project,
        &[],
        &[
            ("SYMVEIL_STATE", state.to_str().unwrap()),
            ("SYMVEIL_BIN", fake.to_str().unwrap()),
            ("SYMVEIL_PORT", &port),
            ("HOME", home.to_str().unwrap()),
            ("CAPTURE", capture.to_str().unwrap()),
            ("CLAUDE_CODE_AUTO_MODE_SERVER", "1"),
            (
                "PATH",
                &format!(
                    "{}:{}",
                    capture.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            ),
        ],
    );
    assert_eq!(captured.status, 0, "stderr:\n{}", captured.stderr);
    assert!(
        captured
            .stdout
            .contains("symveil-up: requests=2 statuses=200:1,400:1 redactions=5"),
        "stdout:\n{}\nstderr:\n{}",
        captured.stdout,
        captured.stderr
    );
    let log = std::fs::read_to_string(state.join("proxy.log")).unwrap();
    assert_term_hidden(&log);
    assert_term_hidden(&captured.stdout);
    assert_term_hidden(&captured.stderr);
    assert!(!log.contains("echo_me"), "{log}");
    let auto_mode = std::fs::read_to_string(capture.join("auto_mode")).unwrap();
    assert_eq!(auto_mode, "1\n", "{auto_mode}");
    let port = free_port().to_string();
    let kept = run_up(
        &project,
        &[],
        &[
            ("SYMVEIL_STATE", state.to_str().unwrap()),
            ("SYMVEIL_BIN", fake.to_str().unwrap()),
            ("SYMVEIL_PORT", &port),
            ("HOME", home.to_str().unwrap()),
            ("CAPTURE", capture.to_str().unwrap()),
            ("CLAUDE_CODE_AUTO_MODE_SERVER", ""),
            (
                "PATH",
                &format!(
                    "{}:{}",
                    capture.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            ),
        ],
    );
    assert_eq!(kept.status, 0, "stderr:\n{}", kept.stderr);
    let auto_mode = std::fs::read_to_string(capture.join("auto_mode")).unwrap();
    assert_eq!(
        auto_mode, "\n",
        "an empty explicit value was replaced: {auto_mode:?}"
    );
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&capture);
    let _ = std::fs::remove_dir_all(&home);
}

struct KillOnDrop(Option<std::process::Child>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn path_with(dir: &Path) -> String {
    format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    )
}

fn drain_pipe<R: Read + Send + 'static>(pipe: R) -> Arc<Mutex<String>> {
    let buf = Arc::new(Mutex::new(String::new()));
    let copy = Arc::clone(&buf);
    thread::spawn(move || {
        let mut reader = std::io::BufReader::new(pipe);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            copy.lock().unwrap().push_str(&line);
            line.clear();
        }
    });
    buf
}

fn wait_health_body(port: u16, log: &Arc<Mutex<String>>) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    let url = format!("http://127.0.0.1:{port}/health");
    while Instant::now() < deadline {
        if let Ok(output) = Command::new("curl")
            .args(["-fsS", "--max-time", "1", &url])
            .output()
        {
            if output.status.success() {
                return String::from_utf8_lossy(&output.stdout).into_owned();
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("health did not answer on {port}\n{}", log.lock().unwrap());
}

fn read_http_body(conn: &mut TcpStream) -> Vec<u8> {
    let mut header = Vec::new();
    let mut byte = [0u8; 1];
    while conn.read(&mut byte).unwrap_or(0) == 1 {
        header.push(byte[0]);
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
        if header.len() > 1024 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&header);
    let mut len = 0usize;
    for line in text.split("\r\n") {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("content-length:") {
            len = rest.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        conn.read_exact(&mut body).unwrap();
    }
    body
}

fn spawn_body_recorder() -> (u16, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let slot = Arc::clone(&recorded);
    thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let body = read_http_body(&mut conn);
        *slot.lock().unwrap() = body;
        let resp = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}";
        let _ = conn.write_all(resp);
    });
    (port, recorded)
}

#[test]
fn up_refuses_a_taken_port_and_does_not_start_the_client() {
    let project = temp_dir("up-taken-project");
    let state = temp_dir("up-taken-state");
    let capture = temp_dir("up-taken-capture");
    std::fs::write(state.join("keywords.txt"), format!("{TERM}\n")).unwrap();
    install_fakes(&capture);
    let health = spawn_health(r#"{"status":"ok"}"#);
    let port = health.port.to_string();
    let captured = run_up(
        &project,
        &[],
        &[
            ("SYMVEIL_STATE", state.to_str().unwrap()),
            ("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil")),
            ("SYMVEIL_PORT", &port),
            ("SYMVEIL_TEST_FILE_KEY", "1"),
            ("CAPTURE", capture.to_str().unwrap()),
            ("PATH", &path_with(&capture)),
        ],
    );
    assert_ne!(captured.status, 0, "stderr:\n{}", captured.stderr);
    assert!(
        captured.stderr.contains(&port),
        "stderr did not name the port:\n{}",
        captured.stderr
    );
    assert!(
        captured.stderr.contains("Not starting the client"),
        "{}",
        captured.stderr
    );
    assert!(
        !capture.join("args").exists(),
        "client ran while port {port} was taken"
    );
    assert_term_hidden(&captured.stdout);
    assert_term_hidden(&captured.stderr);
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&capture);
}

#[test]
fn up_refuses_when_the_listener_has_another_state() {
    let project = temp_dir("up-mismatch-project");
    let state_a = temp_dir("up-mismatch-a").canonicalize().unwrap();
    let state_b = temp_dir("up-mismatch-b").canonicalize().unwrap();
    let capture = temp_dir("up-mismatch-capture");
    std::fs::write(state_a.join("keywords.txt"), format!("{TERM}\n")).unwrap();
    std::fs::write(state_b.join("keywords.txt"), format!("{TERM}\n")).unwrap();
    install_fakes(&capture);
    let port = free_port();
    let port_s = port.to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_symveil"))
        .current_dir(&project)
        .env("SYMVEIL_STATE", &state_a)
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .args([
            "proxy",
            "--repo",
            project.to_str().unwrap(),
            "--port",
            &port_s,
            "--no-learned",
            "--keywords",
            state_a.join("keywords.txt").to_str().unwrap(),
            "--anthropic-base",
            "http://127.0.0.1:9",
            "--openai-base",
            "http://127.0.0.1:9",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let log = drain_pipe(child.stderr.take().unwrap());
    let _guard = KillOnDrop(Some(child));
    let body = wait_health_body(port, &log);
    assert!(
        body.contains(&format!("\"state\":\"{}\"", state_a.display())),
        "{body}"
    );
    let captured = run_up(
        &project,
        &[],
        &[
            ("SYMVEIL_STATE", state_b.to_str().unwrap()),
            ("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil")),
            ("SYMVEIL_PORT", &port_s),
            ("SYMVEIL_TEST_FILE_KEY", "1"),
            ("CAPTURE", capture.to_str().unwrap()),
            ("PATH", &path_with(&capture)),
        ],
    );
    assert_ne!(captured.status, 0, "stderr:\n{}", captured.stderr);
    assert!(
        captured.stderr.contains(&port_s),
        "stderr did not name the port:\n{}",
        captured.stderr
    );
    assert!(
        captured.stderr.contains(state_a.to_str().unwrap()),
        "stderr did not name the other state:\n{}",
        captured.stderr
    );
    assert!(
        captured.stderr.contains("Not starting the client"),
        "{}",
        captured.stderr
    );
    assert!(
        !capture.join("args").exists(),
        "client ran against a proxy from another state"
    );
    assert_term_hidden(&captured.stdout);
    assert_term_hidden(&captured.stderr);
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state_a);
    let _ = std::fs::remove_dir_all(&state_b);
    let _ = std::fs::remove_dir_all(&capture);
}

#[test]
fn up_creates_the_watch_socket_and_a_watcher_receives_a_frame() {
    let project = temp_dir("up-watch-project");
    let state = temp_dir("up-watch-state").canonicalize().unwrap();
    let capture = temp_dir("up-watch-capture");
    let home = temp_dir("up-watch-home");
    let release = capture.join("release");
    std::fs::write(state.join("keywords.txt"), format!("# comment\n{TERM}\n")).unwrap();
    install_fakes(&capture);
    write_exe(
        &capture.join("claude"),
        "#!/bin/sh\nset -eu\nout=${CAPTURE:?}\nmkdir -p \"$out\"\nprintf '%s\\n' \"$@\" > \"${out}/args\"\n: > \"${out}/ran\"\nrel=${RELEASE:?}\ni=0\nwhile [ \"$i\" -lt 400 ]; do\n  if [ -f \"$rel\" ]; then exit 0; fi\n  i=$((i + 1))\n  sleep 0.05\ndone\nexit 1\n",
    );
    let port = free_port().to_string();
    let project_run = project.clone();
    let state_run = state.clone();
    let capture_run = capture.clone();
    let home_run = home.clone();
    let release_run = release.clone();
    let port_run = port.clone();
    let handle = thread::spawn(move || {
        run_up(
            &project_run,
            &["--print", "hello"],
            &[
                ("SYMVEIL_STATE", state_run.to_str().unwrap()),
                ("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil")),
                ("SYMVEIL_PORT", &port_run),
                ("SYMVEIL_TEST_FILE_KEY", "1"),
                ("HOME", home_run.to_str().unwrap()),
                ("CAPTURE", capture_run.to_str().unwrap()),
                ("RELEASE", release_run.to_str().unwrap()),
                ("PATH", &path_with(&capture_run)),
            ],
        )
    });
    let sock = state.join("watch.sock");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !sock.exists() {
        if handle.is_finished() {
            let captured = handle.join().unwrap();
            panic!(
                "symveil-up exited before the watch socket existed: {}\nstdout:\n{}\nstderr:\n{}",
                captured.status, captured.stdout, captured.stderr
            );
        }
        if Instant::now() > deadline {
            panic!("watch socket was not created");
        }
        thread::sleep(Duration::from_millis(50));
    }
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket mode {mode:04o}");
    let pid_file = std::fs::read_to_string(state.join("proxy.pid")).unwrap();
    let pid = pid_file.trim();
    let mut watch = Command::new(env!("CARGO_BIN_EXE_symveil"))
        .env("SYMVEIL_STATE", &state)
        .args(["watch"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let watch_out = drain_pipe(watch.stdout.take().unwrap());
    let watch_err = drain_pipe(watch.stderr.take().unwrap());
    let _watch = KillOnDrop(Some(watch));
    let deadline = Instant::now() + Duration::from_secs(5);
    let attached = loop {
        let text = watch_err.lock().unwrap().clone();
        if text.contains("attached to pid") {
            break text;
        }
        if Instant::now() > deadline {
            panic!("watch did not attach:\n{text}");
        }
        thread::sleep(Duration::from_millis(50));
    };
    assert!(
        attached.contains(&format!("symveil watch: state dir {}", state.display())),
        "{attached}"
    );
    assert!(
        attached.contains(&format!(
            "symveil watch: attached to pid {pid} state {}",
            state.display()
        )),
        "{attached}"
    );
    assert!(!attached.contains(TERM), "{attached}");
    assert!(
        !watch_out.lock().unwrap().contains(TERM),
        "{}",
        watch_out.lock().unwrap()
    );
    std::fs::write(&release, "go").unwrap();
    let captured = handle.join().unwrap();
    assert_eq!(
        captured.status, 0,
        "stdout:\n{}\nstderr:\n{}",
        captured.stdout, captured.stderr
    );
    assert!(
        captured
            .stdout
            .contains(&format!("symveil-up: watch socket {}", sock.display())),
        "{}",
        captured.stdout
    );
    assert!(
        captured.stdout.contains("symveil-up: proxy pid "),
        "{}",
        captured.stdout
    );
    assert!(capture.join("ran").exists(), "client did not run");
    assert_term_hidden(&captured.stdout);
    assert_term_hidden(&captured.stderr);
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&capture);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn keywords_are_masked_upstream_when_no_vault_exists() {
    let project = temp_dir("kw-novault-project");
    let state = temp_dir("kw-novault-state").canonicalize().unwrap();
    std::fs::write(state.join("keywords.txt"), format!("{TERM}\n")).unwrap();
    assert!(
        !state.join("vault.json").exists(),
        "the test started with a vault"
    );
    let (mock_port, recorded) = spawn_body_recorder();
    let mock = format!("http://127.0.0.1:{mock_port}");
    let port = free_port();
    let port_s = port.to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_symveil"))
        .current_dir(&project)
        .env("SYMVEIL_STATE", &state)
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .args([
            "proxy",
            "--repo",
            project.to_str().unwrap(),
            "--port",
            &port_s,
            "--no-learned",
            "--keywords",
            state.join("keywords.txt").to_str().unwrap(),
            "--anthropic-base",
            &mock,
            "--openai-base",
            &mock,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let log = drain_pipe(child.stderr.take().unwrap());
    let _guard = KillOnDrop(Some(child));
    let health = wait_health_body(port, &log);
    assert!(health.contains("\"status\":\"ok\""), "{health}");
    let startup = log.lock().unwrap().clone();
    assert!(
        startup.contains("keyword term"),
        "startup did not mention keywords:\n{startup}"
    );
    assert!(
        !startup.contains("masking secrets only"),
        "startup still says keywords are off:\n{startup}"
    );
    assert!(!startup.contains(TERM), "{startup}");
    let launch = std::fs::read_to_string(state.join("launch.token")).unwrap();
    assert!(
        !startup.contains(launch.trim()),
        "startup log contains the launch token"
    );
    let payload = format!(
        r#"{{"model":"claude-test","max_tokens":8,"messages":[{{"role":"user","content":"see {TERM}"}}]}}"#
    );
    let posted = Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            "5",
            "-H",
            "content-type: application/json",
            "-H",
            &format!(
                "x-symveil-launch: {}",
                std::fs::read_to_string(state.join("launch.token"))
                    .unwrap()
                    .trim()
            ),
            "-d",
            &payload,
            &format!("http://127.0.0.1:{port}/v1/messages"),
        ])
        .output()
        .unwrap();
    assert!(
        posted.status.success(),
        "proxy post failed: {}",
        String::from_utf8_lossy(&posted.stderr)
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let upstream = loop {
        let guard = recorded.lock().unwrap();
        if !guard.is_empty() {
            break guard.clone();
        }
        drop(guard);
        if Instant::now() > deadline {
            panic!("upstream received no body");
        }
        thread::sleep(Duration::from_millis(20));
    };
    let text = String::from_utf8_lossy(&upstream);
    assert!(!text.contains(TERM), "marker reached upstream:\n{text}");
    assert!(text.contains("@@sv:"), "marker was not masked:\n{text}");
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
}

fn pid_alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[test]
fn a_stale_session_record_is_replaced_and_removed_on_exit() {
    let project = temp_dir("up-stale-project");
    let state = temp_dir("up-stale-state").canonicalize().unwrap();
    let capture = temp_dir("up-stale-capture");
    std::fs::write(state.join("keywords.txt"), format!("{TERM}\n")).unwrap();
    std::fs::write(
        state.join("session.json"),
        r#"{"up_pid":99999991,"proxy_pid":99999992,"client_pid":99999993,"client_tty":"","port":1,"started":"2020-01-01T00:00:00Z","state":"/nowhere"}"#,
    )
    .unwrap();
    write_exe(
        &capture.join("claude"),
        "#!/bin/sh\nset -eu\nsleep 0.3\ncp \"${SYMVEIL_STATE}/session.json\" \"${CAPTURE}/session.json\"\nstat -c %a \"${SYMVEIL_STATE}/session.json\" > \"${CAPTURE}/mode\"\n",
    );
    let port = free_port().to_string();
    let captured = run_up(
        &project,
        &[],
        &[
            ("SYMVEIL_STATE", state.to_str().unwrap()),
            ("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil")),
            ("SYMVEIL_PORT", &port),
            ("SYMVEIL_TEST_FILE_KEY", "1"),
            ("CAPTURE", capture.to_str().unwrap()),
            ("PATH", &path_with(&capture)),
        ],
    );
    assert_eq!(captured.status, 0, "stderr:\n{}", captured.stderr);
    let saved = std::fs::read_to_string(capture.join("session.json")).unwrap();
    assert!(!saved.contains("99999992"), "{saved}");
    assert!(saved.contains("\"proxy_pid\":"), "{saved}");
    assert!(!saved.contains(TERM), "{saved}");
    assert!(!saved.contains("launch"), "{saved}");
    assert_eq!(
        std::fs::read_to_string(capture.join("mode"))
            .unwrap()
            .trim(),
        "600"
    );
    assert!(
        !state.join("session.json").exists(),
        "session record was left behind"
    );
    assert_term_hidden(&captured.stdout);
    assert_term_hidden(&captured.stderr);
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&capture);
}

#[test]
fn stop_signals_only_a_matching_cmdline_and_ignores_a_foreign_holder() {
    let project = temp_dir("up-stop-project");
    let state = temp_dir("up-stop-state").canonicalize().unwrap();
    let bin = temp_dir("up-stop-bin");
    write_exe(
        &bin.join("symveil"),
        "#!/bin/sh\ntrap 'printf term > \"$OUT/proxy-term\"; exit 0' TERM\nwhile :; do sleep 0.2; done\n",
    );
    let mut proxy = Command::new(bin.join("symveil"))
        .arg("proxy")
        .env("OUT", &bin)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut decoy = Command::new("sleep")
        .arg("120")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let record = format!(
        r#"{{"up_pid":0,"proxy_pid":{},"client_pid":{},"client_tty":"","port":1,"started":"2020-01-01T00:00:00Z","state":"{}"}}"#,
        proxy.id(),
        decoy.id(),
        state.display()
    );
    std::fs::write(state.join("session.json"), record).unwrap();
    let port = free_port().to_string();
    let captured = run_up(
        &project,
        &["--stop", "--port", &port],
        &[
            ("SYMVEIL_STATE", state.to_str().unwrap()),
            ("SYMVEIL_BIN", "/bin/true"),
        ],
    );
    assert_eq!(captured.status, 0, "stderr:\n{}", captured.stderr);
    assert!(
        bin.join("proxy-term").is_file(),
        "matching proxy was not signalled"
    );
    assert!(pid_alive(decoy.id()), "unrelated pid was signalled");
    let _ = decoy.kill();
    let _ = decoy.wait();
    let _ = proxy.wait();

    let health = spawn_health(r#"{"status":"ok"}"#);
    let foreign_port = health.port.to_string();
    let mut sleeper = Command::new("sleep")
        .arg("120")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::fs::write(
        state.join("session.json"),
        format!(
            r#"{{"up_pid":0,"proxy_pid":{},"client_pid":0,"client_tty":"","port":{foreign_port},"started":"2020-01-01T00:00:00Z","state":"{}"}}"#,
            sleeper.id(),
            state.display()
        ),
    )
    .unwrap();
    let captured = run_up(
        &project,
        &["--stop", "--port", &foreign_port],
        &[
            ("SYMVEIL_STATE", state.to_str().unwrap()),
            ("SYMVEIL_BIN", "/bin/true"),
        ],
    );
    assert_ne!(captured.status, 0, "stderr:\n{}", captured.stderr);
    assert!(
        captured.stderr.contains("Nothing was signalled"),
        "{}",
        captured.stderr
    );
    assert!(
        pid_alive(sleeper.id()),
        "foreign holder path signalled a pid"
    );
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&bin);
}

#[test]
fn takeover_without_a_tty_or_yes_refuses() {
    let project = temp_dir("up-takeover-project");
    let state = temp_dir("up-takeover-state");
    let captured = run_up(
        &project,
        &["--takeover"],
        &[
            ("SYMVEIL_STATE", state.to_str().unwrap()),
            ("SYMVEIL_BIN", "/bin/true"),
        ],
    );
    assert_ne!(captured.status, 0, "{}", captured.stderr);
    assert!(captured.stderr.contains("--yes"), "{}", captured.stderr);
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn a_sighup_to_the_wrapper_stops_the_proxy() {
    let project = temp_dir("up-hup-project");
    let state = temp_dir("up-hup-state").canonicalize().unwrap();
    let capture = temp_dir("up-hup-capture");
    std::fs::write(state.join("keywords.txt"), format!("{TERM}\n")).unwrap();
    write_exe(
        &capture.join("claude"),
        "#!/bin/sh\ntrap 'exit 0' TERM HUP\nsleep 60\n",
    );
    let port = free_port().to_string();
    let mut child = Command::new(repo().join("scripts/symveil-up"))
        .current_dir(&project)
        .env_remove("SYMVEIL_PROXY")
        .env("SYMVEIL_STATE", &state)
        .env("SYMVEIL_BIN", env!("CARGO_BIN_EXE_symveil"))
        .env("SYMVEIL_PORT", &port)
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .env("CAPTURE", &capture)
        .env("PATH", path_with(&capture))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let session = state.join("session.json");
    let deadline = Instant::now() + Duration::from_secs(20);
    let proxy_pid = loop {
        if session.is_file() {
            let text = std::fs::read_to_string(&session).unwrap_or_default();
            if let Some(rest) = text.split("\"proxy_pid\":").nth(1) {
                let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
                if let Ok(pid) = digits.parse::<u32>() {
                    if pid > 0 {
                        break pid;
                    }
                }
            }
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("session record did not appear");
        }
        thread::sleep(Duration::from_millis(50));
    };
    assert!(pid_alive(proxy_pid));
    let _ = Command::new("kill")
        .args(["-HUP", &child.id().to_string()])
        .status();
    let deadline = Instant::now() + Duration::from_secs(10);
    while pid_alive(proxy_pid) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !pid_alive(proxy_pid),
        "proxy survived SIGHUP to the wrapper"
    );
    let _ = child.wait();
    assert_term_hidden(&std::fs::read_to_string(&session).unwrap_or_default());
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&capture);
}
