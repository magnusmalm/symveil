use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;

use symveil_learn::Options as LearnOptions;

use symveil::audit::AuditLog;
use symveil::build_engine;
#[cfg(feature = "identifiers")]
use symveil::category::Category;
use symveil::check;
use symveil::config::{path_is_inside, resolve_state_path, Action, Config, LearnedSource};
use symveil::proxy::{self, AppState};
use symveil::redact::{self as policy, Hit};
use symveil::vault::Vault;
use symveil::watch::WatchHub;

/// Flush every log write. A background proxy's stdout is a file, and a later
/// `SIGTERM` would otherwise drop lines still sitting in the buffer.
struct LineFlush<W>(W);

impl<W: Write> Write for LineFlush<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.0.write(buf)?;
        self.0.flush()?;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(feature = "identifiers")]
use symveil::{index_repo, IndexOptions, IndexReport};

#[derive(Parser)]
#[command(
    name = "symveil",
    version,
    about = "Reversible local redaction between coding agents and cloud LLMs"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Index a C/C++ repository and write the local vault.
    #[cfg(feature = "identifiers")]
    Index(IndexArgs),
    /// Proxy OpenAI and Anthropic APIs, redacting requests and restoring responses.
    Proxy(ProxyArgs),
    /// Show what the proxy will do, without listening.
    ///
    /// The report lists effective settings and warnings. Names and secrets are
    /// counts, not values. Exit status is 0, or 2 with `--strict` when a
    /// warning is present.
    Check(CheckArgs),
    /// Redact stdin to stdout using the vault and policy.
    Redact(TextArgs),
    /// Restore placeholders on stdin back to the original text.
    Restore(TextArgs),
    /// Show each upstream request after redaction.
    ///
    /// Reads the Unix socket the proxy binds under `SYMVEIL_STATE`. The text
    /// is the body that was forwarded. A refusal shows the tally and withholds
    /// the body. Nothing is sent off this machine.
    Watch(WatchArgs),
    /// List vault entries. Values and placeholders are not printed.
    Vault(VaultArgs),
    /// Scan a local tree and record names, secrets, and symbols to redact.
    ///
    /// Offline and read-only. No model and no network connection. The result
    /// is a list the proxy can merge. It does not guarantee nothing leaks,
    /// and it does not sandbox the tree.
    Learn(LearnArgs),
}

#[cfg(feature = "identifiers")]
#[derive(clap::Args)]
struct IndexArgs {
    /// Repository root.
    #[arg(default_value = ".")]
    repo: PathBuf,
    /// Path to .symveil.toml. Defaults to the nearest file at or above the repo.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Replace the vault instead of merging into it.
    #[arg(long)]
    reset: bool,
    /// Print each learned term. Secrets are shown by rule and length only.
    #[arg(long)]
    verbose: bool,
}

#[derive(clap::Args)]
struct ProxyArgs {
    /// Listen port. Overrides .symveil.toml.
    #[arg(long)]
    port: Option<u16>,
    /// Repository root used to find the vault and config.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[arg(long)]
    config: Option<PathBuf>,
    /// OpenAI origin, without a trailing /v1.
    #[arg(long)]
    openai_base: Option<String>,
    /// Anthropic origin, without a trailing /v1.
    #[arg(long)]
    anthropic_base: Option<String>,
    /// Generative Language origin, without a trailing /v1beta.
    #[arg(long)]
    gemini_base: Option<String>,
    /// Gemini Code Assist origin, without a trailing /v1internal.
    #[arg(long)]
    gemini_code_assist_base: Option<String>,
    /// Print the check summary and exit. Does not listen.
    #[arg(long)]
    check: bool,
    /// Same as `--check`.
    #[arg(long)]
    dry_run: bool,
    /// Keyword file. One term per line. Overrides `[redact] keywords`.
    #[arg(long)]
    keywords: Option<PathBuf>,
    /// Match keywords without regard to case.
    #[arg(long)]
    keywords_ignore_case: bool,
    /// Do not load a learned file.
    #[arg(long)]
    no_learned: bool,
    /// Warn when the launched client connects to a TCP port other than this
    /// proxy. Detector only. SymVeil does not sandbox the client.
    #[arg(long)]
    bypass_alarm: bool,
    /// Pid of the client this launch started. The detector watches that
    /// process and its children. Other clients on the machine are ignored.
    /// Loopback addresses are not reported.
    #[arg(long)]
    client_root: Option<u32>,
}

#[derive(clap::Args)]
struct WatchArgs {
    /// Socket path. Default: `$SYMVEIL_STATE/watch.sock`.
    #[arg(long)]
    socket: Option<PathBuf>,
}

#[derive(clap::Args)]
struct CheckArgs {
    /// Repository root used to find the vault and config.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Path to .symveil.toml. Defaults to the nearest file at or above the repo.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Print the report as JSON.
    #[arg(long)]
    json: bool,
    /// Exit 2 when any warning is present.
    #[arg(long)]
    strict: bool,
    /// Redact this file, or `-` for stdin, and print counts by category.
    #[arg(long, value_name = "FILE")]
    sample: Option<String>,
    /// With `--sample`, print matched values. Local only. Do not share the output.
    #[arg(long)]
    reveal: bool,
    /// Print per-phase milliseconds and the learned file size. No file text.
    #[arg(long)]
    timings: bool,
    /// Keyword file. One term per line. Overrides `[redact] keywords`.
    #[arg(long)]
    keywords: Option<PathBuf>,
    /// Match keywords without regard to case.
    #[arg(long)]
    keywords_ignore_case: bool,
    /// Do not load a learned file.
    #[arg(long)]
    no_learned: bool,
}

#[derive(clap::Args)]
struct LearnArgs {
    /// Local directory to scan. A URL is refused.
    path: PathBuf,
    /// Where to write learned.toml. Default: the user config directory.
    /// The path must not be inside the scanned tree.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Print a short summary and write the full masked report. Does not prompt.
    #[arg(long)]
    report: bool,
    /// Print the full report on stdout. Needs `--report`.
    #[arg(long = "full", alias = "report-full")]
    full: bool,
    /// Where to write the full report. Default: `learn-report.txt` next to `--out`,
    /// or `~/.config/symveil/learn-report.txt`. Must not be inside the scanned tree.
    #[arg(long)]
    report_file: Option<PathBuf>,
    /// Print full secret values. Off by default.
    #[arg(long)]
    reveal: bool,
    /// Skip files larger than this many bytes.
    #[arg(long, default_value_t = symveil_learn::DEFAULT_MAX_BYTES)]
    max_bytes: u64,
    /// Do not apply .gitignore rules. .git and build directories are still skipped.
    #[arg(long)]
    no_gitignore: bool,
    /// Follow symlinks that resolve inside the scan root. Links that leave the root are never opened.
    #[arg(long)]
    follow_symlinks: bool,
    /// Also scan build directories other than `.git`, and text inside files
    /// skipped by extension (pdf, png, zip, and the rest).
    #[arg(long)]
    include_skipped: bool,
    /// Skip paths matching this glob. Repeat for more than one pattern.
    /// A pattern without `/` matches a file or directory name anywhere.
    /// A pattern with `/` is relative to the scan root. This is not undone
    /// by `--include-skipped`.
    #[arg(long, action = clap::ArgAction::Append)]
    exclude: Vec<String>,
    /// Do not print scan progress.
    #[arg(long)]
    quiet: bool,
    /// Print scan progress even when this flag is the only progress switch.
    #[arg(long)]
    progress: bool,
    /// Print file and category counts, including how many symbol, host, and
    /// domain candidates are common words. Does not prompt or write a file,
    /// and does not print the words.
    #[arg(long)]
    stats: bool,
}

#[derive(clap::Args)]
struct VaultArgs {
    #[command(subcommand)]
    cmd: VaultCmd,
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Print one line per entry. The value, the placeholder, and any hash of
    /// the value are not printed.
    List(VaultListArgs),
}

#[derive(clap::Args)]
struct VaultListArgs {
    /// Repository root used to find the config.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Path to .symveil.toml. Defaults to the nearest file at or above the repo.
    #[arg(long)]
    config: Option<PathBuf>,
    /// State directory. Overrides `SYMVEIL_STATE` for this command.
    #[arg(long)]
    state: Option<PathBuf>,
    /// Print the same fields as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
struct TextArgs {
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[arg(long)]
    config: Option<PathBuf>,
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.cmd {
        Command::Learn(args) => {
            if args.quiet && args.progress {
                Err(anyhow::anyhow!(
                    "--quiet and --progress cannot be used together"
                ))
            } else if args.full && !args.report {
                Err(anyhow::anyhow!(
                    "--full prints the learn report and needs --report"
                ))
            } else {
                symveil_learn::run(learn_options(args))
            }
        }
        .map(|()| 0),
        Command::Check(args) => cmd_check(args),
        Command::Vault(args) => cmd_vault(args),
        other => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            runtime.block_on(run_network(other)).map(|()| 0)
        }
    };
    match result {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("symveil: {err:#}");
            std::process::exit(1);
        }
    }
}

fn learn_options(args: LearnArgs) -> LearnOptions {
    let progress = if args.quiet {
        symveil_learn::ProgressMode::Off
    } else if args.progress {
        symveil_learn::ProgressMode::On
    } else {
        symveil_learn::ProgressMode::Auto
    };
    LearnOptions {
        root: args.path,
        out: args.out,
        report: args.report,
        report_full: args.full,
        report_file: args.report_file,
        reveal: args.reveal,
        max_bytes: args.max_bytes,
        gitignore: !args.no_gitignore,
        follow_symlinks: args.follow_symlinks,
        include_skipped: args.include_skipped,
        exclude: args.exclude,
        progress,
        progress_tty: symveil_learn::stderr_is_tty(),
        slow_threshold: std::time::Duration::from_secs(2),
        stats: args.stats,
    }
}

async fn run_network(cmd: Command) -> Result<()> {
    match cmd {
        #[cfg(feature = "identifiers")]
        Command::Index(args) => cmd_index(args),
        Command::Proxy(args) => cmd_proxy(args).await,
        Command::Watch(args) => cmd_watch(args).await,
        Command::Redact(args) => cmd_text(args, true),
        Command::Restore(args) => cmd_text(args, false),
        Command::Check(_) => anyhow::bail!("check is not a networked command"),
        Command::Vault(_) => anyhow::bail!("vault is not a networked command"),
        Command::Learn(_) => anyhow::bail!("learn is not a networked command"),
    }
}

fn load_context(repo: &Path, config: Option<&Path>) -> Result<(PathBuf, Config)> {
    let root = repo
        .canonicalize()
        .with_context(|| format!("open {}", repo.display()))?;
    if !root.is_dir() {
        anyhow::bail!("{} is not a directory", root.display());
    }
    let cfg = Config::load_for(&root, config)?;
    Ok((root, cfg))
}

/// Refuse a vault or audit file the proxied agent can read.
///
/// The project is `--repo`. The working directory is the same directory when
/// `symveil-up` launches the proxy. A working directory that merely contains
/// the project (a launch from `$HOME` with `--repo ~/src/project`) is not
/// itself forbidden: only the project tree is, so `SYMVEIL_STATE` can live
/// under the home directory.
fn refuse_state_inside_project(kind: &str, path: &Path, project: &Path) -> Result<()> {
    let project = anchor_dir(project);
    let cwd = std::env::current_dir()
        .map(|dir| anchor_dir(&dir))
        .unwrap_or_else(|_| project.clone());
    let resolved = anchor_dir(path);
    let in_project = path_is_inside(&resolved, &project);
    let cwd_contains_project = cwd != project && path_is_inside(&project, &cwd);
    let in_cwd = !cwd_contains_project && path_is_inside(&resolved, &cwd);
    if !in_project && !in_cwd {
        return Ok(());
    }
    let (label, dir) = if in_cwd {
        ("working directory", &cwd)
    } else {
        ("project directory", &project)
    };
    anyhow::bail!(
        "refusing to start: {kind} {} is inside the {label} {}. The proxied agent can read files there. Set SYMVEIL_STATE to a directory outside that tree, or set an absolute {kind} path outside it.",
        resolved.display(),
        dir.display()
    )
}

fn anchor_dir(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn open_vault(root: &Path, cfg: &Config) -> Result<Vault> {
    let vault_path = resolve_state_path(root, &cfg.proxy.vault);
    refuse_state_inside_project("vault", &vault_path, root)?;
    if vault_path.exists() {
        return Vault::load(&vault_path);
    }
    #[cfg(feature = "identifiers")]
    {
        eprintln!(
            "no vault at {}, indexing {}",
            vault_path.display(),
            root.display()
        );
        let report = index_repo(
            root,
            cfg,
            &IndexOptions {
                vault_path: Some(vault_path),
                reset: false,
            },
        )?;
        for warning in &report.warnings {
            eprintln!("warning: {warning}");
        }
        Ok(report.vault)
    }
    #[cfg(not(feature = "identifiers"))]
    {
        let keywords = cfg.redact.keyword_terms.len();
        if keywords == 0 {
            eprintln!(
                "no vault at {}; masking builtin secrets",
                vault_path.display()
            );
        } else {
            eprintln!(
                "no vault at {}; masking builtin secrets and {keywords} keyword term(s)",
                vault_path.display()
            );
        }
        Ok(Vault::create(vault_path))
    }
}

#[cfg(feature = "identifiers")]
fn cmd_index(args: IndexArgs) -> Result<()> {
    let (root, cfg) = load_context(&args.repo, args.config.as_deref())?;
    let vault_path = resolve_state_path(&root, &cfg.proxy.vault);
    refuse_state_inside_project("vault", &vault_path, &root)?;
    let report = index_repo(
        &root,
        &cfg,
        &IndexOptions {
            vault_path: Some(vault_path),
            reset: args.reset,
        },
    )?;
    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }
    print_report(&report, args.verbose);
    Ok(())
}

#[cfg(feature = "identifiers")]
fn print_report(report: &IndexReport, verbose: bool) {
    println!("scanned {} files", report.files);
    let counts = report.vault.counts();
    if counts.is_empty() {
        println!("vault is empty");
    }
    for (category, count) in &counts {
        println!("  {category:<12} {count}");
    }
    if verbose {
        for entry in report.vault.iter() {
            match entry.category {
                Category::Secret | Category::Pii => {
                    let rule = entry.rule.as_deref().unwrap_or(entry.category.as_str());
                    println!(
                        "  {} {rule} len={} {}",
                        entry.category,
                        entry.original.len(),
                        entry.placeholder
                    );
                }
                Category::Function
                | Category::Type
                | Category::Macro
                | Category::Register
                | Category::Field
                | Category::Enumerator
                | Category::Codename
                | Category::Hostname
                | Category::Ip
                | Category::Identifier => {
                    println!(
                        "  {} {} {}",
                        entry.category, entry.original, entry.placeholder
                    );
                }
            }
        }
    }
    if let Some(path) = report.vault.path() {
        println!("vault {}", path.display());
    }
    println!("restart `symveil proxy` if it is already running");
}

async fn cmd_proxy(args: ProxyArgs) -> Result<()> {
    if args.check || args.dry_run {
        let report = check::inspect(&check::Request {
            repo: args.repo.clone(),
            config: args.config.clone(),
            sample: None,
            reveal: false,
            port: args.port,
            openai_base: args.openai_base.clone(),
            anthropic_base: args.anthropic_base.clone(),
            gemini_base: args.gemini_base.clone(),
            gemini_code_assist_base: args.gemini_code_assist_base.clone(),
            timings: false,
            keywords: args.keywords.clone(),
            keywords_ignore_case: args.keywords_ignore_case,
            no_learned: args.no_learned,
        })?;
        print!("{}", report.to_text());
        io::stdout().flush()?;
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "symveil=info,symveil_core=info".into()),
        )
        .with_target(false)
        .with_writer(|| LineFlush(io::stdout()))
        .init();

    let root = args
        .repo
        .canonicalize()
        .with_context(|| format!("open {}", args.repo.display()))?;
    if !root.is_dir() {
        anyhow::bail!("{} is not a directory", root.display());
    }
    let mut cfg = Config::load_unmerged(&root, args.config.as_deref())?;
    if args.no_learned {
        cfg.redact.learned = LearnedSource::Off;
    }
    if let Some(path) = &args.keywords {
        cfg.redact.keywords = Some(path.to_string_lossy().into_owned());
    }
    if args.keywords_ignore_case {
        cfg.redact.keywords_ignore_case = true;
    }
    cfg.apply_runtime_sources(&root)?;
    if let Some(port) = args.port {
        cfg.proxy.port = port;
    }
    if let Some(base) = args.openai_base {
        cfg.proxy.openai_base = base;
    }
    if let Some(base) = args.anthropic_base {
        cfg.proxy.anthropic_base = base;
    }
    if let Some(base) = args.gemini_base {
        cfg.proxy.gemini_base = base;
    }
    if let Some(base) = args.gemini_code_assist_base {
        cfg.proxy.gemini_code_assist_base = base;
    }

    let vault_path = resolve_state_path(&root, &cfg.proxy.vault);
    let audit_path = resolve_state_path(&root, &cfg.proxy.audit_log);
    // Before either file is created. A vault inside the project is readable
    // by the agent being proxied.
    refuse_state_inside_project("vault", &vault_path, &root)?;
    refuse_state_inside_project("audit log", &audit_path, &root)?;
    let vault = open_vault(&root, &cfg)?;
    let entries = vault.len();
    let key_line = vault.key_location_line();
    let mut engine = build_engine(vault, &cfg.redact)?;
    engine.set_binary_mode(cfg.binary.mode);
    engine.save_if_dirty()?;
    let audit = if cfg.proxy.audit_buffered {
        AuditLog::open_buffered(&audit_path)?
    } else {
        AuditLog::open(&audit_path)?
    };
    let mut state = AppState::new(
        engine,
        cfg.proxy.openai_base.clone(),
        cfg.proxy.anthropic_base.clone(),
        audit,
        cfg.proxy.timeout_secs,
    )?;
    state.gemini_base = cfg.proxy.gemini_base.clone();
    state.gemini_code_assist_base = cfg.proxy.gemini_code_assist_base.clone();
    state.learned_off = cfg.redact.learned.is_off();
    state.pid = std::process::id();
    state.state_dir = symveil::config::resolved_state_dir()
        .map(|path| path.display().to_string())
        .unwrap_or_default();
    // Before listen. A ready `/health` means the file is already there.
    // The token is not printed and is not written to the proxy log.
    state.launch_token = Some(if state.state_dir.is_empty() {
        proxy::mint_launch_token()
    } else {
        proxy::write_launch_token(std::path::Path::new(&state.state_dir))?
    });

    let addr: SocketAddr = format!("{}:{}", cfg.proxy.listen, cfg.proxy.port)
        .parse()
        .with_context(|| format!("listen address {}:{}", cfg.proxy.listen, cfg.proxy.port))?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    let bound = listener.local_addr().context("local address")?;
    eprintln!("symveil listening on http://{bound}");
    eprintln!(
        "  launch      token required (x-symveil-launch or a /t/<token> path prefix). The token is not printed."
    );
    eprintln!("  openai      {}", cfg.proxy.openai_base);
    eprintln!("  anthropic   {}", cfg.proxy.anthropic_base);
    eprintln!("  gemini      {}", cfg.proxy.gemini_base);
    eprintln!("  code assist {}", cfg.proxy.gemini_code_assist_base);
    eprintln!(
        "  gemini cli  GOOGLE_GEMINI_BASE_URL=http://{bound} (API key and agy; no /v1beta suffix)"
    );
    eprintln!(
        "  gemini cli  CODE_ASSIST_ENDPOINT=http://{bound} (Gemini CLI login; no /v1internal suffix)"
    );
    #[cfg(feature = "identifiers")]
    let masking = if cfg.redact.pii.phone || cfg.redact.pii.personnummer {
        "secrets, identifiers, email addresses, and personal data"
    } else {
        "secrets, identifiers, and email addresses"
    };
    #[cfg(not(feature = "identifiers"))]
    let masking = if cfg.redact.pii.phone || cfg.redact.pii.personnummer {
        "secrets, email addresses, and personal data"
    } else {
        "secrets and email addresses"
    };
    let keywords = cfg.redact.keyword_terms.len();
    if keywords == 0 {
        eprintln!("  masking     {masking}");
    } else {
        eprintln!("  masking     {masking}; {keywords} keyword term(s)");
    }
    eprintln!("  mode        {}", cfg.redact.mode);
    eprintln!("  binaries    {}", cfg.binary.mode);
    eprintln!(
        "  vault       {entries} entries ({}, encrypted at rest)",
        vault_path.display()
    );
    eprintln!("  vault key   {key_line}");
    let watch_path = watch_socket(&audit_path);
    match WatchHub::bind_identified(&watch_path, state.pid, &state.state_dir).await {
        Ok(hub) => {
            eprintln!("  watch       {}", watch_path.display());
            eprintln!(
                "  symveil watch   post-redaction bytes on that socket. Quiet until it connects."
            );
            state.watch = Some(hub);
        }
        Err(err) => {
            eprintln!("  watch       off ({err:#})");
        }
    }
    if args.bypass_alarm {
        let port = bound.port();
        let hub = state.watch.clone();
        let root = args.client_root;
        tokio::spawn(symveil::bypass::run(port, root, hub));
        match root {
            Some(pid) => eprintln!(
                "  bypass      detector for client pid {pid} and its children. Loopback is ignored. It does not block connections. SymVeil does not sandbox the client."
            ),
            None => eprintln!(
                "  bypass      idle. Pass --client-root PID to watch the client this launch started. It does not block connections. SymVeil does not sandbox the client."
            ),
        }
    }
    eprintln!("  audit       {}", audit_path.display());
    let config_path = check::resolved_config_path(&root, args.config.as_deref());
    eprint!(
        "{}",
        check::startup_lines(&root, &cfg, config_path.as_deref())
    );
    let _ = io::stderr().flush();
    proxy::serve(listener, state).await
}

async fn cmd_watch(args: WatchArgs) -> Result<()> {
    let expected = symveil::config::resolved_state_dir();
    if let Some(state) = &expected {
        eprintln!("symveil watch: state dir {}", state.display());
    }
    let path = match args.socket {
        Some(path) => path,
        None => {
            let state = expected
                .as_ref()
                .context("set SYMVEIL_STATE or pass --socket")?;
            state.join("watch.sock")
        }
    };
    symveil::watch::follow(&path, expected.as_deref()).await
}

fn watch_socket(audit_path: &Path) -> PathBuf {
    if let Some(state) = symveil::config::state_dir_from_env() {
        return state.join("watch.sock");
    }
    audit_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("watch.sock")
}

fn cmd_vault(args: VaultArgs) -> Result<i32> {
    match args.cmd {
        VaultCmd::List(args) => cmd_vault_list(args),
    }
}

fn cmd_vault_list(args: VaultListArgs) -> Result<i32> {
    let (root, cfg) = load_context(&args.repo, args.config.as_deref())?;
    let path = vault_list_path(&root, &cfg, args.state.as_deref());
    let rows = if path.is_file() {
        Vault::load(&path)?.list_metadata()
    } else {
        Vec::new()
    };
    if args.json {
        let body: Vec<_> = rows
            .iter()
            .enumerate()
            .map(|(index, row)| {
                serde_json::json!({
                    "index": index,
                    "category": row.category.as_str(),
                    "rule": row.rule,
                    "len": row.len_chars,
                    "learned": row.learned,
                })
            })
            .collect();
        println!("{}", serde_json::to_string(&body)?);
    } else {
        for (index, row) in rows.iter().enumerate() {
            let rule = row.rule.as_deref().unwrap_or("-");
            let learned = if row.learned { "yes" } else { "no" };
            println!(
                "{index} category={} rule={rule} len={} learned={learned}",
                row.category.as_str(),
                row.len_chars
            );
        }
    }
    Ok(0)
}

fn vault_list_path(root: &Path, cfg: &Config, state: Option<&Path>) -> PathBuf {
    let configured = cfg.proxy.vault.as_str();
    let path = PathBuf::from(configured);
    if path.is_absolute() {
        return path;
    }
    if let Some(state) = state {
        return state.join(symveil::config::state_file_name(configured));
    }
    resolve_state_path(root, configured)
}

fn cmd_check(args: CheckArgs) -> Result<i32> {
    let sample = match args.sample.as_deref() {
        Some(path) => Some(read_sample(path)?),
        None => None,
    };
    let report = check::inspect(&check::Request {
        repo: args.repo,
        config: args.config,
        sample,
        reveal: args.reveal,
        port: None,
        openai_base: None,
        anthropic_base: None,
        gemini_base: None,
        gemini_code_assist_base: None,
        timings: args.timings,
        keywords: args.keywords,
        keywords_ignore_case: args.keywords_ignore_case,
        no_learned: args.no_learned,
    })?;
    if args.json {
        print!("{}", report.to_json()?);
    } else {
        print!("{}", report.to_text());
    }
    io::stdout().flush()?;
    if args.strict && !report.warnings.is_empty() {
        Ok(2)
    } else {
        Ok(0)
    }
}

fn read_sample(path: &str) -> Result<String> {
    let mut raw = String::new();
    if path == "-" {
        if io::stdin().is_terminal() {
            anyhow::bail!("pipe text on stdin");
        }
        io::stdin().read_to_string(&mut raw)?;
    } else {
        raw = fs::read_to_string(path).with_context(|| format!("read sample {path}"))?;
    }
    if raw.len() > 32 * 1024 * 1024 {
        anyhow::bail!("sample exceeds 32MiB");
    }
    Ok(raw)
}

fn cmd_text(args: TextArgs, redact: bool) -> Result<()> {
    if io::stdin().is_terminal() {
        anyhow::bail!("pipe text on stdin");
    }
    let (root, cfg) = load_context(&args.repo, args.config.as_deref())?;
    let vault = open_vault(&root, &cfg)?;
    let mut engine = build_engine(vault, &cfg.redact)?;
    engine.set_binary_mode(cfg.binary.mode);
    let mut raw = String::new();
    io::stdin().read_to_string(&mut raw)?;
    if raw.len() > 32 * 1024 * 1024 {
        anyhow::bail!("stdin exceeds 32MiB");
    }
    let json = serde_json::from_str::<serde_json::Value>(&raw).is_ok();
    if redact {
        let (bytes, hits) = if json {
            engine.redact_bytes(raw.as_bytes())?
        } else {
            let (text, hits) = engine.redact_str(&raw)?;
            (text.into_bytes(), hits)
        };
        let notes = engine.take_binary_notes();
        if policy::contains_block(&hits) {
            anyhow::bail!("{}", policy::block_message(&hits));
        }
        engine.save_if_dirty()?;
        io::stdout().write_all(&bytes)?;
        eprintln!("redactions: {}", policy::redact_count(&hits));
        if !notes.is_empty() {
            eprintln!("binaries withheld: {}", notes.len());
        }
        warn_forwarded(&hits);
    } else {
        let (bytes, restored) = engine.restore_bytes(raw.as_bytes(), json);
        io::stdout().write_all(&bytes)?;
        eprintln!("restored: {restored}");
    }
    Ok(())
}

fn warn_forwarded(hits: &[Hit]) {
    for hit in hits.iter().filter(|hit| hit.action == Action::Warn) {
        eprintln!("warning: {} forwarded unchanged", policy::match_label(hit));
    }
}
