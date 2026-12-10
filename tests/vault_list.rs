//! `symveil vault list` prints categories and lengths, never stored text.

use std::path::PathBuf;
use std::process::Command;

use symveil::category::Category;
use symveil::vault::Vault;

const STORED: &str = "c0ffee-list-sentinel";
const LEARNED: &str = "synthetic-learned-token-77";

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

fn write_vault(state: &std::path::Path) -> String {
    std::env::set_var("SYMVEIL_TEST_FILE_KEY", "1");
    let mut vault = Vault::create(state.join("vault.json"));
    vault
        .assign(STORED, Category::Secret, Some("stale-literal".into()))
        .unwrap();
    let placeholder = vault
        .assign(
            LEARNED,
            Category::Identifier,
            Some("learned-symbol-0001".into()),
        )
        .unwrap();
    vault.save().unwrap();
    placeholder
}

fn run(home: &std::path::Path, state: &std::path::Path, args: &[&str]) -> (i32, String, String) {
    let repo = temp_dir("vault-list-repo");
    let output = Command::new(env!("CARGO_BIN_EXE_symveil"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("SYMVEIL_TEST_FILE_KEY", "1")
        .env("SYMVEIL_STATE", home.join("empty-state"))
        .current_dir(&repo)
        .args(args)
        .arg("--repo")
        .arg(&repo)
        .arg("--state")
        .arg(state)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&repo);
    (
        output.status.code().unwrap_or(1),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn vault_list_prints_metadata_and_not_the_value() {
    let home = temp_dir("vault-list-home");
    let state = temp_dir("vault-list-state");
    let placeholder = write_vault(&state);
    let (code, stdout, stderr) = run(&home, &state, &["vault", "list"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("category=secret"), "{stdout}");
    assert!(stdout.contains("rule=stale-literal"), "{stdout}");
    assert!(stdout.contains("len=20"), "{stdout}");
    assert!(stdout.contains("learned=no"), "{stdout}");
    assert!(stdout.contains("rule=learned-symbol-0001"), "{stdout}");
    assert!(stdout.contains("learned=yes"), "{stdout}");
    assert!(
        !stdout.contains(STORED) && !stderr.contains(STORED),
        "list printed a stored value"
    );
    assert!(
        !stdout.contains(LEARNED) && !stderr.contains(LEARNED),
        "list printed a stored value"
    );
    assert!(
        !stdout.contains(&placeholder) && !stderr.contains(&placeholder),
        "list printed a placeholder"
    );

    let (code, json, stderr) = run(&home, &state, &["vault", "list", "--json"]);
    assert_eq!(code, 0, "{stderr}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
    assert_eq!(rows.len(), 2, "{json}");
    for row in &rows {
        assert!(row.get("category").is_some(), "{row}");
        assert!(row.get("rule").is_some(), "{row}");
        assert!(row.get("len").is_some(), "{row}");
        assert!(row.get("learned").is_some(), "{row}");
        assert!(row.get("index").is_some(), "{row}");
        assert!(row.get("original").is_none(), "{row}");
        assert!(row.get("placeholder").is_none(), "{row}");
        assert!(row.get("value").is_none(), "{row}");
    }
    assert!(
        !json.contains(STORED) && !json.contains(LEARNED) && !json.contains(&placeholder),
        "json list printed a stored value"
    );
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&state);
}
