#![cfg(unix)]
use assert_cmd::Command;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct Fixture {
    directory: TempDir,
    repository: PathBuf,
    home: PathBuf,
    binary: PathBuf,
}
/// `PATH` with any apexe shim directory removed.
///
/// The suite is routinely run from an apexe-governed shell, where `PATH` starts
/// with `~/.callpact/bin`. Every external tool a fixture spawns — `git` above all —
/// would then hit a shim, be refused for having no route, and fail tests that
/// are about apexe's own behaviour rather than about the ambient installation.
fn without_shim_dir() -> std::ffi::OsString {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let kept: Vec<std::path::PathBuf> = std::env::split_paths(&path)
        .filter(|directory| !directory.to_string_lossy().contains("/.callpact/"))
        .collect();
    std::env::join_paths(kept).unwrap_or(path)
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let repository = directory.path().join("rules");
        let home = directory.path().join("home");
        let binary = directory.path().join("toy");
        std::fs::create_dir_all(repository.join("overlays")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        executable(&binary, "case \"$1\" in --version) echo 'toy 1.0';; --ready) echo ready;; *) printf 'Usage: toy [OPTIONS]\\nOptions:\\n  --ready  Test operation\\n';; esac");
        let fixture = Self {
            directory,
            repository,
            home,
            binary,
        };
        fixture.git(&["init", "--quiet"]);
        fixture.overlay("toy", "unknown");
        fixture.overlay("missing-apexe-init-test", "unknown");
        fixture.commit();
        fixture
    }
    fn command(&self) -> Command {
        Command::from(self.process())
    }
    fn process(&self) -> std::process::Command {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_callpact"));
        command
            .env("HOME", &self.home)
            .env("RUST_LOG", "error")
            .env("CALLPACT_DEFAULT_OVERLAY_REPOSITORY", &self.repository)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.directory.path().display()),
            )
            .env_remove("CALLPACT_OFFLINE")
            .env_remove("APEXE_OFFLINE")
            .env_remove("CALLPACT_OVERLAY_DIRS")
            .env_remove("APEXE_OVERLAY_DIRS")
            .env_remove("CALLPACT_BINDINGS_DIR")
            .env_remove("APEXE_BINDINGS_DIR")
            .env_remove("APCORE_CONFIG")
            .env_remove("CALLPACT_SHIM_DIR")
            .env_remove("APEXE_SHIM_DIR")
            .current_dir(&self.home);
        command
    }
    fn git(&self, args: &[&str]) {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(&self.repository)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("PATH", without_shim_dir())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", &self.home)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn commit(&self) {
        self.git(&["add", "."]);
        self.git(&["commit", "--quiet", "-m", "Test rules"]);
    }
    fn overlay(&self, command: &str, variant: &str) {
        let overlay = json!({"schema_version":"2.0","command":command,"variant":variant,
            "mode":"authoritative","confidence":"low","cross_flag_ordering":false,
            "short_flag_bundling":false,"streaming_stdin_safe":false,
            "commands":[{"path":[],"flags":[{"long":"--ready","type":"boolean","description":"Test operation"}],
            "annotations":{"readonly":true,"destructive":false,"idempotent":true,"requires_approval":false,"open_world":false}}]});
        std::fs::write(
            self.repository.join(format!("overlays/{command}.json")),
            serde_json::to_vec(&overlay).unwrap(),
        )
        .unwrap();
    }
    fn init(&self, args: &[&str]) -> Value {
        let output = self
            .command()
            .args(["init", "--format", "json"])
            .args(args)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        serde_json::from_slice(&output).unwrap()
    }
    fn binding(&self) -> PathBuf {
        self.home.join(".callpact/bindings/cli.toy.binding.yaml")
    }
}
fn executable(path: &Path, contents: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, format!("#!/bin/sh\n{contents}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn test_init_table_shows_ordered_progress_without_enabling_logs() {
    let fixture = Fixture::new();
    let output = fixture
        .command()
        .args(["init", "--log-level", "off"])
        .assert()
        .success()
        .stderr("")
        .get_output()
        .stdout
        .clone();
    let output = String::from_utf8(output).unwrap();
    let stages = [
        "[1/3] Preparing CLI rules...",
        "[2/3] Scanning 2 candidate tool(s)...",
        "[1/2] Checking missing-apexe-init-test...",
        "[2/2] Checking toy...",
        "[3/3] Saving bindings and ACL...",
        "Initialized 1 binding(s)",
    ];
    let mut remaining = output.as_str();
    for stage in stages {
        let position = remaining
            .find(stage)
            .unwrap_or_else(|| panic!("Missing {stage}: {output}"));
        remaining = &remaining[position + stage.len()..];
    }
}

#[test]
fn test_init_json_suppresses_progress_and_keeps_a_single_report() {
    let fixture = Fixture::new();
    let output = fixture
        .command()
        .args(["init", "--format", "json", "--log-level", "off"])
        .assert()
        .success()
        .stderr("")
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["written"], json!(["cli.toy"]));
    assert!(!String::from_utf8(output).unwrap().contains("[1/3]"));
}

#[tokio::test]
async fn test_init_flushes_progress_before_a_blocked_tool_scan_completes() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::time::{timeout, Duration};
    let fixture = Fixture::new();
    executable(&fixture.binary, "case \"$1\" in --version) echo 'toy 1.0';; *) while [ ! -f scan-release ]; do /bin/sleep 0.01; done; printf 'Usage: toy [OPTIONS]\\nOptions:\\n  --ready  Test operation\\n';; esac");
    let mut command = tokio::process::Command::from(fixture.process());
    let mut child = command
        .args(["init", "--log-level", "off"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let first = timeout(Duration::from_secs(5), lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first, "[1/3] Preparing CLI rules...");
    wait_for_tool_progress(&mut lines).await;
    assert!(child.try_wait().unwrap().is_none());
    std::fs::write(fixture.home.join("scan-release"), "").unwrap();
    let mut completed = false;
    timeout(Duration::from_secs(10), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            completed |= line.contains("Initialized 1 binding(s)");
        }
        assert!(child.wait().await.unwrap().success());
    })
    .await
    .unwrap();
    assert!(completed);
}

async fn wait_for_tool_progress(
    lines: &mut tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStdout>>,
) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.contains("Checking toy...") {
                return;
            }
        }
        panic!("Tool progress was not emitted before scanning");
    })
    .await
    .unwrap();
}

#[test]
fn test_init_generates_bindings_acl_and_a_working_exec_without_scan() {
    let fixture = Fixture::new();
    let report = fixture.init(&[]);
    assert_eq!(report["degraded"], false);
    assert_eq!(report["written"], json!(["cli.toy"]));
    assert!(fixture.binding().exists());
    fixture
        .command()
        .args(["list", "--format", "json"])
        .assert()
        .success()
        .stdout(predicates::str::contains("cli.toy"));
    fixture
        .command()
        .args(["exec", "--", "toy", "--ready"])
        .assert()
        .success()
        .stdout("ready\n");
    assert!(!fixture.home.join(".profile").exists());
    assert!(!fixture
        .home
        .join(".callpact/bin/.apexe-shims.json")
        .exists());
}

#[test]
fn test_init_is_idempotent_offline_and_preserves_custom_binding_and_policy() {
    let fixture = Fixture::new();
    fixture.init(&[]);
    let mut modules =
        callpact::output::load_modules_from_dir(fixture.binding().parent().unwrap(), None).unwrap();
    modules[0].metadata.remove("apexe_init_source");
    modules[0].description = "User-maintained binding".into();
    callpact::output::YamlOutput::without_verification()
        .write(&modules, fixture.binding().parent().unwrap(), false)
        .unwrap();
    let acl = fixture.home.join(".callpact/acl.yaml");
    std::fs::write(&acl, "rules:\n- callers: ['*']\n  targets: ['cli.toy']\n  effect: deny\n  description: Custom policy\ndefault_effect: allow\n").unwrap();
    let previous = std::fs::read(fixture.binding()).unwrap();
    std::fs::remove_dir_all(&fixture.repository).unwrap();
    let report = fixture.init(&["--offline"]);
    assert_eq!(report["written"], json!([]));
    assert_eq!(std::fs::read(fixture.binding()).unwrap(), previous);
    let policy = callpact::governance::AclManager::from_config(&acl).unwrap();
    assert_eq!(policy.explain_external("cli.toy").effect, "deny");
    assert_eq!(policy.explain_external("cli.other").effect, "allow");
}

#[test]
fn test_init_reports_absent_tools_and_variant_mismatches() {
    let fixture = Fixture::new();
    fixture.overlay("toy", "gnu");
    fixture.commit();
    let output = fixture
        .command()
        .args(["init", "--format", "json"])
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&output).unwrap();
    assert!(report["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["status"] == "not_installed"));
    assert!(report["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["status"] == "no_matching_overlay"));
    assert!(!fixture.binding().exists());
}

#[test]
fn test_init_explicit_source_and_pin_use_managed_committed_snapshot() {
    let fixture = Fixture::new();
    let output = fixture
        .command()
        .env("CALLPACT_DEFAULT_OVERLAY_REPOSITORY", "/missing/default")
        .args(["init", "--overlays"])
        .arg(&fixture.repository)
        .args(["--ref", "HEAD", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&output).unwrap();
    assert!(report["corpora"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| url::Url::parse(item["repository"].as_str().unwrap())
            .unwrap()
            .to_file_path()
            .unwrap()
            == fixture.repository.canonicalize().unwrap()));
    assert!(fixture.binding().exists());
}

#[test]
fn test_init_refresh_updates_managed_bindings_only() {
    let fixture = Fixture::new();
    fixture.init(&[]);
    let mut overlay: Value = serde_json::from_slice(
        &std::fs::read(fixture.repository.join("overlays/toy.json")).unwrap(),
    )
    .unwrap();
    overlay["commands"][0]["flags"][0]["long"] = json!("--changed");
    std::fs::write(
        fixture.repository.join("overlays/toy.json"),
        serde_json::to_vec(&overlay).unwrap(),
    )
    .unwrap();
    fixture.commit();
    fixture.init(&[]);
    let modules =
        callpact::output::load_modules_from_dir(fixture.binding().parent().unwrap(), None).unwrap();
    assert!(modules[0].input_schema["properties"].get("ready").is_some());
    let refreshed = fixture.init(&["--refresh"]);
    assert_eq!(refreshed["written"], json!(["cli.toy"]), "{refreshed}");
    let modules =
        callpact::output::load_modules_from_dir(fixture.binding().parent().unwrap(), None).unwrap();
    assert!(modules[0].input_schema["properties"]
        .get("changed")
        .is_some());
}

#[test]
fn test_init_refresh_preserves_unowned_bindings_and_configuration() {
    let fixture = Fixture::new();
    fixture.init(&[]);
    let mut modules =
        callpact::output::load_modules_from_dir(fixture.binding().parent().unwrap(), None).unwrap();
    modules[0].metadata.remove("apexe_init_source");
    callpact::output::YamlOutput::without_verification()
        .write(&modules, fixture.binding().parent().unwrap(), false)
        .unwrap();
    let previous = std::fs::read(fixture.binding()).unwrap();
    let config = fixture.home.join(".callpact/config.yaml");
    std::fs::write(&config, "log_level: warn\n").unwrap();
    fixture.init(&["--refresh"]);
    assert_eq!(std::fs::read(fixture.binding()).unwrap(), previous);
    assert_eq!(
        std::fs::read_to_string(config).unwrap(),
        "log_level: warn\n"
    );
}

#[test]
fn test_init_explicit_invalid_source_fails_without_fallback() {
    let fixture = Fixture::new();
    fixture
        .command()
        .args(["init", "--overlays", "/missing/rules"])
        .assert()
        .failure();
    assert!(!fixture.binding().exists());
    fixture
        .command()
        .args(["init", "--overlays", "ssh://git@example.invalid/rules"])
        .assert()
        .failure();
}

#[test]
fn test_init_default_source_failure_reports_conservative_fallback() {
    let fixture = Fixture::new();
    let output = fixture
        .command()
        .env("CALLPACT_DEFAULT_OVERLAY_REPOSITORY", "/missing/rules")
        .args(["init", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["degraded"], true);
    assert!(report["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning.as_str().unwrap().contains("fallback")));
}

#[test]
fn test_init_offline_uses_configured_overlay_directory() {
    let fixture = Fixture::new();
    let output = fixture
        .command()
        .env("CALLPACT_OVERLAY_DIRS", fixture.repository.join("overlays"))
        .args(["init", "--offline", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["degraded"], false);
    assert!(fixture.binding().exists());
    assert!(!fixture.home.join(".callpact/corpora").exists());
}

#[test]
fn test_init_bad_acl_fails_before_writing_bindings() {
    let fixture = Fixture::new();
    std::fs::create_dir_all(fixture.home.join(".callpact")).unwrap();
    std::fs::write(fixture.home.join(".callpact/acl.yaml"), "invalid: [").unwrap();
    fixture.command().args(["init"]).assert().failure();
    assert!(!fixture.binding().exists());
}

#[test]
fn test_init_uses_clean_path_while_shims_are_active() {
    let fixture = Fixture::new();
    fixture.init(&[]);
    fixture
        .command()
        .args(["env", "--enable", "--shell", "sh"])
        .assert()
        .success();
    let shims = fixture.home.join(".callpact/bin");
    fixture
        .command()
        .env("CALLPACT_SHIM_DIR", &shims)
        .env(
            "PATH",
            format!(
                "{}:{}:/usr/bin:/bin",
                shims.display(),
                fixture.directory.path().display()
            ),
        )
        .args(["init", "--refresh"])
        .assert()
        .success();
    let modules =
        callpact::output::load_modules_from_dir(fixture.binding().parent().unwrap(), None).unwrap();
    assert_eq!(
        modules[0].target,
        format!("exec://{}", fixture.binary.display())
    );
}

#[test]
fn test_init_replaces_overlays_command_and_rejects_blank_sources() {
    let fixture = Fixture::new();
    fixture
        .command()
        .args(["overlays", "list"])
        .assert()
        .code(2);
    fixture
        .command()
        .args(["init", "--overlays", " "])
        .assert()
        .code(2);
}

#[test]
fn test_init_refresh_preserves_an_edited_binding_with_ownership_marker() {
    let fixture = Fixture::new();
    fixture.init(&[]);
    let mut modules =
        callpact::output::load_modules_from_dir(fixture.binding().parent().unwrap(), None).unwrap();
    modules[0].description = "Edited description".into();
    callpact::output::YamlOutput::without_verification()
        .write(&modules, fixture.binding().parent().unwrap(), false)
        .unwrap();
    let previous = std::fs::read(fixture.binding()).unwrap();
    let report = fixture.init(&["--refresh"]);
    assert_eq!(report["written"], json!([]));
    assert_eq!(std::fs::read(fixture.binding()).unwrap(), previous);
}

#[test]
fn test_init_recreates_missing_acl_without_rewriting_bindings() {
    let fixture = Fixture::new();
    fixture.init(&[]);
    let previous = std::fs::read(fixture.binding()).unwrap();
    let acl = fixture.home.join(".callpact/acl.yaml");
    std::fs::remove_file(&acl).unwrap();
    fixture.init(&[]);
    assert_eq!(std::fs::read(fixture.binding()).unwrap(), previous);
    let policy = callpact::governance::AclManager::from_config(&acl).unwrap();
    assert_eq!(policy.explain_external("cli.toy").effect, "allow");
}

/// A scan that changes no rule must not rewrite the policy file.
///
/// `write_acl` re-serializes the whole document, so an unnecessary write costs
/// the operator every comment they wrote in `acl.yaml` — as a side effect of
/// scanning a tool, which is not a policy action.
#[test]
fn test_a_scan_that_changes_no_rule_leaves_the_acl_file_untouched() {
    let fixture = Fixture::new();
    fixture.init(&[]);
    let acl = fixture.home.join(".callpact/acl.yaml");
    let mut commented = std::fs::read_to_string(&acl).unwrap();
    commented.insert_str(0, "# operator note: why this policy exists\n");
    std::fs::write(&acl, &commented).unwrap();

    // Re-initialising re-scans the same tool, so the merged policy is identical.
    fixture.init(&[]);
    assert_eq!(
        std::fs::read_to_string(&acl).unwrap(),
        commented,
        "an unchanged policy must be left byte-for-byte alone"
    );
}

#[test]
fn test_init_failed_refresh_retains_snapshot_bindings_and_acl() {
    let fixture = Fixture::new();
    let initial = fixture.init(&[]);
    let binding = std::fs::read(fixture.binding()).unwrap();
    let acl = std::fs::read(fixture.home.join(".callpact/acl.yaml")).unwrap();
    std::fs::write(fixture.repository.join("overlays/toy.json"), "invalid").unwrap();
    fixture.commit();
    fixture
        .command()
        .args(["init", "--refresh"])
        .assert()
        .failure();
    assert_eq!(std::fs::read(fixture.binding()).unwrap(), binding);
    assert_eq!(
        std::fs::read(fixture.home.join(".callpact/acl.yaml")).unwrap(),
        acl
    );
    let after = fixture.init(&[]);
    assert_eq!(
        after["corpora"][0]["commit"],
        initial["corpora"][0]["commit"]
    );
}

#[test]
fn test_init_offline_default_falls_back_and_explicit_remote_fails() {
    let fixture = Fixture::new();
    let output = fixture
        .command()
        .env(
            "CALLPACT_DEFAULT_OVERLAY_REPOSITORY",
            "https://example.invalid/rules",
        )
        .args(["init", "--offline", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["degraded"], true);
    assert_eq!(report["native_ready"], json!([]));
    assert!(!fixture.home.join(".callpact/corpora").exists());
    fixture
        .command()
        .args([
            "init",
            "--offline",
            "--overlays",
            "https://example.invalid/rules",
        ])
        .assert()
        .failure()
        .stderr(predicates::str::contains("disabled"));
}

#[test]
fn test_init_reports_scan_failure_and_nonzero_exit() {
    let fixture = Fixture::new();
    executable(
        &fixture.binary,
        "case \"$1\" in --version) echo 'toy 1.0';; *) exec /bin/sleep 5;; esac",
    );
    let output = fixture
        .command()
        .args(["init", "--timeout", "1", "--format", "json"])
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&output).unwrap();
    assert!(report["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tool| tool["status"] == "failed"));
    assert!(!fixture.binding().exists());
}

#[test]
fn test_init_json_preference_controls_captured_output_and_preserves_native_output() {
    for enabled in [false, true] {
        let fixture = Fixture::new();
        executable(&fixture.binary, "case \"$1\" in --version) echo 'toy 1.0';; --help) printf 'Usage: toy [OPTIONS]\\nOptions:\\n  --json  Print JSON output\\n';; --json) echo '{\"mode\":\"json\"}';; *) echo plain;; esac");
        let path = fixture.repository.join("overlays/toy.json");
        let mut overlay: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        overlay["commands"][0]["flags"][0]["long"] = json!("--json");
        std::fs::write(&path, serde_json::to_vec(&overlay).unwrap()).unwrap();
        fixture.commit();
        std::fs::create_dir_all(fixture.home.join(".callpact")).unwrap();
        std::fs::write(
            fixture.home.join(".callpact/config.yaml"),
            format!("json_output_preference: {enabled}\n"),
        )
        .unwrap();
        fixture.init(&[]);
        let modules =
            callpact::output::load_modules_from_dir(fixture.binding().parent().unwrap(), None)
                .unwrap();
        assert_eq!(modules[0].metadata.contains_key("json_flag"), enabled);
        let output = fixture
            .command()
            .args(["exec", "cli.toy"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let result: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(
            result["stdout"],
            if enabled {
                "{\"mode\":\"json\"}\n"
            } else {
                "plain\n"
            }
        );
        fixture
            .command()
            .args(["exec", "--", "toy"])
            .assert()
            .success()
            .stdout("plain\n");
    }
}

#[test]
fn test_init_changed_default_source_does_not_reuse_old_named_corpus() {
    let fixture = Fixture::new();
    std::fs::write(fixture.repository.join("manifest.json"),
        r#"{"schema_version":"1.0","name":"cli-permissions","description":"Test source","version":"0.1.0","overlay_directory":"overlays","license":"Apache-2.0"}"#).unwrap();
    fixture.commit();
    fixture.init(&[]);
    let report = fixture
        .command()
        .env(
            "CALLPACT_DEFAULT_OVERLAY_REPOSITORY",
            "https://example.invalid/new-rules",
        )
        .args(["init", "--offline", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(report["degraded"], true);
    assert!(report["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning.as_str().unwrap().contains("disabled")));
    fixture
        .command()
        .env(
            "CALLPACT_DEFAULT_OVERLAY_REPOSITORY",
            "https://example.invalid/new-rules",
        )
        .args(["init", "--offline", "--refresh"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("disabled"));
}

#[test]
fn test_init_pattern_excluded_custom_binding_is_preserved() {
    let fixture = Fixture::new();
    fixture.init(&[]);
    let mut modules =
        callpact::output::load_modules_from_dir(fixture.binding().parent().unwrap(), None).unwrap();
    modules[0].metadata.remove("apexe_init_source");
    modules[0].description = "Custom binding outside the selected pattern".into();
    callpact::output::YamlOutput::without_verification()
        .write(&modules, fixture.binding().parent().unwrap(), false)
        .unwrap();
    let previous = std::fs::read(fixture.binding()).unwrap();
    std::fs::write(
        fixture.home.join(".callpact/apcore.yaml"),
        "version: \"1.0\"\nproject:\n  name: apexe-test\nbindings:\n  pattern: '*.custom.yaml'\n",
    )
    .unwrap();
    let report = fixture.init(&[]);
    assert_eq!(std::fs::read(fixture.binding()).unwrap(), previous);
    assert_eq!(report["preserved"], json!(["cli.toy"]));
    assert_eq!(report["degraded"], true);
    assert_eq!(report["native_ready"], json!([]));
}

#[test]
fn test_init_refuses_new_bindings_excluded_by_configured_pattern() {
    let fixture = Fixture::new();
    std::fs::create_dir_all(fixture.home.join(".callpact")).unwrap();
    std::fs::write(
        fixture.home.join(".callpact/apcore.yaml"),
        "version: \"1.0\"\nproject:\n  name: apexe-test\nbindings:\n  pattern: '*.custom.yaml'\n",
    )
    .unwrap();
    fixture
        .command()
        .args(["init"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("bindings.pattern"));
    assert!(!fixture.binding().exists());
    assert!(!fixture.home.join(".callpact/acl.yaml").exists());
}

fn toy_routes(fixture: &Fixture, routes: &[&str]) -> PathBuf {
    let path = fixture.repository.join("overlays/toy.json");
    let mut overlay: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    overlay["commands"].as_array_mut().unwrap().truncate(1);
    for route in routes {
        let mut command = overlay["commands"][0].clone();
        command["path"] = json!(route.split_whitespace().collect::<Vec<_>>());
        overlay["commands"].as_array_mut().unwrap().push(command);
    }
    std::fs::write(&path, serde_json::to_vec(&overlay).unwrap()).unwrap();
    path
}

#[test]
fn test_scan_archives_removed_overlay_route_only_after_successful_write() {
    let fixture = Fixture::new();
    let path = toy_routes(&fixture, &["group list", "group remove"]);
    let scan = |extra: &[&str]| {
        fixture
            .command()
            .args(["scan", "--offline", "--no-cache", "--overlay"])
            .arg(&path)
            .args(extra)
            .arg("toy")
            .assert()
            .success();
    };
    let removed = fixture
        .binding()
        .with_file_name("cli.toy.group.remove.binding.yaml");
    scan(&[]);
    let original = std::fs::read(&removed).unwrap();
    let exec = || {
        fixture
            .command()
            .args(["exec", "--dry-run", "--", "toy", "group", "remove"])
            .assert()
    };
    exec().success();
    toy_routes(&fixture, &["group", "group list"]);
    scan(&["--dry-run"]);
    assert_eq!(std::fs::read(&removed).unwrap(), original);
    let unrelated = removed.with_file_name("cli.unrelated.binding.yaml");
    std::fs::write(&unrelated, "invalid: [").unwrap();
    scan(&[]);
    assert!(!removed.exists());
    assert_eq!(std::fs::read_to_string(&unrelated).unwrap(), "invalid: [");
    std::fs::remove_file(unrelated).unwrap();
    exec().failure();
    let backup = std::fs::read_dir(removed.parent().unwrap())
        .unwrap()
        .flatten()
        .map(|entry| entry.path().join(removed.file_name().unwrap()))
        .find(|file| file.is_file())
        .unwrap();
    assert_eq!(std::fs::read(backup).unwrap(), original);
    scan(&[]);
    assert!(!removed.exists());
}

#[test]
fn test_init_refresh_retires_only_unchanged_obsolete_routes() {
    let fixture = Fixture::new();
    toy_routes(&fixture, &["old", "edited"]);
    fixture.commit();
    fixture.init(&[]);
    let old = fixture.binding().with_file_name("cli.toy.old.binding.yaml");
    let edited = fixture
        .binding()
        .with_file_name("cli.toy.edited.binding.yaml");
    let contents = std::fs::read_to_string(&edited)
        .unwrap()
        .replace("Test operation", "Custom option");
    assert!(contents.contains("Custom option"));
    std::fs::write(&edited, &contents).unwrap();
    toy_routes(&fixture, &[]);
    fixture.commit();
    fixture.init(&[]);
    assert!(old.exists());
    let refreshed = fixture.init(&["--refresh"]);
    assert!(!old.exists(), "{refreshed}");
    assert!(!refreshed["native_ready"]
        .as_array()
        .unwrap()
        .contains(&json!("cli.toy.old")));
    assert_eq!(std::fs::read_to_string(edited).unwrap(), contents);
}

#[test]
fn test_unknown_required_capability_blocks_only_the_matching_variant_on_refresh() {
    let fixture = Fixture::new();
    fixture.overlay("other", "unknown");
    std::fs::copy(&fixture.binary, fixture.directory.path().join("other")).unwrap();
    fixture.commit();
    fixture.init(&[]);
    assert!(fixture.binding().is_file());
    let file = fixture.repository.join("overlays/toy.json");
    let mut doc: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    doc["requires"] = json!(["routes", "future-grammar"]);
    doc["future_behavior"] = json!(true);
    std::fs::write(&file, serde_json::to_vec(&doc).unwrap()).unwrap();
    fixture.commit();
    let result = fixture.init(&["--refresh"]);
    assert_eq!(result["degraded"], true);
    assert!(result["warnings"].to_string().contains("future-grammar"));
    assert!(!fixture.binding().exists());
    assert_eq!(result["written"], json!(["cli.other"]));
    fixture
        .command()
        .args(["scan", "--offline", "toy"])
        .assert()
        .failure();
    fixture
        .command()
        .args(["exec", "--dry-run", "--", "toy", "--ready"])
        .assert()
        .failure();
    fixture
        .command()
        .args(["exec", "--dry-run", "--", "other", "--ready"])
        .assert()
        .success();
    fixture
        .command()
        .args(["scan", "--offline", "--overlay"])
        .arg(file)
        .arg("toy")
        .assert()
        .failure();
}

#[test]
fn test_refresh_retires_removed_commands_and_unmatched_overlays() {
    for removed in [true, false] {
        let fixture = Fixture::new();
        fixture.overlay("other", "unknown");
        std::fs::copy(&fixture.binary, fixture.directory.path().join("other")).unwrap();
        fixture.commit();
        fixture.init(&[]);
        let file = fixture.repository.join("overlays/toy.json");
        if removed {
            std::fs::remove_file(file).unwrap();
        } else {
            fixture.overlay("toy", "gnu");
        }
        fixture.commit();
        let report = fixture.init(&["--refresh"]);
        assert_eq!(report["native_ready"], json!(["cli.other"]));
        assert!(!fixture.binding().exists());
        fixture
            .command()
            .args(["exec", "--dry-run", "--", "toy", "--ready"])
            .assert()
            .failure();
    }
}

#[test]
fn test_blocked_variant_retires_binding_after_binary_replacement() {
    let fixture = Fixture::new();
    fixture.init(&[]);
    let personal = fixture.home.join(".callpact/overlays");
    std::fs::create_dir_all(&personal).unwrap();
    std::fs::write(
        personal.join("future.json"),
        r#"{"command":"toy","variant":"gnu","schema_version":"2.0","requires":["future"]}"#,
    )
    .unwrap();
    fixture
        .command()
        .args(["scan", "--offline", "toy"])
        .assert()
        .success();
    executable(&fixture.binary, "echo 'toy (GNU coreutils) 9.4'");
    fixture
        .command()
        .args(["scan", "--offline", "toy"])
        .assert()
        .failure();
    assert!(!fixture.binding().exists());
    fixture
        .command()
        .args(["exec", "--dry-run", "--", "toy", "--ready"])
        .assert()
        .failure();
}

#[test]
fn test_local_typo_preserves_bindings_and_allows_explicit_replacement() {
    let fixture = Fixture::new();
    fixture.init(&[]);
    let original = std::fs::read(fixture.binding()).unwrap();
    let personal = fixture.home.join(".callpact/overlays");
    std::fs::create_dir_all(&personal).unwrap();
    std::fs::write(
        personal.join("typo.json"),
        r#"{"command":"toy","variant":"unknown","schema_version":"2.0","typo":true}"#,
    )
    .unwrap();
    fixture
        .command()
        .args(["scan", "--offline", "toy"])
        .assert()
        .failure();
    assert_eq!(std::fs::read(fixture.binding()).unwrap(), original);
    fixture
        .command()
        .args(["scan", "--offline", "--overlay"])
        .arg(fixture.repository.join("overlays/toy.json"))
        .arg("toy")
        .assert()
        .success();
}

#[test]
fn test_invalid_triggers_and_duplicate_variants_preserve_active_snapshot() {
    let fixture = Fixture::new();
    let initial = fixture.init(&[]);
    let path = fixture.repository.join("overlays/toy.json");
    let original = std::fs::read(&path).unwrap();
    let binding = std::fs::read(fixture.binding()).unwrap();
    let mut doc: Value = serde_json::from_slice(&original).unwrap();
    doc["requires"] = json!(["routes"]);
    doc["commands"][0]["annotations"] =
        json!({"readonly":true,"approval_flags":["ready"],"writes_with":["raedy"]});
    std::fs::write(&path, doc.to_string()).unwrap();
    for case in ["writes_with", "duplicate", "future"] {
        if case != "writes_with" {
            std::fs::write(&path, &original).unwrap();
            let duplicate = fixture.repository.join("overlays/duplicate.json");
            if case == "duplicate" {
                std::fs::write(duplicate, &original).unwrap();
            } else {
                doc["requires"] = json!(["routes", "future"]);
                std::fs::write(duplicate, doc.to_string()).unwrap();
            }
        }
        fixture.commit();
        fixture
            .command()
            .args(["init", "--refresh"])
            .assert()
            .failure();
        assert_eq!(std::fs::read(fixture.binding()).unwrap(), binding);
        assert_eq!(fixture.init(&["--offline"])["corpora"], initial["corpora"]);
    }
}

fn add_other(fixture: &Fixture) {
    fixture.overlay("other", "unknown");
    std::fs::copy(&fixture.binary, fixture.directory.path().join("other")).unwrap();
}

fn acl_effect(fixture: &Fixture, id: &str, caller: &str) -> String {
    callpact::governance::AclManager::from_config(&fixture.home.join(".callpact/acl.yaml"))
        .unwrap()
        .explain_for(caller, id)
        .effect
        .to_string()
}

#[test]
fn test_refresh_keeps_denials_on_edited_siblings() {
    let f = Fixture::new();
    let file = toy_routes(&f, &["remote"]);
    let mut doc: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    doc["commands"][1]["annotations"]["open_world"] = json!(true);
    std::fs::write(&file, doc.to_string()).unwrap();
    f.commit();
    f.init(&[]);
    let remote = f.binding().with_file_name("cli.toy.remote.binding.yaml");
    let edited = std::fs::read_to_string(&remote)
        .unwrap()
        .replace("Test operation", "Custom label");
    std::fs::write(&remote, &edited).unwrap();
    assert_eq!(acl_effect(&f, "cli.toy.remote", "local"), "deny");
    for remove in [false, true] {
        if remove {
            toy_routes(&f, &[]);
            f.commit();
        }
        let report = f.init(&["--refresh"]);
        assert_eq!(std::fs::read_to_string(&remote).unwrap(), edited);
        assert_eq!(
            acl_effect(&f, "cli.toy.remote", "local"),
            "deny",
            "{report}"
        );
        f.command()
            .args(["exec", "--dry-run", "--", "toy", "remote", "--ready"])
            .assert()
            .failure()
            .stdout(predicates::str::contains("ACL_DENIED"));
    }
}

#[test]
fn test_refresh_drops_retired_acl_targets_before_id_reuse() {
    let f = Fixture::new();
    add_other(&f);
    f.commit();
    f.init(&[]);
    assert_eq!(acl_effect(&f, "cli.toy", "@external"), "allow");
    let file = f.repository.join("overlays/toy.json");
    std::fs::remove_file(&file).unwrap();
    f.commit();
    let report = f.init(&["--refresh"]);
    assert_eq!(report["retired"], json!(["cli.toy"]));
    assert_eq!(acl_effect(&f, "cli.toy", "@external"), "deny");
    f.overlay("toy", "unknown");
    let mut doc: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    doc["commands"][0]["annotations"]["readonly"] = json!(false);
    std::fs::write(&file, doc.to_string()).unwrap();
    f.command()
        .args(["scan", "--offline", "--overlay"])
        .arg(file)
        .arg("toy")
        .assert()
        .success();
    f.command()
        .args([
            "exec",
            "--as",
            "@external",
            "--dry-run",
            "--",
            "toy",
            "--ready",
        ])
        .assert()
        .failure()
        .stdout(predicates::str::contains("ACL_DENIED"));
}

#[test]
fn test_refresh_reconciles_configured_directory_against_owned_files() {
    let f = Fixture::new();
    add_other(&f);
    let rules = f.repository.join("overlays");
    let init = |dir: &Path| {
        f.command()
            .env("CALLPACT_OVERLAY_DIRS", dir)
            .args(["init", "--offline", "--refresh", "--format", "json"])
            .assert()
    };
    init(&rules).success();
    assert!(f.binding().exists());
    std::fs::remove_file(rules.join("toy.json")).unwrap();
    std::fs::write(rules.join("broken.json"), "{").unwrap();
    let _ = init(&rules);
    assert!(f.binding().exists());
    std::fs::remove_file(rules.join("broken.json")).unwrap();
    init(&rules).success();
    assert!(!f.binding().exists());
    assert_eq!(acl_effect(&f, "cli.toy", "@external"), "deny");
}

#[test]
fn test_force_replacement_reconciles_owned_bindings_immediately() {
    let f = Fixture::new();
    f.init(&[]);
    let replacement = Fixture::new();
    add_other(&replacement);
    std::fs::remove_file(replacement.repository.join("overlays/toy.json")).unwrap();
    replacement.commit();
    std::fs::copy(&f.binary, f.directory.path().join("other")).unwrap();
    let source = replacement.repository.to_str().unwrap();
    for option in ["--force", "--refresh"] {
        let report = f.init(&["--overlays", source, option]);
        assert_eq!(report["native_ready"], json!(["cli.other"]));
        assert!(!f.binding().exists());
        assert_eq!(acl_effect(&f, "cli.toy", "@external"), "deny");
    }
}

#[test]
fn test_explicit_ref_change_reconciles_previous_snapshot() {
    let f = Fixture::new();
    add_other(&f);
    f.commit();
    f.init(&[]);
    std::fs::remove_file(f.repository.join("overlays/toy.json")).unwrap();
    f.commit();
    f.git(&["tag", "replacement"]);
    let report = f.init(&["--ref", "replacement"]);
    assert_eq!(report["retired"], json!(["cli.toy"]));
    assert!(!f.binding().exists());
}

#[test]
fn test_unknown_required_capability_retires_same_variant_on_other_path() {
    let f = Fixture::new();
    add_other(&f);
    f.commit();
    f.init(&[]);
    let bin = f.home.join("bin");
    std::fs::create_dir(&bin).unwrap();
    std::fs::copy(&f.binary, bin.join("toy")).unwrap();
    let file = f.repository.join("overlays/toy.json");
    let mut doc: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    doc["requires"] = json!(["future", "routes"]);
    std::fs::write(&file, doc.to_string()).unwrap();
    f.commit();
    f.command()
        .env(
            "PATH",
            format!(
                "{}:{}:/usr/bin:/bin",
                bin.display(),
                f.directory.path().display()
            ),
        )
        .args(["init", "--refresh"])
        .assert()
        .success();
    assert!(!f.binding().exists());
    assert_eq!(acl_effect(&f, "cli.toy", "@external"), "deny");
    f.command()
        .args([
            "exec",
            "--dry-run",
            "cli.toy",
            "--input",
            r#"{"ready":true}"#,
        ])
        .assert()
        .failure();
    f.command()
        .args(["exec", "--dry-run", "--", "toy", "--ready"])
        .assert()
        .failure();
}

#[test]
fn test_invalid_requirement_type_prevents_local_fallback() {
    let f = Fixture::new();
    f.init(&[]);
    let original = std::fs::read(f.binding()).unwrap();
    let dir = f.home.join(".callpact/overlays");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("bad.json"),
        r#"{"command":"toy","variant":"unknown","schema_version":"2.0","requires":"routes"}"#,
    )
    .unwrap();
    f.command()
        .args(["scan", "--offline", "toy"])
        .assert()
        .failure();
    assert_eq!(std::fs::read(f.binding()).unwrap(), original);
    f.command()
        .args(["scan", "--offline", "--overlay"])
        .arg(f.repository.join("overlays/toy.json"))
        .arg("toy")
        .assert()
        .success();
}

#[test]
fn test_unknown_required_capability_rejects_duplicate_header_before_install() {
    let f = Fixture::new();
    add_other(&f);
    f.commit();
    let original = f.init(&[]);
    let file = f.repository.join("overlays/toy.json");
    let mut doc: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    for names in [
        json!(["routes", "future", "future"]),
        json!(["routes", "routes", "future"]),
    ] {
        doc["requires"] = names;
        std::fs::write(&file, doc.to_string()).unwrap();
        f.commit();
        f.command().args(["init", "--refresh"]).assert().failure();
        assert!(f.binding().exists());
        assert_eq!(f.init(&["--offline"])["corpora"], original["corpora"]);
    }
}

#[test]
fn test_merged_trigger_follows_flag_displaced_by_scanned_operand() {
    let f = Fixture::new();
    executable(
        &f.binary,
        r#"case "$1" in --version) echo 'toy 1.0';; *) printf 'Usage: toy [OPTIONS] [OUTPUT]\nOptions:\n  --output <FILE>  Output file\n';; esac"#,
    );
    let overlay = json!({"schema_version":"2.0","command":"toy","variant":"unknown",
        "requires":["routes"],"mode":"merge",
        "commands":[{"path":[],"flags":[{"long":"--output","type":"string"}],
        "annotations":{"readonly":false,"approval_flags":["output"],"writes_with":["output"]}}]});
    std::fs::write(f.repository.join("overlays/toy.json"), overlay.to_string()).unwrap();
    f.commit();
    f.init(&[]);
    let plan = |input: &str| -> Value {
        let output = f
            .command()
            .args(["exec", "--dry-run", "cli.toy", "--input", input])
            .assert()
            .success();
        serde_json::from_slice(&output.get_output().stdout).unwrap()
    };
    let flag = plan(r#"{"output_option":"report"}"#);
    assert_eq!(flag["argv"], json!(["--output", "report"]));
    assert_eq!(flag["approval_required"], true);
    assert_eq!(
        flag["annotations"]["extra"]["x-apexe-writes-with"],
        json!(["output_option"])
    );
    assert_eq!(plan(r#"{"output":"report"}"#)["approval_required"], false);
}

#[test]
fn test_local_archive_refresh_reuses_path_and_applies_new_snapshot() {
    let fixture = Fixture::new();
    for name in ["toy", "missing-apexe-init-test"] {
        let path = fixture.repository.join(format!("overlays/{name}.json"));
        let mut overlay: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        overlay["requires"] = json!(["routes"]);
        std::fs::write(path, serde_json::to_vec(&overlay).unwrap()).unwrap();
    }
    std::fs::write(fixture.repository.join("manifest.json"),
        r#"{"schema_version":"1.0","name":"rules","description":"Test rules","version":"1.0.0","overlay_directory":"overlays","license":"Apache-2.0"}"#).unwrap();
    let archive = fixture.directory.path().join("rules with spaces.tar.gz");
    let package = || {
        let output = std::fs::File::create(&archive).unwrap();
        let gzip = flate2::write::GzEncoder::new(output, flate2::Compression::default());
        let mut tar = tar::Builder::new(gzip);
        tar.append_dir_all("rules/overlays", fixture.repository.join("overlays"))
            .unwrap();
        tar.append_path_with_name(
            fixture.repository.join("manifest.json"),
            "rules/manifest.json",
        )
        .unwrap();
        tar.into_inner().unwrap().finish().unwrap();
    };
    package();
    let init = |refresh: bool| {
        let mut command = fixture.command();
        command
            .args(["init", "--offline", "--overlays"])
            .arg(&archive)
            .args(["--format", "json"]);
        if refresh {
            command.arg("--refresh");
        }
        let output = command.assert().success().get_output().stdout.clone();
        serde_json::from_slice::<Value>(&output).unwrap()
    };
    let first = init(false);
    std::fs::write(fixture.repository.join("manifest.json"),
        r#"{"schema_version":"1.0","name":"rules","description":"Test rules","version":"1.0.1","overlay_directory":"overlays","license":"Apache-2.0"}"#).unwrap();
    package();
    let updated = init(true);
    assert_eq!(updated["corpora"][0]["manifest"]["version"], "1.0.1");
    assert_ne!(
        first["corpora"][0]["commit"],
        updated["corpora"][0]["commit"]
    );
    assert!(fixture.binding().exists());
}
