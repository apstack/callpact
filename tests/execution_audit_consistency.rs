//! Regression tests for governed direct execution, audit consistency, sandbox
//! backend failures, cancellation, and native safety boundary preservation.

use std::path::{Path, PathBuf};

use apcore_kit::core::ModuleAnnotations;
use apcore_kit::toolkit::ScannedModule;
use assert_cmd::Command;
use serde_json::{json, Value};
use tempfile::TempDir;

struct Fixture {
    home: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(home.path().join(".callpact/bindings")).unwrap();
        Self { home }
    }

    fn audit_path(&self) -> PathBuf {
        self.home.path().join(".callpact/audit.jsonl")
    }

    fn acl_path(&self) -> PathBuf {
        self.home.path().join(".callpact/acl.yaml")
    }

    fn write_acl(&self, content: &str) {
        std::fs::write(self.acl_path(), content).unwrap();
    }

    fn write_script(&self, name: &str, body: &str) -> PathBuf {
        let path = self.home.path().join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    fn write_reviewed_binding(&self, module_id: &str, binary: &Path, command_name: &str) {
        let mut module = ScannedModule::new(
            module_id.to_string(),
            "Synthetic test fixture".to_string(),
            json!({
                "type": "object",
                "properties": {
                    "arg": { "type": "string", "x-apexe-positional": 0 }
                },
                "additionalProperties": false,
                "x-apexe-streaming-stdin-safe": false,
                "x-apexe-short-flag-bundling": true,
                "x-apexe-cross-flag-ordering": false
            }),
            json!({ "type": "object" }),
            vec!["cli".to_string()],
            format!("exec://{}", binary.display()),
        );
        Self::set_reviewed_contract(&mut module, command_name);
        callpact::output::YamlOutput::without_verification()
            .write(
                &[module],
                &self.home.path().join(".callpact/bindings"),
                false,
            )
            .unwrap();
    }

    fn set_reviewed_contract(module: &mut ScannedModule, command_name: &str) {
        module.annotations = Some(ModuleAnnotations {
            readonly: true,
            ..Default::default()
        });
        module
            .metadata
            .insert(callpact::models::GRAMMAR_KEY.to_string(), json!("reviewed"));
        module
            .metadata
            .insert("variant".to_string(), json!("unknown"));
        module.metadata.insert(
            "shim_contract".to_string(),
            json!({
                "authoritative": true,
                "variant": "unknown",
                "short_flag_bundling": true,
                "streaming_stdin_safe": false,
                "cross_flag_ordering": false
            }),
        );
        module
            .metadata
            .insert("command_path".to_string(), json!([command_name]));
    }

    fn command(&self) -> Command {
        let mut cmd = Command::cargo_bin("callpact").unwrap();
        cmd.timeout(std::time::Duration::from_secs(12))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("SHELL", "/bin/sh")
            .env("HOME", self.home.path())
            .env("CALLPACT_OFFLINE", "1")
            .current_dir(self.home.path());
        cmd
    }

    #[cfg(unix)]
    fn allowed(body: &str) -> Self {
        let fixture = Self::new();
        let script = fixture.write_script("probe", body);
        fixture.write_reviewed_binding("cli.probe", &script, "probe");
        fixture.write_acl("default_effect: deny\nrules:\n  - callers: [local]\n    targets: [cli.probe]\n    effect: allow\n");
        fixture
    }

    fn sandbox(&self, backend: &str, script: &str) {
        self.write_script(backend, script);
        std::fs::write(
            self.home.path().join(".callpact/config.yaml"),
            format!("schema_version: 1\nsandbox:\n  default: required\n  backend: {backend}\n  modules: [cli.probe]\n"),
        ).unwrap();
    }

    fn exec(&self, native: bool) -> Command {
        let mut command = self.command();
        command
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.home.path().display()),
            )
            .args(["exec", "--acl"])
            .arg(self.acl_path());
        if native {
            command.arg("--").arg(self.home.path().join("probe"));
        } else {
            command.args(["cli.probe", "--input", "{}"]);
        }
        command
    }

    fn records(&self) -> (Value, Value) {
        let rows = self.audit_rows();
        let one = |key: &str, value: &str| {
            let mut matching = rows.iter().filter(|row| row[key] == value);
            let row = matching
                .next()
                .unwrap_or_else(|| panic!("missing {value}: {rows:?}"));
            assert!(matching.next().is_none(), "duplicate {value}");
            row.clone()
        };
        let intent = one("phase", "intent");
        let execution = one("event", "execution");
        let outcome = one("phase", "outcome");
        assert!(intent["trace_id"].is_string());
        assert_eq!(intent["trace_id"], execution["trace_id"]);
        assert_eq!(intent["trace_id"], outcome["trace_id"]);
        (execution, outcome)
    }

    fn audit_rows(&self) -> Vec<Value> {
        let path = self.audit_path();
        if !path.is_file() {
            return Vec::new();
        }
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("valid audit jsonl"))
            .collect()
    }
}

#[cfg(unix)]
#[test]
fn test_governed_direct_exec_allow_and_audit_consistency() {
    let fixture = Fixture::allowed("echo ran >> ran\nprintf 'ok:%s\\n' \"$1\"");
    let output = fixture
        .command()
        .args(["exec", "--acl"])
        .arg(fixture.acl_path())
        .args(["cli.probe", "--input", r#"{"arg":"hello"}"#])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["stdout"], "ok:hello\n");
    assert_eq!(reply["exit_code"], 0);
    assert_eq!(
        std::fs::read_to_string(fixture.home.path().join("ran")).unwrap(),
        "ran\n"
    );
    let (execution, outcome) = fixture.records();
    assert_eq!(execution["trace_id"], reply["trace_id"]);
    assert_eq!(execution["status"], "success");
    assert_eq!(execution["exit_code"], 0);
    assert_eq!(outcome["outcome"], "ok");
    assert_eq!(outcome["auth_verdict"], "allow");
}

#[cfg(unix)]
#[test]
fn test_governed_exec_acl_deny_prevents_execution_and_records_not_executed() {
    let fixture = Fixture::new();
    let marker = fixture.home.path().join("ran.txt");
    let script = fixture.write_script("probe", &format!("echo ran >> '{}'", marker.display()));
    fixture.write_reviewed_binding("cli.probe", &script, "probe");
    fixture.write_acl(
        "default_effect: deny\nrules:\n  - callers: ['*']\n    targets: ['cli.probe']\n    effect: deny\n",
    );

    fixture
        .command()
        .args([
            "exec",
            "--acl",
            fixture.acl_path().to_str().unwrap(),
            "cli.probe",
            "--input",
            "{}",
        ])
        .assert()
        .failure();

    assert!(!marker.exists(), "denied command must never execute");
    let rows = fixture.audit_rows();
    assert!(
        rows.iter().all(|row| row["event"] != "execution"),
        "denied command must not emit execution row: {rows:?}"
    );
    let outcome = rows
        .iter()
        .find(|row| row["phase"] == "outcome")
        .expect("outcome row");
    assert_eq!(outcome["auth_verdict"], "deny");
    assert_eq!(outcome["execution_state"], "not_executed");
}

#[cfg(unix)]
#[test]
fn test_governed_exec_approval_required_without_terminal_blocks_execution() {
    let fixture = Fixture::new();
    let marker = fixture.home.path().join("ran.txt");
    let script = fixture.write_script("probe", &format!("echo ran >> '{}'", marker.display()));
    fixture.write_reviewed_binding("cli.probe", &script, "probe");
    fixture.write_acl(
        "default_effect: deny\nrules:\n  - callers: ['*']\n    targets: ['cli.probe']\n    effect: allow\n    approval: required\n",
    );

    fixture
        .command()
        .args([
            "exec",
            "--acl",
            fixture.acl_path().to_str().unwrap(),
            "cli.probe",
            "--input",
            "{}",
        ])
        .assert()
        .failure();

    assert!(
        !marker.exists(),
        "approval-required command must never execute without approval"
    );
    let rows = fixture.audit_rows();
    assert!(
        rows.iter().all(|row| row["event"] != "execution"),
        "unapproved command must not emit execution row: {rows:?}"
    );
    let outcome = rows
        .iter()
        .find(|row| row["phase"] == "outcome")
        .expect("outcome row");
    assert_eq!(outcome["execution_state"], "not_executed");
}

#[cfg(unix)]
#[test]
fn test_governed_exec_nonzero_exit_records_consistent_companion_and_core_outcome() {
    let fixture = Fixture::allowed("exit 17");
    fixture.exec(false).assert().code(17);
    let (execution, outcome) = fixture.records();
    assert_eq!(execution["status"], "error");
    assert_eq!(execution["exit_code"], 17);
    // Explicit CliModule contract: Core outcome is `ok` because governed
    // dispatch completed and returned the child's exit code.
    assert_eq!(outcome["outcome"], "ok");
}

#[cfg(unix)]
#[test]
fn test_governed_exec_timeout_is_non_retryable_and_audits_error() {
    let fixture = Fixture::allowed("exec sleep 10");
    let output = fixture
        .exec(false)
        .env("CALLPACT_TIMEOUT", "1")
        .args(["--error-format", "json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let envelope: Value = serde_json::from_slice(&output.stderr).expect("json error envelope");
    assert_eq!(envelope["error"]["code"], "MODULE_TIMEOUT");
    assert_eq!(envelope["error"]["retryable"], false);
    let (execution, outcome) = fixture.records();
    assert_eq!(execution["status"], "error");
    assert_eq!(execution["exit_code"], -1);
    assert_eq!(outcome["outcome"], "error");
}

#[cfg(unix)]
#[tokio::test]
async fn test_governed_exec_sigint_records_final_audit_outcome() {
    for native in [true, false] {
        let fixture = Fixture::allowed("echo ready > ready\nexec sleep 10");
        fixture.sandbox("sandbox-exec", "shift 3; exec \"$@\"");
        let status = interrupt_after_start(&fixture, native).await;
        let (execution, outcome) = fixture.records();
        assert_eq!(execution["status"], "error");
        assert_eq!(execution["sandbox_outcome"], "unknown");
        assert_eq!(execution["exit_code"], if native { 130 } else { -1 });
        assert_eq!(outcome["outcome"], if native { "ok" } else { "error" });
        assert_eq!(status.code(), Some(if native { 130 } else { 1 }));
    }
}

#[cfg(unix)]
async fn interrupt_after_start(fixture: &Fixture, native: bool) -> std::process::ExitStatus {
    use std::process::Stdio;
    use tokio::time::{sleep, timeout, Duration};
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_callpact"));
    let home = fixture.home.path();
    cmd.env_clear()
        .env("HOME", home)
        .env("CALLPACT_OFFLINE", "1")
        .env("PATH", format!("{}:/usr/bin:/bin", home.display()))
        .current_dir(home)
        .args(["exec", "--acl"])
        .arg(fixture.acl_path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if native {
        cmd.arg("--").arg(home.join("probe"));
    } else {
        cmd.args(["cli.probe", "--input", "{}"]);
    }
    // SAFETY: Only change the inherited disposition in the test child.
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    timeout(Duration::from_secs(5), async {
        while !home.join("ready").exists() {
            assert!(child.try_wait().unwrap().is_none());
            sleep(Duration::from_millis(20)).await;
        }
        // SAFETY: Only signal the direct, unreaped child created by this test.
        assert_eq!(
            unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGINT) },
            0
        );
        child.wait().await.unwrap()
    })
    .await
    .expect("local call did not stop")
}

#[cfg(unix)]
#[test]
fn test_governed_exec_audit_unavailable_before_intent_blocks_execution() {
    let fixture = Fixture::allowed("echo ran > ran");
    std::fs::create_dir_all(fixture.audit_path()).unwrap();
    let output = fixture
        .exec(false)
        .args(["--error-format", "json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!fixture.home.path().join("ran").exists());
    let reply: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(reply["error"]["retryable"], false);
    assert_eq!(reply["error"]["details"]["executed"], false);
}

#[cfg(unix)]
const BREAK_AUDIT: &str =
    "echo ran >> ran\nmv .callpact/audit.jsonl saved\nmkdir .callpact/audit.jsonl";

#[cfg(unix)]
#[test]
fn test_governed_exec_audit_unavailable_after_execution_warns_against_blind_retry() {
    for timed_out in [false, true] {
        let end = if timed_out { "exec sleep 10" } else { "exit 0" };
        let fixture = Fixture::allowed(&format!("{BREAK_AUDIT}\n{end}"));
        let output = fixture
            .exec(false)
            .env("CALLPACT_TIMEOUT", if timed_out { "3" } else { "30" })
            .args(["--error-format", "json"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert_eq!(
            std::fs::read_to_string(fixture.home.path().join("ran")).unwrap(),
            "ran\n"
        );
        let envelope: Value = serde_json::from_slice(&output.stderr).unwrap();
        let error = &envelope["error"];
        assert_eq!(error["code"], "MODULE_EXECUTE_ERROR");
        assert_eq!(error["retryable"], false);
        assert_eq!(error["details"]["audit_status"], "post_commit_failed");
        let guidance = error["ai_guidance"].as_str().unwrap();
        assert!(
            guidance.contains("do not retry automatically"),
            "{guidance}"
        );
        assert!(!guidance.contains("command ran"));
        if timed_out {
            assert_eq!(error["details"]["execution_state"], "unknown");
            assert!(error["details"]["executed"].is_null());
            assert!(guidance.contains("unknown"));
        } else {
            assert_eq!(error["details"]["execution_state"], "executed");
            assert_eq!(error["details"]["executed"], true);
        }
    }
}

#[cfg(unix)]
#[test]
fn test_post_dispatch_warning_does_not_claim_the_target_started() {
    let fixture = Fixture::allowed("echo target > target");
    fixture.sandbox("sandbox-exec", &format!("{BREAK_AUDIT}\nexit 71"));
    let output = fixture
        .exec(false)
        .args(["--error-format", "json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!fixture.home.path().join("target").exists());
    let envelope: Value = serde_json::from_slice(&output.stderr).unwrap();
    let error = &envelope["error"];
    assert_eq!(error["details"]["executed"], true);
    assert_eq!(error["retryable"], false);
    let guidance = error["ai_guidance"].as_str().unwrap();
    assert!(guidance.contains("target may have run"), "{guidance}");
    assert!(guidance.contains("do not retry automatically"));
}

#[cfg(unix)]
#[test]
fn test_post_dispatch_warning_in_text_and_shim() {
    for shim in [false, true] {
        let fixture = Fixture::allowed(BREAK_AUDIT);
        let mut cmd = if shim {
            fixture
                .command()
                .args(["env", "--enable"])
                .assert()
                .success();
            let mut cmd = Command::new(fixture.home.path().join(".callpact/bin/probe"));
            cmd.env_clear()
                .env("HOME", fixture.home.path())
                .env("PATH", "/bin:/usr/bin")
                .env("CALLPACT_OFFLINE", "1")
                .current_dir(fixture.home.path());
            cmd
        } else {
            fixture.exec(false)
        };
        cmd.assert()
            .failure()
            .stderr(predicates::str::contains("do not retry automatically"));
        assert_eq!(
            std::fs::read_to_string(fixture.home.path().join("ran")).unwrap(),
            "ran\n"
        );
    }
}

#[cfg(unix)]
#[test]
fn test_sandbox_ambiguous_status_preserves_exit_without_reprobe() {
    for (backend, diagnostic, code) in [
        (
            "sandbox-exec",
            "sandbox-exec: sandbox_apply: Operation not permitted",
            71,
        ),
        (
            "bwrap",
            "bwrap: Creating new namespace failed: Operation not permitted",
            1,
        ),
    ] {
        for native in [true, false] {
            let fixture = Fixture::allowed("echo ran > ran");
            fixture.sandbox(
                backend,
                &format!("echo attempt >> launches\necho '{diagnostic}' >&2\nexit {code}"),
            );
            let output = fixture.exec(native).output().unwrap();
            assert_eq!(
                std::fs::read_to_string(fixture.home.path().join("launches")).unwrap(),
                "attempt\n"
            );
            assert!(!fixture.home.path().join("ran").exists());
            assert_eq!(output.status.code(), Some(code));
            let (execution, outcome) = fixture.records();
            assert_eq!(execution["sandbox_outcome"], "unknown");
            assert_eq!(execution["status"], "error");
            assert_eq!(execution["exit_code"], code);
            assert_eq!(outcome["outcome"], "ok");
        }
    }
}

#[cfg(unix)]
#[test]
fn test_target_stderr_never_becomes_audit_data_or_launch_failure() {
    for (backend, prefix) in [
        ("sandbox-exec", "sandbox-exec: sandbox_apply:"),
        ("bwrap", "bwrap: No permissions"),
    ] {
        let fixture = Fixture::allowed(&format!(
            "echo ran > ran\necho '{prefix} private-fixture' >&2\nexit 71"
        ));
        fixture.sandbox(backend, "exec ./probe");
        let output = fixture.exec(false).output().unwrap();
        assert!(fixture.home.path().join("ran").exists());
        assert!(!std::fs::read_to_string(fixture.audit_path())
            .unwrap()
            .contains("private-fixture"));
        assert_eq!(output.status.code(), Some(71));
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(reply["stderr"]
            .as_str()
            .unwrap()
            .contains("private-fixture"));
        let (execution, outcome) = fixture.records();
        assert_eq!(execution["exit_code"], 71);
        assert_eq!(execution["sandbox_outcome"], "unknown");
        assert_eq!(outcome["outcome"], "ok");
    }
}

#[cfg(unix)]
#[test]
fn test_sandbox_spawn_failure_is_known_before_execution() {
    for native in [true, false] {
        let fixture = Fixture::allowed("echo ran > ran");
        fixture.sandbox("sandbox-exec", "exit 0");
        std::fs::write(
            fixture.home.path().join("sandbox-exec"),
            "#!/missing/fixture-interpreter\n",
        )
        .unwrap();
        fixture
            .exec(native)
            .env("PATH", fixture.home.path())
            .assert()
            .failure();
        assert!(!fixture.home.path().join("ran").exists());
        let (execution, outcome) = fixture.records();
        assert_eq!(execution["sandbox_outcome"], "failed");
        assert_eq!(execution["sandbox_reason"], "backend_spawn_failed");
        assert_eq!(execution["exit_code"], -1);
        assert_eq!(outcome["outcome"], "error");
    }
}

#[cfg(unix)]
#[test]
fn test_sandbox_timeout_does_not_claim_confinement() {
    for launch in ["exec sleep 10", "exec ./probe"] {
        let fixture = Fixture::allowed("echo ran > ran\nexec sleep 10");
        fixture.sandbox("sandbox-exec", launch);
        fixture
            .exec(false)
            .env("CALLPACT_TIMEOUT", "3")
            .assert()
            .failure();
        assert_eq!(
            fixture.home.path().join("ran").exists(),
            launch == "exec ./probe"
        );
        let (execution, outcome) = fixture.records();
        assert_eq!(execution["sandbox_outcome"], "unknown");
        assert_eq!(execution["exit_code"], -1);
        assert_eq!(outcome["error_code"], "MODULE_TIMEOUT");
        assert_eq!(outcome["execution_state"], "unknown");
    }
}

#[test]
fn test_antigravity_hook_preserves_native_safety_boundaries() {
    let fixture = Fixture::new();

    // Missing shim manifest must fail closed with deny and never emit permissionOverrides.
    let missing = fixture
        .command()
        .args(["hook", "antigravity"])
        .write_stdin(r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"ls -la"}}}"#)
        .output()
        .unwrap();
    assert!(missing.status.success());
    let response: Value = serde_json::from_slice(&missing.stdout).expect("hook json");
    assert_eq!(response["decision"], "deny");
    assert!(
        response.get("permissionOverrides").is_none(),
        "hook must never emit permissionOverrides: {response}"
    );

    // With a shim manifest present, compound shell commands pass through
    // unchanged (empty stdout) so native review stays intact.
    let shim_dir = fixture.home.path().join(".callpact/bin");
    std::fs::create_dir_all(&shim_dir).unwrap();
    std::fs::write(shim_dir.join(".apexe-shims.json"), "{}").unwrap();
    let compound = fixture
        .command()
        .args(["hook", "antigravity"])
        .write_stdin(
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"ls && echo done"}}}"#,
        )
        .output()
        .unwrap();
    assert!(compound.status.success());
    assert!(
        compound.stdout.is_empty(),
        "compound command must pass through unchanged"
    );
}

#[test]
fn test_antigravity_rewrite_never_grants_overrides() {
    let fixture = Fixture::new();
    let shim_dir = fixture.home.path().join(".callpact/bin");
    std::fs::create_dir_all(&shim_dir).unwrap();
    std::fs::write(shim_dir.join(".apexe-shims.json"), "{}").unwrap();
    for persistent in [false, true] {
        let mut cmd = fixture.command();
        cmd.args(["hook", "antigravity"]);
        if persistent {
            cmd.arg("--persistent");
        }
        let output = cmd
            .write_stdin(r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"ls -la"}}}"#)
            .output()
            .unwrap();
        assert!(output.status.success());
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply["decision"], "allow");
        assert!(reply["overwrite"]["CommandLine"]
            .as_str()
            .unwrap()
            .contains(" sh -c "));
        assert!(!reply.to_string().contains("permissionOverrides"));
    }
}
