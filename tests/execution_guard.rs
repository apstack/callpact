//! Regression tests for the Step 8 admission guard and the retired retry driver.

use std::path::{Path, PathBuf};
use std::time::Duration;

use apcore_kit::core::{ErrorCode, ModuleAnnotations};
use apcore_kit::toolkit::ScannedModule;
use callpact::module::{build_executor, ExecutorOptions, ModuleFilter};
use callpact::output::YamlOutput;
use serde_json::{json, Value};
use tempfile::TempDir;

fn write_slow_binding(dir: &Path, script: &Path) -> PathBuf {
    let marker = dir.join("dispatches.log");
    let body = format!(
        "echo started >> {}\nexec sleep 15",
        marker.to_str().unwrap()
    );
    std::fs::write(script, format!("#!/bin/sh\n{body}\n")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut module = ScannedModule::new(
        "cli.slow".to_string(),
        "Write a marker then hang".to_string(),
        json!({"type":"object","properties":{},"additionalProperties":false}),
        json!({"type": "object"}),
        vec!["cli".to_string()],
        format!("exec://{}", script.display()),
    );
    module.annotations = Some(ModuleAnnotations {
        idempotent: true,
        ..Default::default()
    });
    YamlOutput::without_verification()
        .write(&[module], dir, false)
        .expect("binding should be written");
    marker
}

fn dispatches(marker: &Path) -> usize {
    std::fs::read_to_string(marker)
        .unwrap_or_default()
        .lines()
        .count()
}

fn options<'a>(dir: &'a Path, audit: Option<&'a Path>) -> ExecutorOptions<'a> {
    ExecutorOptions {
        bindings_dir: Some(dir),
        bindings_pattern: None,
        // Allow the shell to write its dispatch marker before the deadline.
        timeout_ms: 3_000,
        acl_path: None,
        filter: ModuleFilter::default(),
        audit_path: audit,
        sandbox: None,
        enable_logging: false,
        log_arguments: false,
        enable_approval: false,
        local_approval: false,
        enable_circuit_breaker: true,
        enable_retry: true,
        approval_store: None,
        governed_approval_handler: None,
        approval_audit_coordinator: None,
        network_surface: false,
    }
}

#[tokio::test]
async fn test_open_circuit_causes_zero_subprocess_dispatch() {
    let dir = TempDir::new().unwrap();
    let script = dir.path().join("slow.sh");
    let marker = write_slow_binding(dir.path(), &script);
    let executor = build_executor(&options(dir.path(), None)).expect("executor should build");

    let mut timeouts = 0usize;
    let mut opened = false;
    for _ in 0..10 {
        match executor.call("cli.slow", json!({}), None, None).await {
            Err(err) if err.code == ErrorCode::official("CIRCUIT_BREAKER_OPEN") => {
                opened = true;
                break;
            }
            Err(err) => {
                assert_eq!(err.code, ErrorCode::ModuleTimeout, "{err:?}");
                timeouts += 1;
            }
            Ok(value) => panic!("the slow script should time out, got {value}"),
        }
    }
    assert!(opened, "repeated dependency timeouts must open the circuit");
    assert_eq!(timeouts, 5, "default breaker opens after five failures");
    assert_eq!(
        dispatches(&marker),
        timeouts,
        "every admitted attempt spawned exactly once"
    );

    let before = dispatches(&marker);
    let err = executor
        .call("cli.slow", json!({}), None, None)
        .await
        .expect_err("an open circuit must refuse dispatch");
    assert_eq!(err.code, ErrorCode::official("CIRCUIT_BREAKER_OPEN"));
    assert_eq!(
        dispatches(&marker),
        before,
        "an open circuit must cause zero subprocess dispatch"
    );
}

#[tokio::test]
async fn test_no_retry_driver_and_timeout_attempt_is_never_redispatched() {
    let dir = TempDir::new().unwrap();
    let script = dir.path().join("slow.sh");
    let marker = write_slow_binding(dir.path(), &script);
    let audit = dir.path().join("audit.jsonl");
    let mut opts = options(dir.path(), Some(&audit));
    opts.enable_retry = true;
    opts.enable_circuit_breaker = false;
    let executor = build_executor(&opts).expect("executor should build");

    let pipeline = executor.describe_pipeline();
    assert_eq!(pipeline.name, "governed");
    assert_eq!(pipeline.step_count, 11);
    assert!(
        pipeline
            .step_names
            .iter()
            .all(|step| !step.contains("retry")),
        "no retry step may exist in the fixed pipeline: {pipeline}"
    );

    let err = executor
        .call("cli.slow", json!({}), None, None)
        .await
        .expect_err("the slow script should time out");
    assert_eq!(err.code, ErrorCode::ModuleTimeout, "{err:?}");
    assert_eq!(
        err.retryable,
        Some(false),
        "a possibly-started subprocess must never be marked retryable"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        dispatches(&marker),
        1,
        "the timed-out attempt must be dispatched exactly once"
    );

    let rows: Vec<Value> = std::fs::read_to_string(&audit)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let outcome = rows
        .iter()
        .find(|row| {
            row["event"] == "governed_audit"
                && row["module_id"] == "cli.slow"
                && row["phase"] == "outcome"
        })
        .expect("governed outcome row");
    assert!(
        matches!(
            outcome["execution_state"].as_str(),
            Some("unknown" | "executed")
        ),
        "a timed-out subprocess is executed/unknown, not not_executed: {outcome}"
    );
    assert_eq!(outcome["outcome"], "error", "{outcome}");
}

#[tokio::test]
async fn test_enable_retry_flag_is_inert_and_dispatch_count_is_identical() {
    let mut results = Vec::new();
    for retry_enabled in [true, false] {
        let dir = TempDir::new().unwrap();
        let marker = dir.path().join("dispatches.log");
        let script = dir.path().join("fail.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho started >> {}\nexit 1\n",
                marker.to_str().unwrap()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let module = ScannedModule::new(
            "cli.fail".to_string(),
            "Fail once".to_string(),
            json!({"type":"object","properties":{},"additionalProperties":false}),
            json!({"type": "object"}),
            vec!["cli".to_string()],
            format!("exec://{}", script.display()),
        );
        YamlOutput::without_verification()
            .write(&[module], dir.path(), false)
            .unwrap();
        let mut opts = options(dir.path(), None);
        // This case tests a normal exit, so only guard against a hung child.
        opts.timeout_ms = 30_000;
        opts.enable_retry = retry_enabled;
        opts.enable_circuit_breaker = false;
        let executor = build_executor(&opts).expect("executor should build");
        let result = executor
            .call("cli.fail", json!({}), None, None)
            .await
            .expect("a non-zero child exit is an ordinary result");
        assert_eq!(result["exit_code"], 1, "{result}");
        assert_eq!(
            dispatches(&marker),
            1,
            "enable_retry={retry_enabled}: exactly one dispatch"
        );
        results.push(result);
    }
    for key in ["exit_code", "stdout", "stderr", "ai_guidance"] {
        assert_eq!(
            results[0][key], results[1][key],
            "enable_retry must not change {key}"
        );
    }
}
