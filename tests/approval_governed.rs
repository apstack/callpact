//! End-to-end approval binding, scope, attempt-id and credential-confidentiality
//! coverage for the governed pipeline.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use apcore_kit::core::approval::{
    ApprovalBinding, ApprovalConsumeResult, ApprovalHandler, ApprovalRequest, ApprovalResult,
    ApprovalVerification,
};
use apcore_kit::core::{ErrorCode, InMemoryApprovalHandler, ModuleError};
use apcore_kit::mcp::{ApprovalStore, GovernedStorageBackedApprovalHandler, InMemoryApprovalStore};
use apcore_kit::toolkit::ScannedModule;
use callpact::mcp::McpServerBuilder;
use callpact::module::{build_executor, ExecutorOptions, ModuleFilter};
use callpact::output::YamlOutput;
use serde_json::json;
use tempfile::TempDir;

fn write_echo_binding(dir: &Path) {
    let module = ScannedModule::new(
        "cli.echo".to_string(),
        "Echo a message".to_string(),
        json!({
            "type": "object",
            "properties": { "message": { "type": "string" } },
            "additionalProperties": false
        }),
        json!({ "type": "object" }),
        vec!["cli".to_string()],
        "exec:///bin/echo".to_string(),
    );
    YamlOutput::without_verification()
        .write(&[module], dir, false)
        .expect("binding should be written");
}

fn write_approval_acl(dir: &Path) -> PathBuf {
    let acl = dir.join("acl.yaml");
    std::fs::write(
        &acl,
        "rules:\n- callers: ['*']\n  targets: ['cli.echo']\n  effect: allow\n  approval: required\ndefault_effect: deny\n",
    )
    .unwrap();
    acl
}

fn options<'a>(
    dir: &'a Path,
    acl_path: Option<&'a Path>,
    audit_path: Option<&'a Path>,
    enable_approval: bool,
) -> ExecutorOptions<'a> {
    ExecutorOptions {
        bindings_dir: Some(dir),
        bindings_pattern: None,
        timeout_ms: 5_000,
        acl_path,
        filter: ModuleFilter::default(),
        audit_path,
        sandbox: None,
        enable_logging: false,
        log_arguments: false,
        enable_approval,
        local_approval: false,
        enable_circuit_breaker: false,
        enable_retry: false,
        approval_store: None,
        governed_approval_handler: None,
        approval_audit_coordinator: None,
        network_surface: false,
    }
}

fn audit_rows(path: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).expect("every audit line must be JSON"))
        .collect()
}

#[tokio::test]
async fn test_build_executor_approval_refusal_writes_one_governed_audit_denial() {
    // Production wiring must record an approval refusal exactly once, through
    // Core's governed audit sink (`governed_audit` / APPROVAL_DENIED), even with
    // `--no-logging` on. The old gate-local audit plumbing is gone, so this
    // assertion is made through `build_executor`, not by constructing a gate.
    let dir = TempDir::new().unwrap();
    write_echo_binding(dir.path());
    let acl = write_approval_acl(dir.path());
    let audit = dir.path().join("audit.jsonl");
    let executor = build_executor(&options(dir.path(), Some(&acl), Some(&audit), true))
        .expect("executor should build");

    let err = executor
        .call("cli.echo", json!({"message": "hi"}), None, None)
        .await
        .expect_err("an unpromptable approval gate must refuse");
    assert_eq!(err.code, ErrorCode::ApprovalDenied, "{err:?}");

    let rows = audit_rows(&audit);
    let denials: Vec<_> = rows
        .iter()
        .filter(|row| row["error_code"] == "APPROVAL_DENIED")
        .collect();
    assert_eq!(
        denials.len(),
        1,
        "exactly one APPROVAL_DENIED row must be recorded: {rows:#?}"
    );
    let row = denials[0];
    assert_eq!(row["event"], "governed_audit", "{row}");
    assert_eq!(row["module_id"], "cli.echo", "{row}");
    assert_eq!(row["outcome"], "error", "{row}");
    assert_eq!(row["approval_status"], "rejected", "{row}");
    assert!(
        row["attempt_id"].as_str().is_some_and(|id| !id.is_empty()),
        "attempt_id must be correlated: {row}"
    );
    assert!(
        row["trace_id"].as_str().is_some_and(|id| !id.is_empty()),
        "trace_id must be correlated: {row}"
    );
    assert!(row.get("redacted_inputs").is_none(), "{row}");
    assert!(row.get("redacted_output").is_none(), "{row}");
    assert!(
        rows.iter().all(|entry| entry["event"] != "refusal"),
        "a governed approval refusal must not also write a legacy refusal row: {rows:#?}"
    );
}

#[tokio::test]
async fn test_approval_token_refusal_never_emits_credential_in_error_or_audit() {
    // The credential arrives in caller-controlled tool arguments and is read
    // before schema validation. It must not appear in the returned error, the
    // governed audit row, or any audit field.
    const TOKEN: &str = "SYNTHETIC-PIPELINE-TOKEN-DO-NOT-EMIT";
    let dir = TempDir::new().unwrap();
    write_echo_binding(dir.path());
    let audit = dir.path().join("audit.jsonl");
    let executor = build_executor(&options(dir.path(), None, Some(&audit), true))
        .expect("executor should build");

    let err = executor
        .call(
            "cli.echo",
            json!({"message": "hi", "_approval_token": TOKEN}),
            None,
            None,
        )
        .await
        .expect_err("a credential lookup must be refused by the non-store gate");
    assert_eq!(err.code, ErrorCode::ApprovalDenied, "{err:?}");
    let error_surfaces = [
        err.message.clone(),
        format!("{err:?}"),
        serde_json::to_string(&err).unwrap_or_default(),
    ];
    for surface in error_surfaces {
        assert!(
            !surface.contains(TOKEN),
            "the credential leaked into the error surface: {surface}"
        );
    }

    let raw = std::fs::read_to_string(&audit).expect("audit trail must exist");
    assert!(
        !raw.contains(TOKEN),
        "the credential leaked into the audit trail: {raw}"
    );
    let rows = audit_rows(&audit);
    let denials: Vec<_> = rows
        .iter()
        .filter(|row| row["error_code"] == "APPROVAL_DENIED")
        .collect();
    assert_eq!(denials.len(), 1, "{rows:#?}");
    let row = denials[0];
    assert_eq!(row["event"], "governed_audit", "{row}");
    assert_eq!(row["module_id"], "cli.echo", "{row}");
    assert!(row.get("approval_id").is_none(), "{row}");
    assert!(
        row.get("approval_correlation_id")
            .and_then(serde_json::Value::as_str)
            .is_none_or(|cid| !cid.contains(TOKEN)),
        "{row}"
    );
}

#[derive(Debug)]
struct CapturedApproval {
    binding: Option<ApprovalBinding>,
    attempt_id: Option<String>,
}

#[derive(Debug)]
struct RecordingApprovalHandler {
    inner: GovernedStorageBackedApprovalHandler,
    requests: Arc<Mutex<Vec<CapturedApproval>>>,
    verifies: Arc<Mutex<Vec<ApprovalBinding>>>,
    consumes: Arc<Mutex<Vec<ApprovalBinding>>>,
}

#[async_trait::async_trait]
impl ApprovalHandler for RecordingApprovalHandler {
    async fn request_approval(
        &self,
        request: &ApprovalRequest,
    ) -> Result<ApprovalResult, ModuleError> {
        self.requests.lock().unwrap().push(CapturedApproval {
            binding: request.binding.clone(),
            attempt_id: request.attempt_id.clone(),
        });
        self.inner.request_approval(request).await
    }

    async fn verify_approval(
        &self,
        credential: &str,
        binding: &ApprovalBinding,
        now_ms: i64,
    ) -> Result<ApprovalVerification, ModuleError> {
        self.verifies.lock().unwrap().push(binding.clone());
        self.inner
            .verify_approval(credential, binding, now_ms)
            .await
    }

    async fn consume_approval(
        &self,
        credential: &str,
        binding: &ApprovalBinding,
        now_ms: i64,
    ) -> Result<ApprovalConsumeResult, ModuleError> {
        self.consumes.lock().unwrap().push(binding.clone());
        self.inner
            .consume_approval(credential, binding, now_ms)
            .await
    }
}

async fn http_rpc(
    app: &axum::Router,
    request: serde_json::Value,
) -> (axum::http::StatusCode, serde_json::Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .header("authorization", "Bearer test-token")
                .header("mcp-protocol-version", "2025-06-18")
                .body(axum::body::Body::from(request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn test_nine_field_binding_scope_and_attempt_id_propagate_through_mcp() {
    let dir = TempDir::new().unwrap();
    write_echo_binding(dir.path());
    let acl = write_approval_acl(dir.path());
    let audit = dir.path().join("audit.jsonl");
    let store = Arc::new(InMemoryApprovalStore::new());
    let (delivery, mut credentials) = tokio::sync::mpsc::unbounded_channel();
    let inner = GovernedStorageBackedApprovalHandler::new(store.clone()).with_credential_delivery(
        move |audit_id, credential| {
            let _ = delivery.send((audit_id.to_owned(), credential.to_owned()));
        },
    );
    let requests = Arc::new(Mutex::new(Vec::new()));
    let verifies = Arc::new(Mutex::new(Vec::new()));
    let consumes = Arc::new(Mutex::new(Vec::new()));
    let handler = Arc::new(RecordingApprovalHandler {
        inner,
        requests: Arc::clone(&requests),
        verifies: Arc::clone(&verifies),
        consumes: Arc::clone(&consumes),
    });

    let server = McpServerBuilder::new()
        .bindings_dir(dir.path())
        .transport("http")
        .auth(callpact::auth::AuthOptions {
            token: Some("test-token".into()),
            ..Default::default()
        })
        .acl_path(acl.clone())
        .audit_path(&audit)
        .enable_approval(true)
        .approval_store(store.clone())
        .governed_approval_handler(handler)
        .build()
        .expect("host handler plus store must build")
        .async_serve(apcore_kit::mcp::AsyncServeOptions::default())
        .await
        .unwrap();

    // The store remains wired for MCP status polling even though the host
    // handler wins the approval decision.
    let (_, tools) = http_rpc(
        &server,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert!(
        names.contains(&"__apcore_approval_check"),
        "the approval store must stay available for status polling: {tools}"
    );

    let call = |metadata: serde_json::Value| {
        http_rpc(
            &server,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"cli.echo","arguments":{},"_meta":metadata}}),
        )
    };

    let (_, pending) = call(json!({})).await;
    assert_eq!(pending["result"]["isError"], true, "{pending}");
    assert!(
        pending.to_string().contains("APPROVAL_PENDING"),
        "{pending}"
    );
    let captured = {
        let guard = requests.lock().unwrap();
        assert_eq!(guard.len(), 1, "one approval request recorded");
        CapturedApproval {
            binding: guard[0].binding.clone(),
            attempt_id: guard[0].attempt_id.clone(),
        }
    };
    let binding = captured
        .binding
        .expect("governed approval request must carry a binding");
    let binding_json = serde_json::to_value(&binding).unwrap();
    for field in [
        "registry_namespace",
        "resolved_module_id",
        "module_version",
        "version_slot",
        "registration_generation",
        "caller_id",
        "identity_projection",
        "canonical_args_digest",
        "digest_encoding_version",
        "scope",
    ] {
        assert!(
            binding_json.get(field).is_some(),
            "binding must carry {field}: {binding_json}"
        );
    }
    assert!(!binding.registry_namespace.is_empty());
    assert_eq!(binding.resolved_module_id, "cli.echo");
    assert!(!binding.module_version.is_empty());
    assert!(!binding.version_slot.is_empty());
    assert!(binding.registration_generation >= 1);
    // `caller_id` names the invoking module in a nested chain and is `None`
    // for a top-level call; the authenticated principal is carried by
    // `identity_projection`.
    assert!(
        binding
            .identity_projection
            .as_deref()
            .is_some_and(|identity| !identity.is_empty()),
        "identity projection must be bound: {binding:?}"
    );
    assert!(
        serde_json::to_value(&binding)
            .unwrap()
            .get("caller_id")
            .is_some(),
        "caller_id slot must be part of the binding: {binding:?}"
    );
    assert!(!binding.canonical_args_digest.is_empty());
    assert_eq!(
        binding.digest_encoding_version,
        ApprovalBinding::DEFAULT_DIGEST_ENCODING_VERSION
    );
    let scope = binding
        .scope
        .as_ref()
        .expect("structured approval scope must be present");
    assert!(!scope.entry_id.is_empty());
    assert!(!scope.partition_id.is_empty());
    assert!(!scope.approval_requirement_digest.is_empty());
    let scope_json = serde_json::to_value(scope).unwrap();
    assert!(
        scope_json.get("authority_scope").is_some(),
        "scope must carry authority_scope: {scope_json}"
    );

    let attempt_id = captured
        .attempt_id
        .expect("approval request must carry attempt_id");
    assert!(!attempt_id.is_empty());
    let rows_after_pending = audit_rows(&audit);
    assert!(
        rows_after_pending.iter().any(|row| {
            row["event"] == "governed_audit"
                && row["approval_status"] == "pending"
                && row["attempt_id"] == attempt_id
        }),
        "attempt_id must correlate the approval request to its audit row: {rows_after_pending:#?}"
    );

    let (id, credential) = credentials
        .try_recv()
        .expect("the host holds the resume credential");
    assert!(store.resolve(&id, true, None).await.unwrap());
    let (_, allowed) = call(json!({"approvalId": credential})).await;
    assert_eq!(allowed["result"]["isError"], false, "{allowed}");

    let verify_bindings = verifies.lock().unwrap().clone();
    let consume_bindings = consumes.lock().unwrap().clone();
    assert_eq!(verify_bindings.len(), 1, "verify runs once");
    assert_eq!(consume_bindings.len(), 1, "consume runs once");
    assert_eq!(
        verify_bindings[0], binding,
        "verify must receive the exact nine-field binding and scope"
    );
    assert_eq!(
        consume_bindings[0], binding,
        "consume must receive the exact nine-field binding and scope"
    );

    let rows_after_success = audit_rows(&audit);
    let ok_row = rows_after_success
        .iter()
        .find(|row| {
            row["event"] == "governed_audit"
                && row["outcome"] == "ok"
                && row["module_id"] == "cli.echo"
        })
        .expect("successful governed outcome row");
    let success_attempt = ok_row["attempt_id"].as_str().unwrap_or_default();
    assert!(!success_attempt.is_empty(), "{ok_row}");
    assert_ne!(
        success_attempt, attempt_id,
        "each invocation attempt must have its own attempt_id"
    );
    assert_eq!(
        ok_row["canonical_args_digest"], binding.canonical_args_digest,
        "audit digest must match the bound digest"
    );
}

#[derive(Debug, Clone, Copy)]
enum BindingMutation {
    DropScope,
    BumpGeneration,
}

#[derive(Debug)]
struct PreIssuedGrantHandler {
    inner: InMemoryApprovalHandler,
    mutation: BindingMutation,
    captured: Arc<Mutex<Option<ApprovalBinding>>>,
    verified: Arc<Mutex<Vec<ApprovalBinding>>>,
}

#[async_trait::async_trait]
impl ApprovalHandler for PreIssuedGrantHandler {
    async fn request_approval(
        &self,
        request: &ApprovalRequest,
    ) -> Result<ApprovalResult, ModuleError> {
        let binding = request
            .binding
            .clone()
            .expect("governed request carries a binding");
        *self.captured.lock().unwrap() = Some(binding.clone());
        let mut pre_issued = binding;
        match self.mutation {
            BindingMutation::DropScope => pre_issued.scope = None,
            BindingMutation::BumpGeneration => {
                pre_issued.registration_generation += 1;
            }
        }
        self.inner
            .issue_grant("pre-issued-credential", pre_issued, "approved", None, None);
        Ok(ApprovalResult::rejected("captured for mismatch test"))
    }

    async fn verify_approval(
        &self,
        credential: &str,
        binding: &ApprovalBinding,
        now_ms: i64,
    ) -> Result<ApprovalVerification, ModuleError> {
        self.verified.lock().unwrap().push(binding.clone());
        self.inner
            .verify_approval(credential, binding, now_ms)
            .await
    }

    async fn consume_approval(
        &self,
        credential: &str,
        binding: &ApprovalBinding,
        now_ms: i64,
    ) -> Result<ApprovalConsumeResult, ModuleError> {
        self.inner
            .consume_approval(credential, binding, now_ms)
            .await
    }
}

#[tokio::test]
async fn test_legacy_scope_and_nine_field_binding_mismatches_are_rejected() {
    for (label, mutation) in [
        ("legacy grant without scope", BindingMutation::DropScope),
        (
            "registration_generation mismatch",
            BindingMutation::BumpGeneration,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        write_echo_binding(dir.path());
        let audit = dir.path().join("audit.jsonl");
        let captured = Arc::new(Mutex::new(None));
        let verified = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(PreIssuedGrantHandler {
            inner: InMemoryApprovalHandler::new("rejected"),
            mutation,
            captured: Arc::clone(&captured),
            verified: Arc::clone(&verified),
        });
        let acl = write_approval_acl(dir.path());
        let mut opts = options(dir.path(), Some(&acl), Some(&audit), true);
        opts.governed_approval_handler = Some(handler);
        let executor = build_executor(&opts).expect("executor should build");

        // First call captures the real Core binding and pre-issues a grant
        // whose nine-field tuple differs in exactly the tested dimension.
        let first = executor
            .call("cli.echo", json!({"message": "hi"}), None, None)
            .await;
        assert!(first.is_err(), "{label}: first call should be refused");
        let real_binding = captured
            .lock()
            .unwrap()
            .clone()
            .expect("the handler saw the Core binding");
        assert!(
            real_binding.scope.is_some(),
            "{label}: Core must always bind a structured scope"
        );

        let second = executor
            .call(
                "cli.echo",
                json!({"message": "hi", "_approval_token": "pre-issued-credential"}),
                None,
                None,
            )
            .await
            .expect_err("a mismatched pre-issued grant must be rejected");
        assert_eq!(
            second.code,
            ErrorCode::ApprovalDenied,
            "{label}: {second:?}"
        );
        let seen = verified
            .lock()
            .unwrap()
            .first()
            .cloned()
            .expect("verify_approval must be called on the resume path");
        assert_eq!(seen, real_binding, "{label}: verify binding must match");
        let rows = audit_rows(&audit);
        assert!(
            rows.iter().any(|row| {
                row["event"] == "governed_audit" && row["error_code"] == "APPROVAL_DENIED"
            }),
            "{label}: mismatch must be audited: {rows:#?}"
        );
    }
}
