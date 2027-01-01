//! Shared `Registry`/`Executor` construction for the MCP and A2A server builders.
//!
//! Loads `.binding.yaml` files, registers each as a [`CliModule`], and applies
//! the same governed stack (ACL authorizer, governed audit sink, approval
//! handler, and the Step 8 admission guard) no matter which protocol adapter
//! ends up serving the resulting [`Executor`].

use std::path::Path;
use std::sync::Arc;

use apcore_kit::config::{compile_executor_settings, ACLAuthorizer, Config};
use apcore_kit::core::entry::{
    compile_entry_scope, AuditDeclaration, BoundEntry, EntryAccessMode, EntrySpec,
};
use apcore_kit::core::registry::registry::ModuleDescriptor;
use apcore_kit::core::resources::AdmissionGuard;
use apcore_kit::core::{
    ApprovalHandler, AuditAck, AuditRecord, AuditSink, ErrorCode, Executor, GovernedConfig,
    ModuleError, Registry,
};
use apcore_kit::mcp::{ApprovalStore, GovernedStorageBackedApprovalHandler};
use apcore_kit::toolkit::ScannedModule;

use super::io::ExecutionSurface;
use crate::module::{ApprovalGate, CliModule, HealthOnlyCircuitBreaker};
use crate::output::load_modules_from_dir;

/// Which subset of the scanned modules a server exposes.
///
/// Applied at *registration* time, not at listing time. apcore-mcp builds the
/// advertised tool list through `registry.list(tags, prefix, ..)` but routes an
/// incoming `tools/call` straight to `registry.get`, so a filter handed to the
/// protocol adapter restricts what is advertised while leaving every excluded
/// module fully callable by name — and leaves `resources/read` serving its
/// documentation too. Filtering before `Registry::register` closes all three at
/// once: an excluded module simply does not exist on this server, so every
/// lookup path returns `ModuleNotFound`. This is the invariant `module_id`
/// registration already holds — the surface a server advertises and the surface
/// it serves are the same set.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct ModuleFilter {
    /// Keep only modules whose `module_id` starts with this prefix.
    pub prefix: Option<String>,
    /// Keep only modules carrying *every* listed tag (AND logic), matching
    /// `Registry::list`'s own semantics.
    pub tags: Option<Vec<String>>,
    /// Shim command names admitted even when the scanned policy excludes them.
    ///
    /// `--scanned readonly` admits only modules annotated readonly, which leaves
    /// interpreters out: `node` and `python3` are neither readonly nor
    /// destructive, so a workflow that needs them governed would otherwise have
    /// to take `--scanned all` and every other heuristic route with it. Matched
    /// against the shim command (`node`), not the module id, because that is the
    /// name an operator reads on the command line.
    #[serde(default)]
    pub also: Vec<String>,
    /// Shim command names refused even when the policy would admit them.
    #[serde(default)]
    pub exclude: Vec<String>,
}

impl ModuleFilter {
    /// Whether `module` survives the filter. A filter with neither field set
    /// admits everything.
    pub fn admits(&self, module: &ScannedModule) -> bool {
        if let Some(ref prefix) = self.prefix {
            if !module.module_id.starts_with(prefix.as_str()) {
                return false;
            }
        }
        if let Some(ref required) = self.tags {
            if !required.iter().all(|tag| module.tags.contains(tag)) {
                return false;
            }
        }
        true
    }

    /// Whether this filter would exclude anything at all.
    fn is_active(&self) -> bool {
        self.prefix.is_some() || self.tags.is_some()
    }
}

/// Options controlling how the shared `Executor` is assembled.
pub struct ExecutorOptions<'a> {
    pub bindings_dir: Option<&'a Path>,
    /// apcore's `bindings.pattern` when a configuration declares one.
    ///
    /// `None` selects apcore-toolkit's own canonical default, so CallPact holds no
    /// second copy of the value. See [`crate::output::load_modules_from_dir`].
    pub bindings_pattern: Option<&'a str>,
    pub timeout_ms: u64,
    pub acl_path: Option<&'a Path>,
    /// Restrict which scanned modules are registered at all. See
    /// [`ModuleFilter`].
    pub filter: ModuleFilter,
    /// Path to the JSONL governance audit log. When set, module executions and
    /// ACL allow/deny decisions are appended here (F5 §4.3). `None` disables
    /// auditing.
    pub audit_path: Option<&'a Path>,
    pub enable_logging: bool,
    /// Optional sandbox runtime built from `config.yaml`'s `sandbox:` section.
    /// The executor passes it to every `CliModule`; `None` leaves execution
    /// unchanged. The runtime itself decides whether a module is selected.
    pub sandbox: Option<std::sync::Arc<crate::governance::SandboxRuntime>>,

    /// Accepted for compatibility; has no effect.
    ///
    /// CallPact never logs call arguments or output: per-call `tracing` events
    /// carry identifiers and outcomes only, and the governed audit sink strips
    /// `redacted_inputs` / `redacted_output` before persisting a record. The
    /// field is kept so existing library callers and the `--no-log-arguments`
    /// CLI flag continue to compile and parse.
    pub log_arguments: bool,
    pub enable_approval: bool,
    /// Prompt on the controlling terminal instead of an MCP client.
    ///
    /// Set by local CLI execution and only honoured for `Passthrough` I/O;
    /// MCP/A2A and captured module execution keep their existing client-based
    /// or store-based approval path.
    pub local_approval: bool,
    /// Short-circuit calls to a (module, caller) pair after repeated
    /// failures, instead of letting every caller keep hammering a hanging
    /// or broken CLI tool. Only failures that say the wrapped binary is
    /// unhealthy count; a caller sending invalid arguments does not open a
    /// circuit. See [`HealthOnlyCircuitBreaker`].
    pub enable_circuit_breaker: bool,
    /// Accepted for compatibility; has no effect.
    ///
    /// Automatic re-dispatch is retired: a CLI command that may already have
    /// started cannot be re-dispatched safely, even when it is annotated
    /// `idempotent`, so CallPact installs no retry driver. The field is kept so
    /// existing library callers and the `--no-retry` CLI flag continue to
    /// compile and parse.
    pub enable_retry: bool,
    /// Optional pluggable approval persistence. When set (and
    /// `enable_approval` is true), approvals become non-blocking: a call to
    /// a `requires_approval` module returns an `ApprovalPending` error
    /// immediately via [`StorageBackedApprovalHandler`] instead of blocking
    /// on a synchronous MCP elicitation response, and a separate
    /// out-of-band mechanism you build (e.g. a Slack bot backed by the same
    /// store) resolves the decision later by calling
    /// `ApprovalStore::resolve`.
    ///
    /// Library-only — there is no `callpact serve --approval-store` CLI flag,
    /// since a generic CLI can't construct an arbitrary `Arc<dyn
    /// ApprovalStore>`. `apcore-mcp`'s `InMemoryApprovalStore` is explicitly
    /// documented as unsuitable for production (state is lost on restart
    /// and isn't shared across processes); embed CallPact as a library and
    /// supply your own persistent store (Redis, a database, etc.) to use
    /// this for real. Leave `None` to keep the default synchronous
    /// [`ElicitationApprovalHandler`] behavior.
    pub approval_store: Option<Arc<dyn ApprovalStore>>,

    /// A host-supplied governed approval handler.
    ///
    /// Takes precedence over `approval_store` and the built-in gates, so a host
    /// can deliver an opaque resume credential through its own channel while
    /// still using Core's single-use verify/consume contract.
    pub governed_approval_handler: Option<Arc<dyn ApprovalHandler>>,

    /// Host-supplied confirmation for the pending-approval audit gate.
    ///
    /// A fail-closed pending approval may only be redeemed after the approval
    /// store acknowledges the pending audit record. When a host supplies its
    /// own `governed_approval_handler`, it may also implement
    /// `ApprovalAuditCoordinator`; provide that object here so the gate can be
    /// confirmed. When `None`, the store-backed handler installed from
    /// `approval_store` is used as the coordinator.
    pub approval_audit_coordinator: Option<Arc<dyn apcore_kit::core::ApprovalAuditCoordinator>>,

    /// Whether this executor will back a network-facing server.
    ///
    /// APCore Kit 0.3 refuses network serving without a governed executor:
    /// a non-permissive `Authorizer`, a fail-closed `AuditSink`, and an
    /// `Authenticator`. CallPact enforces the same preconditions while the
    /// executor is assembled so the operator gets a CallPact-shaped error
    /// rather than a protocol-layer one. A local/stdin surface keeps the
    /// permissive in-process authorizer.
    pub network_surface: bool,
}

/// Load scanned modules, register them into a fresh [`Registry`], and wrap the
/// result in a fully configured [`Executor`] wrapped in an `Arc` (governed ACL
/// authorizer, governed audit sink, approval handler, admission guard).
// ModuleError is the crate-wide domain error; boxing it would diverge from
// the rest of the apexe/apcore API surface.
#[allow(clippy::result_large_err)]
pub fn build_executor(opts: &ExecutorOptions<'_>) -> Result<Arc<Executor>, ModuleError> {
    build_executor_with_approval(opts, ApprovalWiring::Host).map(|surface| surface.executor)
}

/// The registry and executor assembled together for a transport.
pub(crate) struct SurfaceExecutor {
    acl: AclSummary,
    registry: Arc<Registry>,
    pub(crate) executor: Arc<Executor>,
}

impl SurfaceExecutor {
    #[allow(clippy::result_large_err)]
    pub(crate) fn bind_remote(
        self,
        entry_id: &str,
        approval_store: Option<Arc<dyn ApprovalStore>>,
    ) -> Result<Arc<BoundEntry>, ModuleError> {
        if !self.executor.remote_governance_ready() {
            return Err(ModuleError::new(
                ErrorCode::GeneralInvalidInput,
                "Network serving requires a non-permissive authorizer and fail-closed audit sink",
            ));
        }
        let scope = compile_entry_scope(&EntrySpec {
            mode: EntryAccessMode::Authorized,
            remote: true,
            entry_id: Some(entry_id.to_owned()),
            audit: AuditDeclaration::Required,
            sink_present: true,
            has_provider: true,
            has_identity_source: true,
            ..EntrySpec::default()
        })?;
        let executor = Arc::try_unwrap(self.executor).map_err(|_| {
            ModuleError::new(
                ErrorCode::GeneralInternalError,
                "Cannot bind a shared Executor",
            )
        })?;
        let mut governance = executor
            .governed_config()
            .expect("assembled executor")
            .clone();
        if let Some(store) = approval_store {
            if !store.supports_scoped_approval() || !store.supports_governed_approval() {
                return Err(ModuleError::new(
                    ErrorCode::GeneralInvalidInput,
                    "MCP network approvals require a scoped, governed store",
                ));
            }
            let handler =
                Arc::new(GovernedStorageBackedApprovalHandler::new(store).for_tool_responses());
            governance
                .approval_handler
                .get_or_insert_with(|| handler.clone());
            governance.approval_audit_coordinator.get_or_insert(handler);
        }
        governance.entry_scope = Some(scope.clone());
        Ok(Arc::new(BoundEntry::new(
            self.registry,
            Arc::new(executor.with_governed(governance)),
            scope,
            Default::default(),
        )))
    }
}

/// Which layer installs the approval handler once the ACL is validated.
pub(crate) enum ApprovalWiring {
    Host,
    Surface,
    Delegated(LocalDelegation),
}

#[allow(clippy::result_large_err)] // Match the public Executor builder.
pub(crate) fn build_executor_with_approval(
    opts: &ExecutorOptions<'_>,
    approval: ApprovalWiring,
) -> Result<SurfaceExecutor, ModuleError> {
    let modules = load_scanned_modules(opts.bindings_dir, opts.bindings_pattern)?;
    assemble_from_modules(opts, modules, ExecutionSurface::default(), approval)
}

/// Assemble a local executor and preflight from a single binding snapshot.
#[allow(clippy::result_large_err)] // Match the crate-wide ModuleError boundary.
pub(crate) fn build_executor_from_modules(
    opts: &ExecutorOptions<'_>,
    modules: Vec<ScannedModule>,
) -> Result<Arc<Executor>, ModuleError> {
    build_executor_from_modules_with_io(opts, modules, super::ExecutionIo::Captured)
}

#[allow(clippy::result_large_err)] // Preserve the crate-wide ModuleError boundary.
pub(crate) fn build_executor_from_modules_with_io(
    opts: &ExecutorOptions<'_>,
    modules: Vec<ScannedModule>,
    io: super::ExecutionIo,
) -> Result<Arc<Executor>, ModuleError> {
    build_local_with_acl_summary(opts, modules, io).map(|(executor, _)| executor)
}

#[allow(clippy::result_large_err)] // Preserve the shared ModuleError boundary.
pub(crate) fn build_local_with_acl_summary(
    opts: &ExecutorOptions<'_>,
    modules: Vec<ScannedModule>,
    io: super::ExecutionIo,
) -> Result<(Arc<Executor>, AclSummary), ModuleError> {
    assemble_from_modules(
        opts,
        modules,
        ExecutionSurface::Local(io),
        ApprovalWiring::Host,
    )
    .map(|surface| (surface.executor, surface.acl))
}

#[allow(clippy::result_large_err)] // Match the public Executor builder.
fn assemble_from_modules(
    opts: &ExecutorOptions<'_>,
    modules: Vec<ScannedModule>,
    surface: ExecutionSurface,
    approval: ApprovalWiring,
) -> Result<SurfaceExecutor, ModuleError> {
    // Governance audit sink (F5 §4.3): shared across all modules and the ACL.
    let audit = opts
        .audit_path
        .map(|p| Arc::new(crate::governance::AuditManager::new(p)));

    let admitted = admit_modules(modules, &opts.filter);
    let available = filter_available(admitted);

    let registry = Arc::new(Registry::new());
    let local_io = matches!(surface.io(), super::ExecutionIo::Passthrough { .. });
    register_modules_with_io(
        &available,
        &registry,
        opts.timeout_ms,
        audit.clone(),
        surface,
        opts.sandbox.clone(),
    );
    tracing::info!(count = registry.count(), "Registered CLI modules");
    finish_executor(opts, registry, audit, local_io, approval)
}

/// Register a module bound to a single native invocation with shared governance.
#[allow(clippy::result_large_err)] // Preserve the crate-wide ModuleError boundary.
pub(crate) fn build_executor_for_invocation(
    opts: &ExecutorOptions<'_>,
    scanned: &ScannedModule,
    module: CliModule,
) -> Result<Arc<Executor>, ModuleError> {
    build_invocation_with_acl_summary(opts, scanned, module).map(|(executor, _)| executor)
}

/// Reuse the ACL assessment used to configure the approval gate, without a
/// second policy read that might observe different rules.
#[allow(clippy::result_large_err)] // Preserve the crate-wide ModuleError boundary.
pub(crate) fn build_invocation_with_acl_summary(
    opts: &ExecutorOptions<'_>,
    scanned: &ScannedModule,
    module: CliModule,
) -> Result<(Arc<Executor>, AclSummary), ModuleError> {
    build_bound_invocation(opts, scanned, module, None)
}

#[allow(clippy::result_large_err)] // Preserve the crate-wide ModuleError boundary.
pub(crate) fn build_executor_for_delegated_child(
    opts: &ExecutorOptions<'_>,
    scanned: &ScannedModule,
    module: CliModule,
    approval: LocalDelegation,
) -> Result<Arc<Executor>, ModuleError> {
    build_bound_invocation(opts, scanned, module, Some(approval)).map(|(executor, _)| executor)
}

#[allow(clippy::result_large_err)] // Preserve the crate-wide ModuleError boundary.
fn build_bound_invocation(
    opts: &ExecutorOptions<'_>,
    scanned: &ScannedModule,
    module: CliModule,
    approval: Option<LocalDelegation>,
) -> Result<(Arc<Executor>, AclSummary), ModuleError> {
    let audit = opts
        .audit_path
        .map(|path| Arc::new(crate::governance::AuditManager::new(path)));
    let registry = Arc::new(Registry::new());
    let module = module
        .for_local_cli()
        .with_audit(audit.clone())
        .with_sandbox(opts.sandbox.clone());
    let mut descriptor = build_descriptor(scanned);
    descriptor.output_schema = apcore_kit::core::Module::output_schema(&module);
    registry.register(&scanned.module_id, Box::new(module), descriptor)?;
    assemble_executor(
        opts,
        registry,
        audit,
        true,
        approval.map_or(ApprovalWiring::Host, ApprovalWiring::Delegated),
    )
}

#[derive(Default)]
pub(crate) struct AclSummary {
    pub(crate) requires_approval: bool,
    pub(crate) policy_digest: Option<String>,
}

impl AclSummary {
    /// The SDK combines module and ACL approval. Only a flag-derived module
    /// ceiling can stand down, and only if the loaded policy cannot demand approval.
    pub(crate) fn needs_prompt(
        &self,
        required: bool,
        annotations: Option<&apcore_kit::core::ModuleAnnotations>,
        input: &serde_json::Value,
    ) -> bool {
        required
            && (self.requires_approval
                || annotations.is_none_or(|annotations| {
                    !annotations.requires_approval
                        || super::approval::needs_prompt_for_input(annotations, input)
                }))
    }
}

/// Approval state tied to this local invocation's loaded policy.
pub(crate) enum LocalDelegation {
    Parent {
        policy_digest: Option<String>,
        human_approved: Arc<std::sync::atomic::AtomicBool>,
    },
    Child {
        policy_digest: Option<String>,
        approved: bool,
    },
}

impl LocalDelegation {
    fn policy_digest(&self) -> &Option<String> {
        match self {
            Self::Parent { policy_digest, .. } | Self::Child { policy_digest, .. } => policy_digest,
        }
    }
}

/// Which contract a replay runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplayTier {
    /// A scanned or legacy route: nothing reviewed its grammar, so the audit
    /// records the tier and an absent bundling answer may be read as "bundles
    /// are safe", because the caller's argv is never rebuilt.
    Scanned,
    /// A reviewed route whose grammar classified every token
    /// (`x-apexe-tail-parsed`). The argv is replayed for fidelity, but the
    /// route keeps its reviewed audit tier and the overlay's bundling answer:
    /// an overlay that says nothing about bundling still must not be read as
    /// permitting it.
    Reviewed,
}

/// Build a single-module executor that runs the caller's argv verbatim.
///
/// The original argv is bound through `with_fixed_argv`, so schema parsing
/// validates and classifies the call but never reorders or rewrites the
/// command line. Two tiers use it for the same reason: a `scanned` route has
/// no reviewed grammar to render from, and a reviewed route with a parsed tail
/// classified every token, so running exactly what the caller typed is both
/// safe and more faithful than re-emitting it.
#[allow(clippy::result_large_err)] // Preserve the crate-wide ModuleError boundary.
pub(crate) fn build_executor_for_replay(
    opts: &ExecutorOptions<'_>,
    scanned: &ScannedModule,
    argv: Vec<String>,
    io: crate::module::ExecutionIo,
    tier: ReplayTier,
    children: Option<super::cli_module::PreparedChildren>,
    incoming_approval: Option<LocalDelegation>,
) -> Result<(Arc<Executor>, AclSummary), ModuleError> {
    let audit = opts
        .audit_path
        .map(|path| Arc::new(crate::governance::AuditManager::new(path)));
    // A scanned route validates the caller's argv and then forwards it
    // unchanged; it never rebuilds the command line. So a short-flag bundle is
    // checked flag by flag and is always safe to admit, and an overlay that is
    // silent about bundling must not be read as "this tool cannot bundle":
    // `grep -rn`, `du -sh`, `cut -d:` are the spellings the tools themselves
    // accept, and refusing them made ordinary invocations fail closed. A
    // reviewed replay keeps the overlay's answer, because its grammar is the
    // reviewed one; only the execution path is verbatim.
    let mut scanned = scanned.clone();
    if tier == ReplayTier::Scanned && scanned.input_schema["x-apexe-short-flag-bundling"].is_null()
    {
        scanned.input_schema["x-apexe-short-flag-bundling"] = serde_json::json!(true);
    }
    let scanned = &scanned;
    let approval = children
        .as_ref()
        .and_then(|children| children.delegation.as_ref())
        .map(|plan| LocalDelegation::Parent {
            policy_digest: plan.policy_digest.clone(),
            human_approved: plan.human_approved.clone(),
        })
        .or(incoming_approval);
    let mut module = CliModule::from_scanned(scanned, opts.timeout_ms)?
        .with_fixed_argv(argv)?
        .with_surface(ExecutionSurface::Local(io))
        .with_audit(audit.clone())
        .with_sandbox(opts.sandbox.clone())
        .with_prepared_children(children);
    if tier == ReplayTier::Scanned {
        module = module.with_audit_tier("scanned");
    }
    let mut descriptor = build_descriptor(scanned);
    descriptor.output_schema = apcore_kit::core::Module::output_schema(&module);
    let registry = Arc::new(Registry::new());
    registry.register(&scanned.module_id, Box::new(module), descriptor)?;
    assemble_executor(
        opts,
        registry,
        audit,
        matches!(io, crate::module::ExecutionIo::Passthrough { .. }),
        approval.map_or(ApprovalWiring::Host, ApprovalWiring::Delegated),
    )
}

/// Import HTTP operations before installing ACL, so both sources are governed.
#[allow(clippy::result_large_err)] // Match the crate-wide ModuleError boundary.
pub async fn build_executor_with_openapi(
    opts: &ExecutorOptions<'_>,
    openapi: &crate::openapi::OpenApiOptions,
) -> Result<Arc<Executor>, ModuleError> {
    build_openapi_executor_with_approval(opts, openapi, ApprovalWiring::Host)
        .await
        .map(|surface| surface.executor)
}

#[allow(clippy::result_large_err)] // Match the public Executor builder.
pub(crate) async fn build_openapi_executor_with_approval(
    opts: &ExecutorOptions<'_>,
    openapi: &crate::openapi::OpenApiOptions,
    approval: ApprovalWiring,
) -> Result<SurfaceExecutor, ModuleError> {
    let modules = load_scanned_modules(opts.bindings_dir, opts.bindings_pattern)?;
    let audit = opts
        .audit_path
        .map(|path| Arc::new(crate::governance::AuditManager::new(path)));
    // The import may supply the entire matching surface; a CLI-only empty
    // filter warning would incorrectly claim that no tools remain callable.
    let admitted = modules
        .into_iter()
        .filter(|module| opts.filter.admits(module))
        .collect();
    let available = filter_available(admitted);
    let registry = Arc::new(Registry::new());
    register_modules(
        &available,
        &registry,
        opts.timeout_ms,
        audit.clone(),
        opts.sandbox.clone(),
    );
    crate::openapi::register_operations(&registry, opts, openapi, audit.clone()).await?;
    finish_executor(opts, registry, audit, false, approval)
}

/// Build the apcore config used by the shared executor.
///
/// `ExecutorOptions::timeout_ms` was previously applied only to `CliModule`,
/// while apcore's pipeline used `Config::default()` (30 s per call / 60 s per
/// chain). The outer timer is armed first, so any configured timeout above
/// 30 s was silently truncated to 30 s. Give the outer deadline a one-second
/// grace over the module timer: the module then times out first, marks the
/// error retryable, and records its outcome.
///
/// `0` disables both apcore deadlines. Leaving `Config::default()` in place
/// would arm a 30 s per-call and 60 s global bound behind a caller that asked
/// for no bound at all — the module-level timer would be gone and the pipeline
/// would still kill the run at the minute mark.
fn config_for_timeouts(timeout_ms: u64) -> Config {
    let mut config = Config::default();
    if timeout_ms == 0 {
        config
            .set("executor.default_timeout", 0.into())
            .expect("valid timeout key");
        config
            .set("executor.global_timeout", 0.into())
            .expect("valid timeout key");
    } else {
        config
            .set(
                "executor.default_timeout",
                timeout_ms.saturating_add(1_000).into(),
            )
            .expect("valid timeout key");
        let current = config
            .get("executor.global_timeout")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        config
            .set(
                "executor.global_timeout",
                current.max(timeout_ms.saturating_mul(2)).into(),
            )
            .expect("valid timeout key");
    }
    config
}

#[allow(clippy::result_large_err)] // Match the crate-wide ModuleError boundary.
fn finish_executor(
    opts: &ExecutorOptions<'_>,
    registry: Arc<Registry>,
    audit: Option<Arc<crate::governance::AuditManager>>,
    local_io: bool,
    approval: ApprovalWiring,
) -> Result<SurfaceExecutor, ModuleError> {
    assemble_executor(opts, Arc::clone(&registry), audit, local_io, approval).map(
        |(executor, acl)| SurfaceExecutor {
            registry,
            executor,
            acl,
        },
    )
}

#[allow(clippy::result_large_err)] // Match the crate-wide ModuleError boundary.
fn assemble_executor(
    opts: &ExecutorOptions<'_>,
    registry: Arc<Registry>,
    audit: Option<Arc<crate::governance::AuditManager>>,
    local_io: bool,
    approval: ApprovalWiring,
) -> Result<(Arc<Executor>, AclSummary), ModuleError> {
    // Snapshot the ids that survived registration (a module whose `CliModule`
    // failed to build is logged and skipped), taken before the registry moves
    // into the `Executor`. `include_hidden` is true because a module annotated
    // `discoverable: false` is still callable by id and so still needs an ACL.
    let registered_ids: Vec<String> = registry.module_ids_full(true);

    let config = config_for_timeouts(opts.timeout_ms);
    let settings = compile_executor_settings(&config)?;
    let executor = Executor::with_settings(registry, settings);

    let loaded = load_acl(opts, &registered_ids, audit.as_ref(), !local_io)?;

    if let ApprovalWiring::Delegated(approval) = &approval {
        if approval.policy_digest() != &loaded.summary.policy_digest {
            return Err(ModuleError::new(
                ErrorCode::ApprovalDenied,
                "ACL changed after embedded command analysis; retry the parent command",
            ));
        }
    }

    let mut governed = GovernedConfig::default();
    match loaded.acl.as_ref() {
        Some(acl) if opts.network_surface && acl.default_effect() == "allow" => {
            return Err(ModuleError::new(
                ErrorCode::GeneralInvalidInput,
                "Refusing to serve over a network with a default-allow ACL",
            ));
        }
        Some(acl) => {
            governed.authorizer =
                Some(Arc::new(ACLAuthorizer::new(acl.clone()))
                    as Arc<dyn apcore_kit::core::Authorizer>);
        }
        None if opts.network_surface => {
            return Err(ModuleError::new(
                ErrorCode::GeneralInvalidInput,
                "Refusing to serve over a network without an ACL: APCore Kit 0.3 requires a \
                 non-permissive Authorizer. Pass --acl <path> (the default deny-all policy that \
                 results from omitting it would serve nothing).",
            ))
        }
        None => {
            governed.local_zero_config = true;
        }
    }
    governed.audit_sink =
        Some(match audit.as_ref() {
            Some(audit) => Arc::new(GovernedAuditSink {
                manager: Arc::clone(audit),
                emit_error_log: opts.enable_logging,
            }) as Arc<dyn AuditSink>,
            None if opts.network_surface => return Err(ModuleError::new(
                ErrorCode::GeneralInvalidInput,
                "Refusing to serve over a network without an audit sink: APCore Kit 0.3 requires \
                 a fail-closed AuditSink. Pass --audit <path>.",
            )),
            None => Arc::new(apcore_kit::core::InMemoryAuditSink::default()) as Arc<dyn AuditSink>,
        });
    governed.approval_handler = build_governed_approval(
        opts,
        local_io,
        loaded.summary.requires_approval,
        approval,
        &mut governed.approval_audit_coordinator,
    )?;
    if opts.enable_circuit_breaker {
        // Step 8 admission guard: a caller-fault refusal must not open the
        // circuit, and a dependency failure still must. Retry is deliberately
        // absent: a CLI command that may already have started cannot be
        // re-dispatched automatically, so CallPact no longer installs a retry
        // driver inside the execution chain.
        governed
            .admission_guards
            .push(Arc::new(HealthOnlyCircuitBreaker::with_defaults()) as Arc<dyn AdmissionGuard>);
    }
    let executor = executor.with_governed(governed);
    Ok((Arc::new(executor), loaded.summary))
}

/// The ACL loaded for this executor plus the summary the approval wiring needs.
struct LoadedAcl {
    acl: Option<apcore_kit::config::ACL>,
    summary: AclSummary,
}

/// Install the governed approval handler, if this surface can require one.
#[allow(clippy::result_large_err)] // Match the crate-wide ModuleError boundary.
fn build_governed_approval(
    opts: &ExecutorOptions<'_>,
    local_io: bool,
    acl_requires_approval: bool,
    approval: ApprovalWiring,
    audit_coordinator: &mut Option<Arc<dyn apcore_kit::core::ApprovalAuditCoordinator>>,
) -> Result<Option<Arc<dyn ApprovalHandler>>, ModuleError> {
    if let Some(coordinator) = &opts.approval_audit_coordinator {
        *audit_coordinator = Some(Arc::clone(coordinator));
    }
    if let Some(handler) = &opts.governed_approval_handler {
        return Ok(Some(Arc::clone(handler)));
    }
    let handler: Arc<dyn ApprovalHandler> = match approval {
        ApprovalWiring::Delegated(approval) => {
            let gate = match approval {
                LocalDelegation::Parent { human_approved, .. } => ApprovalGate::wrapping(Box::new(
                    crate::module::approval::LocalApprovalHandler::new(),
                ))
                .record_local_approval(human_approved),
                LocalDelegation::Child { approved, .. } => ApprovalGate::wrapping(Box::new(
                    crate::module::approval::DelegatedApproval(approved),
                )),
            };
            Arc::new(require_human_with_acl(gate, acl_requires_approval))
        }
        ApprovalWiring::Surface => return Ok(None),
        ApprovalWiring::Host => {
            if !opts.enable_approval {
                return Ok(None);
            }
            if let Some(store) = &opts.approval_store {
                if !store.supports_scoped_approval() || !store.supports_governed_approval() {
                    return Err(ModuleError::new(
                        ErrorCode::GeneralInvalidInput,
                        "APCore Kit 0.3 requires a scoped approval store with governed support.",
                    ));
                }
                let handler = Arc::new(GovernedStorageBackedApprovalHandler::new(store.clone()));
                if audit_coordinator.is_none() {
                    *audit_coordinator = Some(handler.clone());
                }
                return Ok(Some(handler));
            }
            if local_io && opts.local_approval {
                let mut gate = ApprovalGate::wrapping(Box::new(
                    crate::module::approval::LocalApprovalHandler::new(),
                ));
                if acl_requires_approval {
                    gate = gate.always_prompt();
                }
                tracing::info!(
                    "Local approval handler enabled: a call to a module marked `requires_approval` \
                     prompts on the controlling terminal. A non-interactive process is refused with \
                     a remedy instead of blocking."
                );
                return Ok(Some(Arc::new(gate)));
            }
            let gate = require_human_with_acl(ApprovalGate::new(), acl_requires_approval);
            Arc::new(gate)
        }
    };
    Ok(Some(handler))
}

/// Fail-closed audit adapter for Core's governed pipeline.
///
/// The legacy `AuditManager` writes best-effort. Governed execution instead
/// requires an acknowledgement before dispatch, so this adapter surfaces a
/// write failure to Core and lets the audit-failure policy deny the call.
#[derive(Debug)]
struct GovernedAuditSink {
    manager: Arc<crate::governance::AuditManager>,
    /// Emit the payload-free operational error record. Governed execution
    /// moves pre-dispatch failures out of `CliModule`'s reach, so the sink is
    /// the remaining place that sees every terminal outcome.
    emit_error_log: bool,
}

#[async_trait::async_trait]
impl AuditSink for GovernedAuditSink {
    fn discards_records(&self) -> bool {
        false
    }

    async fn record(&self, entry: AuditRecord) -> Result<AuditAck, ModuleError> {
        let id = entry.audit_id.clone();
        if self.emit_error_log
            && entry.phase == apcore_kit::core::AuditPhase::Outcome
            && entry.outcome != apcore_kit::core::AuditOutcome::Ok
        {
            tracing::error!(
                module_id = %entry.module_id,
                trace_id = %entry.trace_id,
                caller_id = ?entry.caller_id,
                error_code = ?entry.error_code,
                duration_ms = entry.duration_ms,
                "governed call refused or failed"
            );
        }
        self.manager
            .append_governed_record(&entry)
            .await
            .map_err(|error| {
                ModuleError::new(
                    ErrorCode::GeneralInternalError,
                    format!("Failed to persist governed audit record: {error}"),
                )
            })?;
        Ok(AuditAck::ok(id))
    }
}

/// Apply the [`ModuleFilter`] and say what it did.
///
/// A filter that admits nothing leaves the whole tool surface uncallable. At
/// `info` that read as `admitted=0` — indistinguishable from an empty modules
/// directory, the other way to end up with a server that serves nothing. It
/// gets its own `warn` so a mistyped `--tags`/`--prefix` is distinguishable
/// from an unscanned host.
fn admit_modules(modules: Vec<ScannedModule>, filter: &ModuleFilter) -> Vec<ScannedModule> {
    let loaded = modules.len();
    let admitted: Vec<ScannedModule> = modules
        .into_iter()
        .filter(|module| filter.admits(module))
        .collect();
    if !filter.is_active() {
        return admitted;
    }
    if admitted.is_empty() && loaded > 0 {
        tracing::warn!(
            prefix = ?filter.prefix,
            tags = ?filter.tags,
            loaded,
            "Module filter excluded every loaded module; this server has NO callable \
             tools. Check the spelling of --tags/--prefix against `callpact list`."
        );
    } else {
        tracing::info!(
            prefix = ?filter.prefix,
            tags = ?filter.tags,
            admitted = admitted.len(),
            "Module filter active; excluded modules are neither listed nor callable"
        );
    }
    admitted
}

/// Drop modules whose binary is no longer reachable on this machine.
///
/// A module's `target` is a snapshot taken at `callpact scan` time; the binding
/// file can outlive the tool it wraps (uninstalled since, moved, or the
/// `bindings_dir` copied to a different host). Registering it anyway would
/// advertise a tool over MCP/A2A that fails every call with
/// `ModuleNotFound`/"not installed" -- worse for an external caller than
/// simply not being offered it in the first place.
///
/// Unlike [`ModuleFilter`], this is not optional and has no opt-out flag: a
/// server's advertised tool surface must be a subset of what it can actually
/// run.
fn filter_available(modules: Vec<ScannedModule>) -> Vec<ScannedModule> {
    let (available, missing): (Vec<_>, Vec<_>) = modules
        .into_iter()
        .partition(|m| crate::scanner::resolver::target_is_available(&m.target));
    for module in &missing {
        tracing::warn!(
            module_id = module.module_id,
            target = module.target,
            "Binary not reachable on this machine; excluding from the registered tool surface"
        );
    }
    available
}

/// Load, validate and attach the ACL named by `--acl`, or do nothing.
///
/// ACL is a security control: when the operator explicitly requests one, a
/// missing file or a load failure must FAIL CLOSED (refuse to build the
/// server) rather than degrade to an unguarded allow-all executor. apcore
/// skips ACL enforcement entirely when no ACL is set, so silently continuing
/// here would serve every tool to every caller.
///
/// `warn_unmatched_targets` is false on a local passthrough surface. A shim
/// registers only the routes of the command it stands in for, so an ACL rule
/// naming any *other* tool "matches no registered module" by construction —
/// a fact about the scope of this process, not about the policy. Emitting it
/// per call produced eleven warnings per `ls` (1.3 GB of log in a day) while
/// saying nothing the operator could act on. `callpact env --check` and
/// `callpact list --verbose` still report the same findings against the full
/// installed module set, which is the surface where the answer means
/// something. Fatal findings (a target that is a typo of a registered id) are
/// still refused on every surface.
/// Load and validate the ACL named by `--acl`, or return an empty policy.
///
/// ACL is a security control: when the operator explicitly requests one, a
/// missing file or a load failure must FAIL CLOSED (refuse to build the
/// server) rather than degrade to an unguarded allow-all executor. apcore
/// skips ACL enforcement entirely when no ACL is set, so silently continuing
/// here would serve every tool to every caller.
///
/// `warn_unmatched_targets` is false on a local passthrough surface. A shim
/// registers only the routes of the command it stands in for, so an ACL rule
/// naming any *other* tool "matches no registered module" by construction —
/// a fact about the scope of this process, not about the policy. Emitting it
/// per call produced eleven warnings per `ls` (1.3 GB of log in a day) while
/// saying nothing the operator could act on. `callpact env --check` and
/// `callpact list --verbose` still report the same findings against the full
/// installed module set, which is the surface where the answer means
/// something. Fatal findings (a target that is a typo of a registered id) are
/// still refused on every surface.
#[allow(clippy::result_large_err)] // ModuleError is the crate-wide domain error
fn load_acl(
    opts: &ExecutorOptions<'_>,
    registered_ids: &[String],
    audit: Option<&Arc<crate::governance::AuditManager>>,
    warn_unmatched_targets: bool,
) -> Result<LoadedAcl, ModuleError> {
    let Some(acl_path) = opts.acl_path else {
        return Ok(LoadedAcl {
            acl: None,
            summary: AclSummary::default(),
        });
    };
    if !acl_path.exists() {
        return Err(ModuleError::new(
            ErrorCode::GeneralInvalidInput,
            format!(
                "ACL file not found: {} — refusing to start without the requested access control",
                acl_path.display()
            ),
        ));
    }
    let mut acl = crate::governance::AclManager::from_config(acl_path)?.into_inner();
    // A rule whose target names nothing registered, or whose target list is
    // empty, enforces nothing — and until now said nothing about it either.
    // The registry is populated by this point (and already narrowed by
    // `ModuleFilter`), so this is the first and only place both the policy
    // and the surface it guards exist together. See `validate_acl_rules`
    // for the refuse-vs-warn split.
    let report = crate::governance::validate_acl_rules(acl.rules(), registered_ids);
    if warn_unmatched_targets {
        report.emit_warnings();
    }
    if let Some(error) = report.fatal_error(acl_path) {
        return Err(error);
    }
    // Record every allow/deny decision to the audit trail (F5).
    if let Some(audit) = audit {
        let audit = audit.clone();
        acl.set_audit_logger(move |entry| audit.log_acl_decision(entry));
    }
    let requires_approval = validate_approval_backend(acl_path, &acl, opts.enable_approval)?;
    use sha2::{Digest, Sha256};
    let policy = serde_json::json!([acl.default_effect(), acl.rules()]);
    let policy_digest = Some(format!("{:x}", Sha256::digest(policy.to_string())));
    tracing::info!(acl = %acl_path.display(), "ACL enforcement active");
    Ok(LoadedAcl {
        acl: Some(acl),
        summary: AclSummary {
            requires_approval,
            policy_digest,
        },
    })
}

/// A loaded policy that requires a human decision needs a configured backend.
#[allow(clippy::result_large_err)] // Preserve the shared ModuleError boundary.
pub(crate) fn validate_approval_backend(
    acl_path: &Path,
    acl: &apcore_kit::config::ACL,
    enabled: bool,
) -> Result<bool, ModuleError> {
    let requires_approval = acl
        .rules()
        .iter()
        .any(apcore_kit::config::ACLRule::approval_required);
    if requires_approval && !enabled {
        return Err(ModuleError::new(
            ErrorCode::GeneralInvalidInput,
            format!(
                "ACL '{}' contains 'approval: required' but this server has no approval handler",
                acl_path.display()
            ),
        )
        .with_retryable(false)
        .with_ai_guidance(
            "Use 'callpact serve --enable-approval' with an elicitation-capable MCP client, \
             or configure an approval store in the server builder.",
        ));
    }
    Ok(requires_approval)
}

/// Attach the approval gate `--enable-approval` asks for, or do nothing.
fn require_human_with_acl(
    gate: crate::module::approval::ApprovalGate,
    acl_requires_approval: bool,
) -> crate::module::approval::ApprovalGate {
    // Only a rule that *can* demand a human disables the flag-derived
    // stand-down. An ordinary allow/deny ACL says nothing about approval, and
    // treating its existence as a demand made every `requires_approval` module
    // prompt on every call — `init` writes an ACL, so that was the default.
    if acl_requires_approval {
        gate.always_prompt()
    } else {
        gate
    }
}

/// Load `ScannedModule`s from the configured bindings directory.
#[allow(clippy::result_large_err)] // ModuleError is the crate-wide domain error
fn load_scanned_modules(
    bindings_dir: Option<&Path>,
    bindings_pattern: Option<&str>,
) -> Result<Vec<ScannedModule>, ModuleError> {
    match bindings_dir {
        Some(dir) if dir.is_dir() => {
            let modules = load_modules_from_dir(dir, bindings_pattern)?;
            crate::output::warn_if_no_bindings(dir, modules.len());
            Ok(modules)
        }
        Some(dir) => {
            // A missing directory is the same outcome as an empty one, and gets
            // the same diagnostic: it is the one that names the pre-0.8.0
            // location when bindings are still sitting there.
            crate::output::warn_if_no_bindings(dir, 0);
            Ok(vec![])
        }
        None => Ok(vec![]),
    }
}

/// Remove `display.mcp.alias` from a display overlay, in place.
///
/// apcore-mcp advertises `display.mcp.alias` as the MCP tool name, but routes
/// an incoming `tools/call` by treating the received tool name *as* a
/// `module_id` and looking it up in the registry — there is no alias-to-id
/// reverse map anywhere on that path. An alias that differs from the
/// `module_id` therefore produces a tool that is listed but cannot be called,
/// and apcore-toolkit's `sanitize_mcp_alias` rewrites `.` to `_`, so a dotted
/// `module_id` — the apcore convention, and what CallPact emits — guarantees the
/// mismatch. Every tool CallPact exposed over MCP failed with `ModuleNotFound`.
///
/// Dropping the alias makes apcore-mcp fall back to `module_id`, so the name it
/// advertises is the name that works. Only the MCP alias is removed: A2A keeps
/// the id and the display name in separate fields (`skill.id` / `skill.name`)
/// and never had this problem, and `mcp.description` / `mcp.guidance` are left
/// in place because only the *name* is load-bearing for routing.
fn strip_mcp_alias(display: &mut serde_json::Value) {
    if let Some(mcp) = display
        .get_mut("mcp")
        .and_then(serde_json::Value::as_object_mut)
    {
        mcp.remove("alias");
    }
}

/// Register `ScannedModule`s into a `Registry` as `CliModule`s.
///
/// Carries the full binding metadata (version, documentation, tags, and the
/// `DisplayResolver`-computed `metadata["display"]` overlay) into the
/// `ModuleDescriptor`, so apcore-mcp/apcore-a2a's alias-resolution and
/// rich-description logic (which reads `descriptor.display` /
/// `descriptor.metadata["display"]`) actually sees it — minus the MCP tool-name
/// alias, which [`strip_mcp_alias`] removes so the advertised name stays
/// callable.
/// Build the descriptor apcore registers a scanned module under.
///
/// Both places apcore-mcp looks for a display alias are cleared: it reads
/// `descriptor.display` first and only falls back to `metadata["display"]`, so
/// leaving either intact would still expose an uncallable tool name.
fn build_descriptor(scanned: &ScannedModule) -> ModuleDescriptor {
    let mut metadata = scanned.metadata.clone();
    if let Some(display) = metadata.get_mut("display") {
        strip_mcp_alias(display);
    }
    let mut display = scanned.display.clone();
    if let Some(display) = display.as_mut() {
        strip_mcp_alias(display);
    }

    ModuleDescriptor {
        module_id: scanned.module_id.clone(),
        name: None,
        description: scanned.description.clone(),
        documentation: scanned.documentation.clone(),
        input_schema: scanned.input_schema.clone(),
        output_schema: scanned.output_schema.clone(),
        version: scanned.version.clone(),
        tags: scanned.tags.clone(),
        annotations: Some(scanned.annotations.clone().unwrap_or_default()),
        // Man-page invocations, carried through so apcore-a2a's skill mapper
        // can render them. Dropping them here was why the A2A agent card
        // advertised no examples at all even though the binding file has them.
        examples: scanned.examples.clone(),
        metadata,
        display,
        sunset_date: None,
        dependencies: vec![],
        enabled: true,
    }
}

/// Register each scanned module, warning past the ones that cannot be built.
///
/// A module that fails here is skipped rather than aborting the server: one
/// malformed binding among 168 should not take the whole registry with it.
fn register_modules(
    modules: &[ScannedModule],
    registry: &Registry,
    timeout_ms: u64,
    audit: Option<Arc<crate::governance::AuditManager>>,
    sandbox: Option<Arc<crate::governance::SandboxRuntime>>,
) {
    register_modules_with_io(
        modules,
        registry,
        timeout_ms,
        audit,
        ExecutionSurface::default(),
        sandbox,
    );
}

fn register_modules_with_io(
    modules: &[ScannedModule],
    registry: &Registry,
    timeout_ms: u64,
    audit: Option<Arc<crate::governance::AuditManager>>,
    surface: ExecutionSurface,
    sandbox: Option<Arc<crate::governance::SandboxRuntime>>,
) {
    for scanned in modules {
        if !crate::output::has_current_scan_format(scanned) {
            tracing::warn!(module_id = %scanned.module_id,
                "Binding uses a missing or incompatible callpact scan format; governance markers may be stale. Re-run callpact scan for this tool.");
        }
        let cli_module = match CliModule::from_scanned(scanned, timeout_ms) {
            Ok(cli_module) => cli_module
                .with_audit(audit.clone())
                .with_surface(surface)
                .with_sandbox(sandbox.clone()),
            Err(e) => {
                tracing::warn!(
                    module_id = scanned.module_id,
                    error = %e,
                    "Failed to create CliModule"
                );
                continue;
            }
        };
        let module_id = scanned.module_id.clone();
        let mut descriptor = build_descriptor(scanned);
        descriptor.output_schema = apcore_kit::core::Module::output_schema(&cli_module);
        if let Err(e) = registry.register(&module_id, Box::new(cli_module), descriptor) {
            tracing::warn!(module_id, error = %e, "Failed to register module");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::YamlOutput;
    use serde_json::json;
    use tempfile::TempDir;

    fn opts(bindings_dir: Option<&Path>) -> ExecutorOptions<'_> {
        ExecutorOptions {
            bindings_dir,
            bindings_pattern: None,
            timeout_ms: 30_000,
            acl_path: None,
            filter: ModuleFilter::default(),
            audit_path: None,
            sandbox: None,
            enable_logging: true,
            log_arguments: true,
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

    /// Two modules under distinct prefixes with distinct tags, written to a
    /// temp dir — the fixture the filter tests share.
    fn write_two_modules(dir: &Path) {
        let git = ScannedModule::new(
            "cli.git.log".to_string(),
            "Show commit logs".to_string(),
            json!({"type": "object"}),
            json!({"type": "object"}),
            vec!["cli".to_string(), "git".to_string()],
            "exec:///usr/bin/git log".to_string(),
        );
        let cp = ScannedModule::new(
            "cli.cp".to_string(),
            "Copy files".to_string(),
            json!({"type": "object"}),
            json!({"type": "object"}),
            vec!["cli".to_string(), "fileops".to_string()],
            "exec:///bin/cp".to_string(),
        );
        YamlOutput::without_verification()
            .write(&[git, cp], dir, false)
            .unwrap();
    }

    #[test]
    fn test_refusal_auditing_survives_no_logging() {
        // `--no-logging` is a verbosity choice; the audit trail is evidence. A
        // refused call never reaches `CliModule`, so the governed audit sink
        // must be assembled regardless of whether the console is quiet.
        let tmp = tempfile::TempDir::new().unwrap();
        let audit_path = tmp.path().join("audit.jsonl");
        let mut options = opts(None);
        options.enable_logging = false;
        options.log_arguments = false;
        options.audit_path = Some(&audit_path);

        let executor = build_executor(&options).unwrap();
        let governed = executor.governed_config().expect("governed execution");
        assert!(governed.audit_sink.is_some());
    }

    #[test]
    fn test_build_executor_prefix_filter_excludes_from_registry() {
        // Regression for #28: --prefix used to filter tools/list only, leaving
        // every excluded module callable by name. An excluded module must not
        // be in the registry at all.
        let dir = TempDir::new().unwrap();
        write_two_modules(dir.path());

        let mut opts = opts(Some(dir.path()));
        opts.filter = ModuleFilter {
            prefix: Some("cli.git".to_string()),
            tags: None,
            also: Vec::new(),
            exclude: Vec::new(),
        };
        let executor = build_executor(&opts).unwrap();

        assert_eq!(executor.registry().count(), 1);
        assert!(executor
            .registry()
            .get_definition("cli.cp")
            .unwrap()
            .is_none());
    }

    #[test]
    fn test_build_executor_tags_filter_excludes_from_registry() {
        let dir = TempDir::new().unwrap();
        write_two_modules(dir.path());

        let mut opts = opts(Some(dir.path()));
        opts.filter = ModuleFilter {
            prefix: None,
            tags: Some(vec!["git".to_string()]),
            also: Vec::new(),
            exclude: Vec::new(),
        };
        let executor = build_executor(&opts).unwrap();

        assert_eq!(executor.registry().count(), 1);
        assert!(executor
            .registry()
            .get_definition("cli.cp")
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_build_executor_filtered_module_is_not_callable() {
        // The whole point of #28: the excluded module must fail to execute,
        // not merely fail to appear in a listing.
        let dir = TempDir::new().unwrap();
        write_two_modules(dir.path());

        let mut opts = opts(Some(dir.path()));
        opts.filter = ModuleFilter {
            prefix: Some("zzz.".to_string()),
            tags: None,
            also: Vec::new(),
            exclude: Vec::new(),
        };
        let executor = build_executor(&opts).unwrap();

        let err = executor
            .call("cli.cp", json!({}), None, None)
            .await
            .expect_err("a filtered-out module must not be callable");
        assert_eq!(err.code, ErrorCode::ModuleNotFound);
    }

    /// Deny every caller access to `module_id`, as `callpact --acl` would.
    fn write_denying_acl(dir: &Path, module_id: &str) -> std::path::PathBuf {
        let path = dir.join("acl.yaml");
        std::fs::write(
            &path,
            format!(
                "version: \"1.0\"\ndefault_effect: allow\nrules:\n  - effect: deny\n    \
                 callers: [\"*\"]\n    targets: [\"{module_id}\"]\n"
            ),
        )
        .expect("acl should be written");
        path
    }

    #[tokio::test]
    async fn test_build_executor_leaves_the_acl_denial_intact() {
        // CallPact no longer rewrites a refusal on any transport. MCP reports
        // `[ACLDenied] …` from the code itself, and since apcore-a2a 0.6 the
        // A2A side answers with its own `-32040` plus apcore's message (see
        // `A2aServerBuilder`'s `disclose_refusal_reason`), so the executor must
        // hand both transports the untouched `ACLDenied`.
        let dir = TempDir::new().unwrap();
        write_two_modules(dir.path());
        let acl_path = write_denying_acl(dir.path(), "cli.cp");

        let mut opts = opts(Some(dir.path()));
        opts.acl_path = Some(&acl_path);
        let executor = build_executor(&opts).unwrap();

        let err = executor
            .call("cli.cp", json!({}), None, None)
            .await
            .expect_err("a denied module must not be callable");
        assert_eq!(err.code, ErrorCode::ACLDenied);
        assert!(!err.message.contains("[ACLDenied]"), "{}", err.message);
    }

    #[test]
    fn test_build_executor_requires_approval_backend_for_explicit_acl_approval() {
        let directory = TempDir::new().unwrap();
        write_two_modules(directory.path());
        let acl_path = directory.path().join("acl.yaml");
        std::fs::write(
            &acl_path,
            "rules:\n- callers: ['*']\n  targets: ['cli.cp']\n  effect: allow\n  approval: required\ndefault_effect: deny\n",
        )
        .unwrap();
        let mut options = opts(Some(directory.path()));
        options.acl_path = Some(&acl_path);

        let error = build_executor(&options).expect_err("incomplete approval setup");
        assert!(error.message.contains("approval: required"), "{error}");

        options.enable_approval = true;
        assert!(build_executor(&options).is_ok());
    }

    #[tokio::test]
    async fn test_an_unrelated_failure_is_not_reported_as_a_refusal() {
        // A missing module and a refused one are different failures with
        // opposite next moves, and an ACL in the graph must not blur them.
        let dir = TempDir::new().unwrap();
        write_two_modules(dir.path());
        let acl_path = write_denying_acl(dir.path(), "cli.cp");

        let mut opts = opts(Some(dir.path()));
        opts.acl_path = Some(&acl_path);
        let executor = build_executor(&opts).unwrap();

        let err = executor
            .call("cli.nosuch", json!({}), None, None)
            .await
            .expect_err("an unregistered module is still not found");
        assert_eq!(err.code, ErrorCode::ModuleNotFound);
    }

    #[test]
    fn test_module_filter_never_admits_an_empty_tag() {
        // The property `callpact serve --tags` relies on when it refuses a
        // trailing comma (see `crate::cli::parse_tag_list`): an empty tag is
        // unsatisfiable against any registry, so the whole surface goes away.
        let dir = TempDir::new().unwrap();
        write_two_modules(dir.path());

        let mut opts = opts(Some(dir.path()));
        opts.filter = ModuleFilter {
            prefix: None,
            tags: Some(vec!["git".to_string(), String::new()]),
            also: Vec::new(),
            exclude: Vec::new(),
        };
        let executor = build_executor(&opts).unwrap();
        assert_eq!(executor.registry().count(), 0);
    }

    #[test]
    fn test_module_filter_admits_everything_when_empty() {
        let module = ScannedModule::new(
            "cli.ls".to_string(),
            "List".to_string(),
            json!({"type": "object"}),
            json!({"type": "object"}),
            vec!["cli".to_string()],
            "exec:///bin/ls".to_string(),
        );
        assert!(ModuleFilter::default().admits(&module));
    }

    #[test]
    fn test_module_filter_tags_require_all() {
        let module = ScannedModule::new(
            "cli.ls".to_string(),
            "List".to_string(),
            json!({"type": "object"}),
            json!({"type": "object"}),
            vec!["cli".to_string(), "readonly".to_string()],
            "exec:///bin/ls".to_string(),
        );

        let one = ModuleFilter {
            prefix: None,
            tags: Some(vec!["readonly".to_string()]),
            also: Vec::new(),
            exclude: Vec::new(),
        };
        assert!(one.admits(&module));

        // AND logic: a tag the module lacks excludes it.
        let both = ModuleFilter {
            prefix: None,
            tags: Some(vec!["readonly".to_string(), "git".to_string()]),
            also: Vec::new(),
            exclude: Vec::new(),
        };
        assert!(!both.admits(&module));
    }

    #[test]
    fn test_build_executor_no_bindings_dir() {
        let executor = build_executor(&opts(None)).unwrap();
        assert_eq!(executor.registry().count(), 0);
    }

    #[test]
    fn test_build_executor_wires_the_admission_guard() {
        // The breaker is a Step 8 AdmissionGuard, the component that can
        // refuse dispatch before the binary is reached. It is installed by
        // default and removed by `--no-circuit-breaker`.
        let executor = build_executor(&opts(None)).unwrap();
        let governed = executor.governed_config().expect("governed execution");
        assert_eq!(governed.admission_guards.len(), 1);
    }

    #[test]
    fn test_build_executor_admission_guard_is_optional() {
        let mut options = opts(None);
        options.enable_circuit_breaker = false;
        let executor = build_executor(&options).unwrap();
        let governed = executor.governed_config().expect("governed execution");
        assert!(governed.admission_guards.is_empty());
    }

    #[test]
    fn test_build_executor_fails_closed_on_missing_acl_file() {
        // Operator requested --acl but the path does not exist: must refuse to
        // start rather than serve unguarded (fail closed, not fail open).
        let mut opts = opts(None);
        let missing = Path::new("/nonexistent/does-not-exist.acl.yaml");
        opts.acl_path = Some(missing);
        let result = build_executor(&opts);
        assert!(
            result.is_err(),
            "build_executor must fail when --acl points to a missing file"
        );
    }

    #[test]
    fn test_build_executor_fails_closed_on_malformed_acl_file() {
        // Operator requested --acl but the file is unparseable: must propagate
        // the error rather than build an executor with no ACL.
        let dir = TempDir::new().unwrap();
        let acl_path = dir.path().join("acl.yaml");
        std::fs::write(&acl_path, "this: is: not: valid: acl: [[[").unwrap();
        let mut opts = opts(None);
        opts.acl_path = Some(&acl_path);
        let result = build_executor(&opts);
        assert!(
            result.is_err(),
            "build_executor must fail when --acl file is malformed"
        );
    }

    /// Write an ACL file with the given rule bodies (YAML fragments).
    fn write_acl(dir: &Path, rules_yaml: &str) -> std::path::PathBuf {
        let path = dir.join("acl.yaml");
        std::fs::write(&path, format!("default_effect: deny\nrules:\n{rules_yaml}")).unwrap();
        path
    }

    #[test]
    fn test_build_executor_fails_closed_on_empty_acl_target_list() {
        // #39 item 5(b): apcore used to accept `targets: []` (only an OMITTED
        // key was rejected) while its matcher returned false for an empty
        // pattern list, so the deny never fired and the module ran. CallPact
        // caught it in `validate_acl_rules` and refused to start.
        //
        // apcore 0.29 closed the pattern-array shape at every entry point
        // (apcore#112), so `ACL::load` now refuses the file before CallPact sees
        // the rules at all. The outcome this test exists for is unchanged --
        // a start is still refused, still as `GeneralInvalidInput` -- but the
        // layer that refuses moved upstream, and so did the wording. Asserting
        // the outcome rather than the message keeps the guarantee pinned
        // wherever it is enforced from.
        let dir = TempDir::new().unwrap();
        write_two_modules(dir.path());
        let acl_path = write_acl(
            dir.path(),
            "  - callers: [\"*\"]\n    targets: []\n    effect: deny\n",
        );

        let mut opts = opts(Some(dir.path()));
        opts.acl_path = Some(&acl_path);
        let err = build_executor(&opts).expect_err("an inert deny rule must refuse to start");
        assert_eq!(err.code, ErrorCode::GeneralInvalidInput);
        assert!(
            err.message.contains("targets") || err.message.contains("empty"),
            "error should name the offending field: {}",
            err.message
        );
    }

    #[test]
    fn test_build_executor_fails_closed_on_misspelled_acl_target() {
        // #39 item 5(a): `cli.cp` is registered but the rule names `cp`, so the
        // deny protects nothing while the module it meant stays callable.
        let dir = TempDir::new().unwrap();
        write_two_modules(dir.path());
        let acl_path = write_acl(
            dir.path(),
            "  - callers: [\"*\"]\n    targets: [\"cp\"]\n    effect: deny\n",
        );

        let mut opts = opts(Some(dir.path()));
        opts.acl_path = Some(&acl_path);
        let err = build_executor(&opts).expect_err("a near-miss target must refuse to start");
        assert!(
            err.message.contains("cli.cp"),
            "error should name the spelling that works: {}",
            err.message
        );
    }

    /// A local shim registers only the routes of the command it stands in for,
    /// so every *other* rule in a shared ACL "matches no registered module" by
    /// construction. Warning about that on each call produced eleven log lines
    /// per `ls` and 1.3 GB of log in a day. Suppressing the warning must not
    /// suppress the refusal: a target that is a typo of a registered id is a
    /// real defect and still refuses to start, on every surface.
    #[test]
    fn test_a_local_surface_still_refuses_a_near_miss_acl_target() {
        let dir = TempDir::new().unwrap();
        write_two_modules(dir.path());
        let acl_path = write_acl(
            dir.path(),
            "  - callers: [\"*\"]\n    targets: [\"cp\"]\n    effect: deny\n",
        );
        let modules = crate::output::load_modules_from_dir(dir.path(), None).unwrap();
        let mut opts = opts(Some(dir.path()));
        opts.acl_path = Some(&acl_path);

        let err = build_executor_from_modules_with_io(
            &opts,
            modules,
            crate::module::ExecutionIo::Passthrough {
                stdin: crate::module::StdinMode::Null,
            },
        )
        .expect_err("a near-miss target must refuse to start even on a local surface");
        assert!(
            err.message.contains("cli.cp"),
            "error should name the spelling that works: {}",
            err.message
        );
    }

    /// A zero timeout must reach apcore's pipeline too. Leaving its defaults in
    /// place would bound an "unbounded" local call at 30 s per call and 60 s
    /// per chain — the module timer would be gone and the run would still die.
    #[test]
    fn test_zero_timeout_disables_the_pipeline_deadlines() {
        let config = config_for_timeouts(0);
        assert_eq!(
            config
                .get("executor.default_timeout")
                .and_then(serde_json::Value::as_u64),
            Some(0)
        );
        assert_eq!(
            config
                .get("executor.global_timeout")
                .and_then(serde_json::Value::as_u64),
            Some(0)
        );
    }

    #[test]
    fn test_a_configured_timeout_keeps_its_grace_over_the_module_timer() {
        let config = config_for_timeouts(5_000);
        assert_eq!(
            config
                .get("executor.default_timeout")
                .and_then(serde_json::Value::as_u64),
            Some(6_000)
        );
        assert!(
            config
                .get("executor.global_timeout")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
                >= 10_000
        );
    }

    #[test]
    fn test_build_executor_accepts_acl_targeting_registered_modules() {
        let dir = TempDir::new().unwrap();
        write_two_modules(dir.path());
        let acl_path = write_acl(
            dir.path(),
            "  - callers: [\"*\"]\n    targets: [\"cli.cp\"]\n    effect: deny\n  \
             - callers: [\"*\"]\n    targets: [\"cli.git.*\"]\n    effect: allow\n",
        );

        let mut opts = opts(Some(dir.path()));
        opts.acl_path = Some(&acl_path);
        assert!(build_executor(&opts).is_ok(), "a correct ACL must load");
    }

    #[test]
    fn test_build_executor_tolerates_acl_target_for_filtered_out_module() {
        // One ACL file is meant to be shared across servers whose registries
        // differ. `cli.cp` is excluded by --prefix here, so its rule matches
        // nothing — that is a warning, not a refusal.
        let dir = TempDir::new().unwrap();
        write_two_modules(dir.path());
        let acl_path = write_acl(
            dir.path(),
            "  - callers: [\"*\"]\n    targets: [\"cli.cp\"]\n    effect: deny\n",
        );

        let mut opts = opts(Some(dir.path()));
        opts.acl_path = Some(&acl_path);
        opts.filter = ModuleFilter {
            prefix: Some("cli.git".to_string()),
            tags: None,
            also: Vec::new(),
            exclude: Vec::new(),
        };
        assert!(
            build_executor(&opts).is_ok(),
            "a target excluded by the module filter must warn, not refuse"
        );
    }

    #[test]
    fn test_build_executor_registers_modules_with_display_metadata() {
        let dir = TempDir::new().unwrap();
        let modules = vec![ScannedModule::new(
            "echo.hello".to_string(),
            "Echo hello".to_string(),
            json!({"type": "object"}),
            json!({"type": "object"}),
            vec!["cli".to_string()],
            "exec:///bin/echo hello".to_string(),
        )];
        let output = YamlOutput::without_verification();
        output.write(&modules, dir.path(), false).unwrap();

        let executor = build_executor(&opts(Some(dir.path()))).unwrap();
        assert_eq!(executor.registry().count(), 1);

        let descriptor = executor
            .registry()
            .get_definition("echo.hello")
            .unwrap()
            .expect("module should be registered");
        assert_eq!(descriptor.module_id, "echo.hello");
        assert_eq!(descriptor.description, "Echo hello");
    }

    #[test]
    fn test_build_executor_excludes_module_whose_binary_is_missing() {
        // A binding file outlives the tool it wraps -- uninstalled, moved, or
        // copied to a different host. It must not be registered (and so must
        // not be advertised over MCP/A2A) once its binary is unreachable.
        let dir = TempDir::new().unwrap();
        let modules = vec![ScannedModule::new(
            "cli.ghost".to_string(),
            "A tool that no longer exists here".to_string(),
            json!({"type": "object"}),
            json!({"type": "object"}),
            vec!["cli".to_string()],
            "exec:///nonexistent/zzz_no_such_binary_xyz".to_string(),
        )];
        YamlOutput::without_verification()
            .write(&modules, dir.path(), false)
            .unwrap();

        let executor = build_executor(&opts(Some(dir.path()))).unwrap();
        assert_eq!(executor.registry().count(), 0);
        assert!(executor
            .registry()
            .get_definition("cli.ghost")
            .unwrap()
            .is_none());
    }

    #[test]
    fn test_build_executor_keeps_available_and_drops_unavailable_together() {
        let dir = TempDir::new().unwrap();
        let modules = vec![
            ScannedModule::new(
                "cli.real".to_string(),
                "Exists".to_string(),
                json!({"type": "object"}),
                json!({"type": "object"}),
                vec!["cli".to_string()],
                "exec:///bin/echo hello".to_string(),
            ),
            ScannedModule::new(
                "cli.ghost".to_string(),
                "Does not exist".to_string(),
                json!({"type": "object"}),
                json!({"type": "object"}),
                vec!["cli".to_string()],
                "exec:///nonexistent/zzz_no_such_binary_xyz".to_string(),
            ),
        ];
        YamlOutput::without_verification()
            .write(&modules, dir.path(), false)
            .unwrap();

        let executor = build_executor(&opts(Some(dir.path()))).unwrap();
        assert_eq!(executor.registry().count(), 1);
        assert!(executor
            .registry()
            .get_definition("cli.real")
            .unwrap()
            .is_some());
        assert!(executor
            .registry()
            .get_definition("cli.ghost")
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_build_executor_approval_store_makes_calls_non_blocking() {
        use apcore_kit::core::module::ModuleAnnotations;
        use apcore_kit::mcp::InMemoryApprovalStore;

        let dir = TempDir::new().unwrap();
        let mut module = ScannedModule::new(
            "cli.destroy".to_string(),
            "Destroy something".to_string(),
            json!({"type": "object"}),
            json!({"type": "object"}),
            vec!["cli".to_string()],
            "exec:///bin/echo destroyed".to_string(),
        );
        module.annotations = Some(ModuleAnnotations {
            destructive: true,
            requires_approval: true,
            ..Default::default()
        });
        YamlOutput::without_verification()
            .write(&[module], dir.path(), false)
            .unwrap();

        let store: Arc<dyn ApprovalStore> = Arc::new(InMemoryApprovalStore::new());
        let mut opts = opts(Some(dir.path()));
        opts.enable_approval = true;
        opts.approval_store = Some(store);
        let executor = build_executor(&opts).unwrap();

        // A store-backed handler doesn't block waiting for a human; it
        // returns immediately with a pending decision instead of hanging.
        let error = executor
            .call("cli.destroy", json!({}), None, None)
            .await
            .expect_err("requires_approval module should not execute before approval");
        assert_eq!(error.wire_code(), "APPROVAL_PENDING");
    }

    #[test]
    fn test_config_for_timeouts_keeps_the_outer_deadline_behind_the_module_timer() {
        // Regression: Config::default() capped every configured timeout at
        // 30 s and made the outer apcore timer fire before CliModule's own.
        let config = config_for_timeouts(45_000);
        assert_eq!(
            config
                .get("executor.default_timeout")
                .and_then(serde_json::Value::as_u64),
            Some(46_000)
        );
        assert!(
            config
                .get("executor.global_timeout")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
                >= 90_000
        );
        // `0` asks for no bound at all, so apcore's own 30 s / 60 s defaults
        // must not survive behind it.
        assert_eq!(
            config_for_timeouts(0)
                .get("executor.default_timeout")
                .and_then(serde_json::Value::as_u64),
            Some(0)
        );
        assert_eq!(
            config_for_timeouts(0)
                .get("executor.global_timeout")
                .and_then(serde_json::Value::as_u64),
            Some(0)
        );
    }
}
