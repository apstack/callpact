use std::collections::HashSet;
use std::io::Write;
use std::sync::Arc;

use apcore_kit::core::{ApprovalHandler, ErrorCode, ModuleError};
use apcore_kit::mcp::{APCoreMCP, ApprovalStore, BackendSource};
use serde_json::Value;

use crate::auth::{resolve_auth, AuthOptions, ResolvedAuth};
use crate::module::registry::{
    build_executor_with_approval, build_openapi_executor_with_approval, ApprovalWiring,
    SurfaceExecutor,
};
use crate::module::{build_executor, ExecutorOptions, ModuleFilter};

/// Paths served without a credential when authentication is on.
///
/// Only `/health`: container and load-balancer probes need it and it reveals
/// nothing. `/metrics` is deliberately absent — apcore-mcp's transport middleware exempts
/// it by default, but its `module_id` labels and per-module call volumes are
/// reconnaissance about what this host wraps and what actually gets used.
fn exempt_paths() -> HashSet<String> {
    HashSet::from(["/health".to_string()])
}

/// Builder for serving CLI modules and imported OpenAPI operations through MCP.
///
/// Loads `.binding.yaml` files from a bindings directory via
/// [`build_executor`](crate::module::build_executor), which wraps each as a
/// `CliModule`, registers them into an apcore `Registry`, and hands the
/// resulting [`Executor`](apcore_kit::core::Executor) to apcore-mcp's [`APCoreMCP`] server.
/// [`Self::build_with_openapi`] also registers HTTP operations in that executor.
///
/// # There is no `validate_inputs` toggle
///
/// Input validation is always on and cannot be turned off — it runs in
/// apcore's `input_validation` pipeline step inside `Executor::call`, which
/// CallPact never removes. The builder used to expose a `validate_inputs(bool)`
/// method that forwarded to apcore-mcp's separate pre-dispatch hook; that hook
/// calls `McpExecutor::validate`, which `ApcoreExecutorAdapter` does not
/// implement, so the method toggled nothing. `callpact serve --skip-validation`
/// was deleted for the same reason and the library twin is now gone too.
pub struct McpServerBuilder {
    name: String,
    /// Value reported as `serverInfo.version` in the `initialize` response.
    /// Defaults to [`crate::VERSION`]; see [`Self::version`].
    version: String,
    transport: String,
    host: String,
    port: u16,
    explorer: bool,
    bindings_dir: Option<std::path::PathBuf>,
    bindings_pattern: Option<String>,
    timeout_ms: u64,
    /// Filter exposed tools by tags (AND logic).
    tags: Option<Vec<String>>,
    /// Filter exposed tools by module ID prefix.
    prefix: Option<String>,
    /// Path to ACL YAML file for access control.
    acl_path: Option<std::path::PathBuf>,
    /// Path to the JSONL governance audit log (F5 §4.3). None disables auditing.
    audit_path: Option<std::path::PathBuf>,
    /// Emit the governed audit sink's payload-free `ERROR` tracing record when
    /// a call is refused or fails (default: enabled). Per-call execution
    /// events are emitted by `CliModule` and follow `--log-level`.
    enable_logging: bool,
    /// Accepted for compatibility; has no effect. CallPact never logs call
    /// arguments or output. See
    /// [`ExecutorOptions::log_arguments`](crate::module::ExecutorOptions::log_arguments).
    log_arguments: bool,
    /// Gate calls to modules annotated `requires_approval` on a human decision. See
    /// [`ApprovalGate`](crate::module::ApprovalGate).
    enable_approval: bool,
    /// Credential required on the HTTP-family transports. See [`crate::auth`].
    auth: AuthOptions,
    /// Accepted and ignored. The cross-client delivery defect it acknowledged
    /// was fixed in apcore-mcp 0.18; see [`Self::allow_deprecated_sse`].
    allow_deprecated_sse: bool,
    /// Enable the Step 8 `HealthOnlyCircuitBreaker` admission guard
    /// (short-circuit a hanging/broken tool).
    enable_circuit_breaker: bool,
    /// Accepted for compatibility; has no effect. Automatic re-dispatch is
    /// retired and no retry driver is installed.
    enable_retry: bool,
    /// Enable the `/metrics` (Prometheus) and `/usage` (JSON) observability
    /// endpoints. Only takes effect for HTTP/SSE transports; ignored (with a
    /// warning) for stdio, which has no HTTP surface to serve them on.
    enable_metrics: bool,
    /// Optional pluggable approval store (library-only, no CLI flag). See
    /// [`ExecutorOptions::approval_store`](crate::module::ExecutorOptions::approval_store).
    /// When set, also registers apcore-mcp's `__apcore_approval_check`
    /// meta-tool so an MCP client can poll a pending approval's status.
    approval_store: Option<Arc<dyn ApprovalStore>>,
    /// Host-supplied governed approval handler. See
    /// [`ExecutorOptions::governed_approval_handler`](crate::module::ExecutorOptions::governed_approval_handler).
    governed_approval_handler: Option<Arc<dyn ApprovalHandler>>,
    /// Optional coordinator confirming a pending approval's audit gate.
    approval_audit_coordinator: Option<Arc<dyn apcore_kit::core::ApprovalAuditCoordinator>>,
}

impl McpServerBuilder {
    /// Create a new builder with sensible defaults.
    pub fn new() -> Self {
        Self {
            name: crate::cli::COMMAND_NAME.to_string(),
            version: crate::VERSION.to_string(),
            transport: "stdio".to_string(),
            host: "127.0.0.1".to_string(),
            port: 8000,
            explorer: false,
            bindings_dir: None,
            bindings_pattern: None,
            timeout_ms: 30_000,
            tags: None,
            prefix: None,
            acl_path: None,
            audit_path: None,
            enable_logging: true,
            log_arguments: true,
            enable_approval: false,
            auth: AuthOptions::default(),
            allow_deprecated_sse: false,
            enable_circuit_breaker: true,
            enable_retry: true,
            enable_metrics: false,
            approval_store: None,
            governed_approval_handler: None,
            approval_audit_coordinator: None,
        }
    }

    /// Set the MCP server name.
    pub fn name(mut self, name: &str) -> Self {
        self.name = name.to_string();
        self
    }

    /// Set the version reported as `serverInfo.version`.
    ///
    /// Defaults to [`crate::VERSION`]. Left unset, apcore-mcp fills the field
    /// from its own crate version, so `initialize` told a client the apcore-mcp
    /// release rather than which CallPact it was talking to.
    pub fn version(mut self, version: &str) -> Self {
        self.version = version.to_string();
        self
    }

    /// Set the transport protocol (`"stdio"`, `"http"`, or `"sse"`).
    pub fn transport(mut self, transport: &str) -> Self {
        self.transport = transport.to_string();
        self
    }

    /// Set the host address for HTTP/SSE transports.
    pub fn host(mut self, host: &str) -> Self {
        self.host = host.to_string();
        self
    }

    /// Set the port for HTTP/SSE transports.
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Enable or disable the built-in tool explorer UI.
    pub fn explorer(mut self, enabled: bool) -> Self {
        self.explorer = enabled;
        self
    }

    /// Set the directory containing `.binding.yaml` module files.
    /// Select binding files by a filename glob instead of the default.
    ///
    /// Normally left unset: `None` reaches apcore-toolkit's loader, which
    /// applies apcore's canonical `bindings.pattern` default itself. Set this
    /// only to honour a configuration that *declares* the key -- see
    /// `CallPactConfig::bindings_pattern`.
    #[must_use]
    pub fn bindings_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.bindings_pattern = Some(pattern.into());
        self
    }

    pub fn bindings_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.bindings_dir = Some(dir.into());
        self
    }

    /// Set the subprocess execution timeout in milliseconds.
    pub fn timeout_ms(mut self, ms: u64) -> Self {
        self.timeout_ms = ms;
        self
    }

    /// Filter exposed tools by tags (all must match).
    pub fn tags(mut self, tags: Vec<String>) -> Self {
        self.tags = Some(tags);
        self
    }

    /// Filter exposed tools by module ID prefix.
    pub fn prefix(mut self, prefix: &str) -> Self {
        self.prefix = Some(prefix.to_string());
        self
    }

    /// Set the JSONL governance audit-log path; `None` disables auditing.
    pub fn audit_path(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.audit_path = Some(path.into());
        self
    }

    /// Set the ACL policy file path for access control on the Executor.
    pub fn acl_path(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.acl_path = Some(path.into());
        self
    }

    /// Enable or disable the governed audit sink's payload-free `ERROR`
    /// tracing record (default: enabled). Per-call execution events still
    /// follow `--log-level`, and the `audit.jsonl` trail is unaffected.
    pub fn enable_logging(mut self, enabled: bool) -> Self {
        self.enable_logging = enabled;
        self
    }

    /// Accepted for compatibility; has no effect. CallPact never logs call
    /// arguments or output, so there is no payload to include or suppress.
    /// See [`ExecutorOptions::log_arguments`](crate::module::ExecutorOptions::log_arguments).
    pub fn log_arguments(mut self, enabled: bool) -> Self {
        self.log_arguments = enabled;
        self
    }

    /// Gate every call to a module annotated `requires_approval` on a human
    /// decision from the connected MCP client (default: disabled). A client
    /// that cannot be prompted is refused; see
    /// [`ApprovalGate`](crate::module::ApprovalGate).
    pub fn enable_approval(mut self, enabled: bool) -> Self {
        self.enable_approval = enabled;
        self
    }

    /// Set the credential required on the HTTP-family transports. Ignored for
    /// stdio. See [`crate::auth`] for the per-transport defaults.
    pub fn auth(mut self, options: AuthOptions) -> Self {
        self.auth = options;
        self
    }

    /// Deprecated no-op, kept so an existing call still compiles.
    ///
    /// It used to be the acknowledgement `--transport sse` required, back when
    /// apcore-mcp delivered one client's responses to another. apcore-mcp 0.18
    /// scopes a session per connection, so SSE needs no acknowledgement and
    /// this setting decides nothing. Passing `true` warns; the value is
    /// otherwise recorded and unused, and the setter will be removed in a later
    /// release.
    pub fn allow_deprecated_sse(mut self, allowed: bool) -> Self {
        if allowed {
            tracing::warn!(
                "allow_deprecated_sse no longer decides anything: the defect it acknowledged \
                 was fixed in apcore-mcp 0.18, and SSE is served (with a deprecation warning) \
                 without it."
            );
        }
        self.allow_deprecated_sse = allowed;
        self
    }

    /// Enable or disable the Step 8 `HealthOnlyCircuitBreaker` admission
    /// guard (default: enabled).
    pub fn enable_circuit_breaker(mut self, enabled: bool) -> Self {
        self.enable_circuit_breaker = enabled;
        self
    }

    /// Accepted for compatibility; has no effect. Automatic re-dispatch is
    /// retired and no retry driver is installed.
    pub fn enable_retry(mut self, enabled: bool) -> Self {
        self.enable_retry = enabled;
        self
    }

    /// Enable the `/metrics` + `/usage` observability endpoints (default:
    /// disabled — this exposes internal call statistics over HTTP, so it's
    /// opt-in rather than on by default).
    pub fn enable_metrics(mut self, enabled: bool) -> Self {
        self.enable_metrics = enabled;
        self
    }

    /// Set a pluggable approval store, switching approvals to the
    /// non-blocking `GovernedStorageBackedApprovalHandler` and registering the
    /// `__apcore_approval_check` meta-tool on stdio and Streamable HTTP. See
    /// [`ExecutorOptions::approval_store`](crate::module::ExecutorOptions::approval_store).
    pub fn approval_store(mut self, store: Arc<dyn ApprovalStore>) -> Self {
        self.approval_store = Some(store);
        self
    }

    /// Install a host-supplied governed approval handler.
    ///
    /// This is the 0.3 approval path: the host owns the review channel and
    /// delivers the opaque resume credential, while Core verifies and consumes
    /// it against the final invocation binding.
    pub fn governed_approval_handler(mut self, handler: Arc<dyn ApprovalHandler>) -> Self {
        self.governed_approval_handler = Some(handler);
        self
    }

    /// Install a host-supplied pending-approval audit coordinator.
    pub fn approval_audit_coordinator(
        mut self,
        coordinator: Arc<dyn apcore_kit::core::ApprovalAuditCoordinator>,
    ) -> Self {
        self.approval_audit_coordinator = Some(coordinator);
        self
    }

    /// Load modules from binding files, register them, and build the MCP server.
    ///
    /// Returns the configured [`APCoreMCP`] instance ready to call `serve()`.
    // ModuleError is the crate-wide domain error; boxing it would diverge from
    // the rest of the apexe/apcore API surface.
    #[allow(clippy::result_large_err)]
    pub fn build(self) -> Result<APCoreMCP, ModuleError> {
        let transport = self.resolve_transport()?;
        let executor = build_executor_with_approval(
            &self.executor_options(),
            self.approval_wiring(transport),
        )?;
        self.build_mcp_server(executor, transport)
    }

    /// Import OpenAPI operations alongside CLI bindings, then build MCP.
    #[allow(clippy::result_large_err)] // Match the crate-wide ModuleError boundary.
    pub async fn build_with_openapi(
        self,
        openapi: &crate::openapi::OpenApiOptions,
    ) -> Result<APCoreMCP, ModuleError> {
        let transport = self.resolve_transport()?;
        let executor = build_openapi_executor_with_approval(
            &self.executor_options(),
            openapi,
            self.approval_wiring(transport),
        )
        .await?;
        self.build_mcp_server(executor, transport)
    }

    fn approval_wiring(&self, transport: &str) -> ApprovalWiring {
        // A host-supplied handler always takes precedence over a store-derived
        // one. The store is still threaded to Kit when present so its status
        // tool and polling state remain available; Kit installs the store-backed
        // handler only when no host handler is configured.
        if self.governed_approval_handler.is_some() {
            return ApprovalWiring::Host;
        }
        if self.surface_approval_store(transport).is_some() {
            ApprovalWiring::Surface
        } else {
            ApprovalWiring::Host
        }
    }

    fn surface_approval_store(&self, transport: &str) -> Option<Arc<dyn ApprovalStore>> {
        match transport {
            "stdio" | "streamable-http" => {
                Self::effective_approval_store(self.enable_approval, &self.approval_store)
            }
            _ => None,
        }
    }

    /// Options shared with the A2A builder for assembling a governed `Executor`.
    fn executor_options(&self) -> ExecutorOptions<'_> {
        ExecutorOptions {
            bindings_dir: self.bindings_dir.as_deref(),
            bindings_pattern: self.bindings_pattern.as_deref(),
            timeout_ms: self.timeout_ms,
            acl_path: self.acl_path.as_deref(),
            // The filter is applied at registration rather than being handed to
            // apcore-mcp, which only applies it to `tools/list`. See
            // [`ModuleFilter`].
            filter: ModuleFilter {
                prefix: self.prefix.clone(),
                tags: self.tags.clone(),
                also: Vec::new(),
                exclude: Vec::new(),
            },
            audit_path: self.audit_path.as_deref(),
            sandbox: None,
            enable_logging: self.enable_logging,
            log_arguments: self.log_arguments,
            enable_approval: self.enable_approval,
            local_approval: false,
            enable_circuit_breaker: self.enable_circuit_breaker,
            enable_retry: self.enable_retry,
            approval_store: self.approval_store.clone(),
            governed_approval_handler: self.governed_approval_handler.clone(),
            approval_audit_coordinator: self.approval_audit_coordinator.clone(),
            network_surface: self.transport != "stdio",
            // MCP reports `[ACLDenied] …` faithfully; nothing to relay.
        }
    }

    /// Map the user-facing transport name to the apcore-mcp transport string.
    ///
    /// `sse` was refused outright while apcore-mcp shared one process-global
    /// channel across every connection: responses went round-robin to whichever
    /// stream was next, so with two clients connected one received the other's
    /// tool output. apcore-mcp 0.18 scopes a session per connection and emits
    /// the `event: endpoint` a spec-compliant client waits for, so the
    /// confidentiality defect that justified refusing is gone — and the refusal
    /// went with it. The `apcore-mcp = "0.18"` requirement is what makes that
    /// safe to assume: a build that could resolve the broken 0.17 would need a
    /// manifest change, not a lockfile drift.
    ///
    /// SSE stays *deprecated* upstream — apcore-mcp still says so at startup —
    /// so it is served with a warning rather than silently, and streamable HTTP
    /// (`--transport http`) remains the recommendation.
    #[allow(clippy::result_large_err)] // ModuleError is the crate-wide domain error
    fn resolve_transport(&self) -> Result<&'static str, ModuleError> {
        match self.transport.as_str() {
            "stdio" => Ok("stdio"),
            "http" => Ok("streamable-http"),
            "sse" => {
                tracing::warn!(
                    "The SSE transport is deprecated upstream; prefer --transport http \
                     (streamable HTTP). The cross-client response delivery defect that made \
                     CallPact refuse this transport was fixed in apcore-mcp 0.18."
                );
                Ok("sse")
            }
            other => Err(ModuleError::new(
                ErrorCode::GeneralInvalidInput,
                format!("Unsupported transport: {other}"),
            )),
        }
    }

    /// Assemble the APCoreMCP server from a configured executor and transport.
    ///
    /// The SDK derives output schemas from the registered modules, redacts
    /// results through apcore and validates structured content after redaction.
    /// Protocol negotiation belongs to the SDK transport; no CallPact override is
    /// needed to enable structured results.
    #[allow(clippy::result_large_err)] // ModuleError is the crate-wide domain error
    fn build_mcp_server(
        self,
        executor: SurfaceExecutor,
        transport: &str,
    ) -> Result<APCoreMCP, ModuleError> {
        if self.explorer && transport == "stdio" {
            tracing::warn!(
                "--explorer has no effect on stdio transport (the Explorer is a browser UI \
                 served over HTTP; there is no HTTP surface on stdio). Use --transport http."
            );
        }
        if self.enable_metrics && transport == "stdio" {
            tracing::warn!(
                "--metrics has no effect on stdio transport (no HTTP surface to serve \
                 /metrics or /usage on)"
            );
        }

        let auth = resolve_auth(&self.transport, &self.host, &self.auth)?;
        Self::refuse_unauthenticated_explorer(
            self.explorer,
            &self.host,
            transport,
            self.auth.allow_unauthenticated_bind,
        )?;
        Self::announce_auth(&auth, &self.host, self.port, &mut std::io::stderr());

        let backend = if transport == "stdio" {
            BackendSource::Executor(executor.executor)
        } else {
            if !auth.require_auth() {
                return Err(ModuleError::new(
                    ErrorCode::GeneralInvalidInput,
                    "MCP network serving requires authentication",
                ));
            }
            BackendSource::BoundEntry(
                executor.bind_remote("callpact.mcp", self.surface_approval_store(transport))?,
            )
        };
        let builder = APCoreMCP::builder()
            .backend(backend)
            .name(&self.name)
            .version(&self.version)
            .transport(transport)
            .host(&self.host)
            .port(self.port)
            // Always on; see the `validate_inputs` note on `McpServerBuilder`.
            .validate_inputs(true)
            .require_auth(auth.require_auth())
            .exempt_paths(exempt_paths())
            .observability(self.enable_metrics && transport != "stdio");

        self.apply_optional_wiring(builder, &auth, transport)
            .build()
            .map_err(|e| {
                ModuleError::new(
                    ErrorCode::GeneralInternalError,
                    format!("Failed to build MCP server: {e}"),
                )
            })
    }

    /// Apply the settings that are only present for some configurations.
    ///
    /// Split out of [`Self::build_mcp_server`] so the unconditional server
    /// identity (backend, name, transport, bind address) reads as one block
    /// and every "only when the operator asked for it" decision reads as
    /// another.
    fn apply_optional_wiring(
        self,
        mut builder: apcore_kit::mcp::APCoreMCPBuilder,
        auth: &ResolvedAuth,
        transport: &str,
    ) -> apcore_kit::mcp::APCoreMCPBuilder {
        let approval_store = self.surface_approval_store(transport);
        if let Some(authenticator) = auth.authenticator() {
            builder = builder.authenticator_arc(authenticator);
        }
        if Self::serves_explorer(self.explorer, transport) {
            builder = builder.include_explorer(true);
        }
        // The filter is already enforced in the registry (see
        // `executor_options`), so nothing excluded reaches apcore-mcp at all.
        // Handing it the same values keeps its own listing path consistent with
        // ours rather than relying on the registry being pre-filtered.
        if let Some(tags) = self.tags {
            builder = builder.tags(tags);
        }
        if let Some(ref prefix) = self.prefix {
            builder = builder.prefix(prefix);
        }
        // APCore Kit installs both the scoped handler and its status tool
        // from the same approval store on the supported transports.
        if let Some(store) = approval_store {
            builder = builder.approval_store(store);
        }
        builder
    }

    /// Refuse `--explorer` on a non-loopback bind unless separately
    /// acknowledged.
    ///
    /// apcore-mcp exempts Explorer browsing (`GET /explorer/tools`,
    /// `GET /explorer/tools/{name}`) from the authenticator regardless of
    /// `--auth` — the exemption is unconditional, so a bearer token or JWT
    /// requirement does nothing to protect it. Those routes disclose every
    /// registered module's id, description and full argument JSON Schema,
    /// which is strictly more than `/metrics` discloses; `exempt_paths`
    /// deliberately withholds `/metrics` for exactly that reason. Mirrors
    /// `resolve_none`'s acknowledgement pattern in `crate::auth` rather than
    /// only warning, because unlike a cleartext-credential warning (where the
    /// standard deployment behind a TLS proxy is indistinguishable from here),
    /// there is no configuration in which this exemption is the operator's
    /// intended outcome.
    #[allow(clippy::result_large_err)] // ModuleError is the crate-wide domain error
    fn refuse_unauthenticated_explorer(
        explorer: bool,
        host: &str,
        transport: &str,
        acknowledged: bool,
    ) -> Result<(), ModuleError> {
        if !Self::serves_explorer(explorer, transport) {
            return Ok(());
        }
        if crate::auth::is_loopback_host(host) || acknowledged {
            return Ok(());
        }
        Err(ModuleError::new(
            ErrorCode::GeneralInvalidInput,
            format!(
                "Refusing to start: `--explorer` on the non-loopback bind '{host}' serves the \
                 full tool inventory (GET /explorer/tools and /explorer/tools/{{name}}, \
                 including every argument's JSON Schema) over unauthenticated GET — apcore-mcp \
                 exempts Explorer browsing from the authenticator regardless of `--auth`. Bind \
                 to 127.0.0.1, drop `--explorer`, or pass `--allow-unauthenticated-bind` to \
                 state that you mean it."
            ),
        ))
    }

    /// Whether `--explorer` actually mounts anything on this transport.
    ///
    /// Gated for the same reason `--metrics` is: the Explorer is a browser UI
    /// served over HTTP, so asking for it on stdio produced routes nothing
    /// could reach — the flag was accepted and did nothing, with no
    /// diagnostic. `build_mcp_server` emits the warning; this is what makes
    /// the flag's *effect* match what that warning says.
    ///
    /// A named predicate rather than an inline condition because the outcome is
    /// unobservable from outside on stdio — there is no HTTP surface to probe —
    /// so a test has to reach the decision itself.
    fn serves_explorer(requested: bool, transport: &str) -> bool {
        requested && transport != "stdio"
    }

    /// Tell the operator what credential the server expects.
    ///
    /// The *fact* that a credential is required is an event, so it goes through
    /// `tracing`. The value of a generated token does not: it is written
    /// straight to `notice_sink` — in production, stderr. A token supplied by
    /// the operator is never echoed back at all.
    ///
    /// The direct write is deliberate, for two reasons.
    ///
    /// It has to be unconditional. `resolve_auth` installs the token whatever
    /// the log level is, so at `--log-level warn` a `tracing::info!` would be
    /// dropped while the server still demanded the credential — and no CallPact
    /// command can recover the value afterwards, since `--show-config` omits
    /// credentials by construction. That is a server nothing can ever call.
    ///
    /// It also has to stay off the log pipeline. `tracing` goes wherever the
    /// operator pointed it — a file, journald, an aggregator — so routing the
    /// credential that guards a remote-execution surface through it persists
    /// the secret and often ships it off-host. That is the same concern
    /// `--no-log-arguments` exists for one layer down.
    fn announce_auth(auth: &ResolvedAuth, host: &str, port: u16, notice_sink: &mut dyn Write) {
        match auth {
            ResolvedAuth::Disabled => {}
            ResolvedAuth::Token {
                token, generated, ..
            } => {
                if *generated {
                    tracing::info!("Bearer token authentication enabled (token generated)");
                    // Best-effort: a server that cannot reach stderr should
                    // still start, and there is no better channel left to
                    // report the failure on.
                    let _ = writeln!(
                        notice_sink,
                        "{}",
                        Self::generated_token_notice(token, host, port)
                    );
                } else {
                    tracing::info!("Bearer token authentication enabled (token supplied)");
                    Self::announce_cleartext(host, notice_sink);
                }
            }
            ResolvedAuth::Jwt { .. } => {
                tracing::info!("JWT authentication enabled");
                Self::announce_cleartext(host, notice_sink);
            }
        }
    }

    /// The cleartext warning for a bind that carries a credential over plain
    /// HTTP, or `None` on loopback where the traffic reaches no interface.
    fn cleartext_caveat(host: &str) -> Option<String> {
        if crate::auth::is_loopback_host(host) {
            return None;
        }
        Some(
            "\nWARNING: this is a non-loopback bind serving plain HTTP, so the credential it \
             requires travels in cleartext and anything on the path can replay it. Put CallPact \
             behind a TLS-terminating reverse proxy before using it across a network."
                .to_string(),
        )
    }

    /// Write the cleartext caveat on its own, for the arms that build no notice.
    ///
    /// A supplied `--auth-token` and `--auth jwt` are in exactly the same
    /// hazard as a generated token — `resolve_auth` calls it "the one failure
    /// that silently undoes the whole of the auth default" — but neither has a
    /// value to print, so neither reached `notice_sink` and the only warning
    /// left for them was the `tracing::warn!`. That is the channel this notice
    /// exists to route around: at `--log-level error` it is dropped, and the
    /// manual promises both.
    fn announce_cleartext(host: &str, notice_sink: &mut dyn Write) {
        if let Some(caveat) = Self::cleartext_caveat(host) {
            let _ = writeln!(notice_sink, "{}", caveat.trim_start());
        }
    }

    /// The startup notice for a generated bearer token.
    ///
    /// On a non-loopback bind the notice carries the cleartext caveat itself,
    /// rather than leaving it to the `tracing::warn!` that `resolve_auth`
    /// emits. This notice is the line an operator copies, and it is on stderr
    /// precisely because `tracing` can be redirected or dropped by log level —
    /// at `--log-level error` the operator would read "connect to http://..."
    /// with the warning nowhere in sight.
    fn generated_token_notice(token: &str, host: &str, port: u16) -> String {
        let caveat = Self::cleartext_caveat(host).unwrap_or_default();
        format!(
            "Bearer token authentication enabled. Connect to http://{host}:{port} with header:\n\
             \x20   Authorization: Bearer {token}\n\
             Pass --auth-token or set CALLPACT_AUTH_TOKEN to pin your own value.{caveat}"
        )
    }

    /// Whether `approval_store` should actually be threaded into
    /// `APCoreMCP` — kept in sync with `build_executor`'s own
    /// `opts.enable_approval` gate so the MCP-side and Executor-side
    /// approval wiring can never disagree about whether approval is on.
    fn effective_approval_store(
        enable_approval: bool,
        approval_store: &Option<Arc<dyn ApprovalStore>>,
    ) -> Option<Arc<dyn ApprovalStore>> {
        if enable_approval {
            approval_store.clone()
        } else {
            None
        }
    }
}

impl McpServerBuilder {
    /// Export registered tools as OpenAI-compatible function calling definitions.
    ///
    /// Loads modules, registers them, and converts to OpenAI format without
    /// starting a server.
    #[allow(clippy::result_large_err)] // ModuleError is the crate-wide domain error
    pub fn export_openai_tools(self) -> Result<Vec<Value>, ModuleError> {
        let executor = build_executor(&self.executor_options())?;

        let openai_config = apcore_kit::mcp::OpenAIToolsConfig {
            embed_annotations: true,
            strict: false,
            tags: self.tags.clone(),
            prefix: self.prefix.clone(),
        };

        apcore_kit::mcp::to_openai_tools(BackendSource::Executor(executor), openai_config).map_err(
            |e| {
                ModuleError::new(
                    ErrorCode::GeneralInternalError,
                    format!("Failed to export OpenAI tools: {e}"),
                )
            },
        )
    }
}

impl Default for McpServerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::YamlOutput;
    use apcore_kit::toolkit::ScannedModule;
    use serde_json::json;
    use tempfile::TempDir;

    /// Minimal ACL + audit destination for exercising a network build.
    ///
    /// APCore Kit 0.3 refuses a network executor without a non-permissive
    /// authorizer and a fail-closed sink, so builder-level tests that are about
    /// something else still need both.
    fn network_fixture() -> (TempDir, std::path::PathBuf, std::path::PathBuf) {
        let dir = TempDir::new().unwrap();
        let acl = dir.path().join("acl.yaml");
        std::fs::write(
            &acl,
            "rules:\n- callers: ['*']\n  targets: ['*']\n  effect: allow\ndefault_effect: deny\n",
        )
        .unwrap();
        let audit = dir.path().join("audit.jsonl");
        (dir, acl, audit)
    }

    #[test]
    fn test_mcp_server_builder_defaults() {
        let builder = McpServerBuilder::new();
        assert_eq!(builder.name, "callpact");
        assert_eq!(builder.transport, "stdio");
        assert_eq!(builder.host, "127.0.0.1");
        assert_eq!(builder.port, 8000);
        assert!(!builder.explorer);
        assert!(builder.bindings_dir.is_none());
        assert_eq!(builder.timeout_ms, 30_000);
    }

    #[test]
    fn test_mcp_server_builder_reports_apexe_version_by_default() {
        // #35 item 4: `serverInfo.version` used to report apcore-mcp's crate
        // version (0.17.2), so an MCP client had no way to learn which CallPact it
        // was talking to.
        let builder = McpServerBuilder::new();
        assert_eq!(builder.version, crate::VERSION);
        assert_eq!(builder.version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn test_mcp_server_builder_version_override() {
        let builder = McpServerBuilder::new().version("9.9.9");
        assert_eq!(builder.version, "9.9.9");
    }

    #[test]
    fn test_mcp_server_builder_chain() {
        let builder = McpServerBuilder::new()
            .name("my-server")
            .transport("http")
            .host("0.0.0.0")
            .port(9090)
            .explorer(true)
            .bindings_dir("/tmp/modules")
            .timeout_ms(60_000);

        assert_eq!(builder.name, "my-server");
        assert_eq!(builder.transport, "http");
        assert_eq!(builder.host, "0.0.0.0");
        assert_eq!(builder.port, 9090);
        assert!(builder.explorer);
        assert_eq!(
            builder.bindings_dir,
            Some(std::path::PathBuf::from("/tmp/modules"))
        );
        assert_eq!(builder.timeout_ms, 60_000);
    }

    #[test]
    fn test_mcp_server_builder_invalid_transport() {
        let result = McpServerBuilder::new().transport("invalid").build();
        assert!(result.is_err());
        let err = result.err().expect("expected Err variant");
        assert_eq!(err.code, ErrorCode::GeneralInvalidInput);
        assert!(
            err.message.contains("Unsupported transport"),
            "error should mention unsupported transport: {}",
            err.message
        );
    }

    #[test]
    fn test_mcp_server_builder_no_bindings_dir() {
        let result = McpServerBuilder::new().build();
        assert!(result.is_ok(), "build without bindings_dir should succeed");
    }

    #[test]
    fn test_mcp_server_builder_with_modules() {
        let dir = TempDir::new().unwrap();

        let modules = vec![ScannedModule::new(
            "echo.hello".to_string(),
            "Echo hello".to_string(),
            json!({"type": "object", "properties": {"message": {"type": "string"}}}),
            json!({"type": "object"}),
            vec!["cli".to_string()],
            "exec:///bin/echo hello".to_string(),
        )];

        let output = YamlOutput::without_verification();
        output.write(&modules, dir.path(), false).unwrap();

        let result = McpServerBuilder::new().bindings_dir(dir.path()).build();
        assert!(
            result.is_ok(),
            "build with valid modules should succeed: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_mcp_server_builder_nonexistent_bindings_dir() {
        let result = McpServerBuilder::new()
            .bindings_dir("/nonexistent/path/xyz_12345")
            .build();
        // Should succeed with zero tools (warns but does not error)
        assert!(
            result.is_ok(),
            "nonexistent dir should warn but succeed: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_mcp_server_builder_default_impl() {
        let builder = McpServerBuilder::default();
        assert_eq!(builder.name, "callpact");
        assert_eq!(builder.transport, "stdio");
    }

    #[test]
    fn test_mcp_server_builder_tags_filter() {
        let builder = McpServerBuilder::new().tags(vec!["readonly".to_string()]);
        assert_eq!(builder.tags, Some(vec!["readonly".to_string()]));
    }

    #[test]
    fn test_mcp_server_builder_prefix_filter() {
        let builder = McpServerBuilder::new().prefix("cli.git");
        assert_eq!(builder.prefix, Some("cli.git".to_string()));
    }

    #[test]
    fn test_mcp_server_builder_logging_default_enabled() {
        let builder = McpServerBuilder::new();
        assert!(builder.enable_logging);
    }

    #[test]
    fn test_mcp_server_builder_approval_default_disabled() {
        let builder = McpServerBuilder::new();
        assert!(!builder.enable_approval);
    }

    #[test]
    fn test_mcp_server_builder_metrics_default_disabled() {
        let builder = McpServerBuilder::new();
        assert!(!builder.enable_metrics);
    }

    #[test]
    fn test_mcp_server_builder_metrics_ignored_on_stdio() {
        // Should still build successfully; observability is silently
        // skipped for stdio (with a warning), not an error.
        let result = McpServerBuilder::new().enable_metrics(true).build();
        assert!(result.is_ok());
    }

    #[test]
    fn test_mcp_server_builder_with_logging_and_approval() {
        let result = McpServerBuilder::new()
            .enable_logging(true)
            .enable_approval(true)
            .build();
        assert!(result.is_ok());
    }

    #[test]
    fn test_effective_approval_store_requires_enable_approval() {
        // Regression for the WARNING finding: approval_store used to be
        // threaded into APCoreMCP unconditionally, while build_executor only
        // wires an ApprovalHandler into the Executor when enable_approval is
        // true. That asymmetry would advertise the __apcore_approval_check
        // meta-tool to MCP clients while the Executor never actually gates
        // any call on approval -- nothing would ever create a pending
        // approval for the meta-tool to check.
        use apcore_kit::mcp::InMemoryApprovalStore;
        let store: Arc<dyn ApprovalStore> = Arc::new(InMemoryApprovalStore::new());

        assert!(
            McpServerBuilder::effective_approval_store(false, &Some(store.clone())).is_none(),
            "approval_store must be dropped when enable_approval is false"
        );
        assert!(
            McpServerBuilder::effective_approval_store(true, &Some(store.clone())).is_some(),
            "approval_store must be kept when enable_approval is true"
        );
        assert!(McpServerBuilder::effective_approval_store(true, &None).is_none());
    }

    #[test]
    fn test_mcp_server_builder_approval_store_without_enable_approval_still_builds() {
        use apcore_kit::mcp::InMemoryApprovalStore;
        let store: Arc<dyn ApprovalStore> = Arc::new(InMemoryApprovalStore::new());
        // enable_approval left at its default (false) — the store must be
        // silently ignored rather than producing an inconsistent server.
        let result = McpServerBuilder::new().approval_store(store).build();
        assert!(result.is_ok());
    }

    #[test]
    fn test_mcp_server_installs_one_scoped_approval_handler_for_an_approval_acl() {
        use apcore_kit::mcp::InMemoryApprovalStore;

        let dir = tempfile::tempdir().unwrap();
        let acl = dir.path().join("acl.yaml");
        std::fs::write(
            &acl,
            "rules:\n- callers: ['*']\n  targets: ['*']\n  effect: allow\n  approval: required\ndefault_effect: deny\n",
        )
        .unwrap();
        for transport in ["stdio", "http"] {
            let server = McpServerBuilder::new()
                .transport(transport)
                .acl_path(acl.clone())
                .audit_path(dir.path().join("audit.jsonl"))
                .enable_approval(true)
                .approval_store(Arc::new(InMemoryApprovalStore::new()))
                .build()
                .unwrap_or_else(|error| {
                    panic!("scoped approvals should start on {transport}: {error}")
                });
            let executor = server.executor();
            let governance = executor.governed_config().unwrap();
            assert!(governance.approval_handler.is_some());
            assert!(executor.governance_state().builtin_approval_gate_wired);
        }
    }

    #[test]
    fn test_mcp_server_builder_serves_sse_without_an_acknowledgement() {
        // CallPact refused SSE outright while apcore-mcp delivered one client's
        // responses to another (#27). apcore-mcp 0.18 scopes a session per
        // connection, so the refusal — and the flag that opted out of it — no
        // longer have a defect to guard.
        let (_dir, acl, audit) = network_fixture();
        let result = McpServerBuilder::new()
            .transport("sse")
            .acl_path(acl)
            .audit_path(audit)
            .build();
        assert!(
            result.is_ok(),
            "sse must build without an acknowledgement: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_mcp_server_builder_still_accepts_the_retired_sse_acknowledgement() {
        // The setter shipped, so an existing call must keep compiling and
        // building; it simply decides nothing now.
        let (_dir, acl, audit) = network_fixture();
        let result = McpServerBuilder::new()
            .transport("sse")
            .allow_deprecated_sse(true)
            .acl_path(acl)
            .audit_path(audit)
            .build();
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[test]
    fn test_mcp_server_builder_still_rejects_an_unknown_transport() {
        // Relaxing sse must not turn `resolve_transport` into a passthrough.
        let err = McpServerBuilder::new()
            .transport("carrier-pigeon")
            .build()
            .err()
            .expect("an unknown transport must still be refused");
        assert_eq!(err.code, ErrorCode::GeneralInvalidInput);
        assert!(err.message.contains("Unsupported transport"));
    }

    #[test]
    fn test_mcp_server_builder_refuses_unauthenticated_public_bind() {
        // Regression for #31: an unauthenticated non-loopback bind exposes
        // every wrapped binary on the host.
        use crate::auth::{AuthMode, AuthOptions};
        let result = McpServerBuilder::new()
            .transport("http")
            .host("0.0.0.0")
            .auth(AuthOptions {
                mode: Some(AuthMode::None),
                ..AuthOptions::default()
            })
            .build();
        assert!(
            result.is_err(),
            "--auth none on a public bind must refuse to start"
        );
    }

    #[test]
    fn test_mcp_server_builder_refuses_unauthenticated_explorer_on_public_bind() {
        // apcore-mcp exempts Explorer browsing (GET /explorer/...) from the
        // authenticator regardless of --auth, so --explorer on a non-loopback
        // bind discloses the full tool inventory to any unauthenticated
        // caller even when --auth token is on (the default).
        let result = McpServerBuilder::new()
            .transport("http")
            .host("0.0.0.0")
            .explorer(true)
            .build();
        assert!(
            result.is_err(),
            "--explorer on a public bind must refuse to start unless \
             --allow-unauthenticated-bind was passed"
        );
    }

    #[test]
    fn test_mcp_server_builder_refuses_unauthenticated_explorer_even_when_acknowledged() {
        use crate::auth::{AuthMode, AuthOptions};
        let (_dir, acl, audit) = network_fixture();
        let result = McpServerBuilder::new()
            .transport("http")
            .host("0.0.0.0")
            .explorer(true)
            .acl_path(acl)
            .audit_path(audit)
            .auth(AuthOptions {
                mode: Some(AuthMode::None),
                allow_unauthenticated_bind: true,
                ..AuthOptions::default()
            })
            .build();
        let err = result.err().expect("network auth none must be refused");
        assert!(err.message.contains("requires caller authentication"));
    }

    #[test]
    fn test_mcp_server_builder_allows_explorer_on_loopback_without_acknowledgement() {
        let (_dir, acl, audit) = network_fixture();
        let result = McpServerBuilder::new()
            .transport("http")
            .explorer(true)
            .acl_path(acl)
            .audit_path(audit)
            .build();
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[test]
    fn test_mcp_server_builder_stdio_needs_no_auth() {
        // stdio's boundary is the parent/child process relationship; requiring
        // a token there would break every desktop MCP client config.
        let result = McpServerBuilder::new().transport("stdio").build();
        assert!(result.is_ok());
    }

    #[test]
    fn test_exempt_paths_covers_health_but_not_metrics() {
        let paths = exempt_paths();
        assert!(paths.contains("/health"));
        assert!(
            !paths.contains("/metrics"),
            "/metrics exposes module_id labels and call volumes"
        );
    }

    #[test]
    fn test_mcp_server_builder_log_arguments_default_enabled() {
        assert!(McpServerBuilder::new().log_arguments);
    }

    #[test]
    fn test_export_openai_tools_empty() {
        let result = McpServerBuilder::new().export_openai_tools();
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty());
    }

    #[test]
    fn test_export_openai_tools_with_modules() {
        let dir = TempDir::new().unwrap();
        let modules = vec![ScannedModule::new(
            "echo.test".to_string(),
            "Test tool".to_string(),
            json!({"type": "object", "properties": {"msg": {"type": "string"}}}),
            json!({"type": "object"}),
            vec!["cli".to_string()],
            "exec:///bin/echo test".to_string(),
        )];

        let output = YamlOutput::without_verification();
        output.write(&modules, dir.path(), false).unwrap();

        let result = McpServerBuilder::new()
            .bindings_dir(dir.path())
            .export_openai_tools();
        assert!(result.is_ok());
        let tools = result.unwrap();
        assert!(!tools.is_empty());
        // OpenAI format has "type": "function" and "function" key
        assert_eq!(tools[0]["type"], "function");
        assert!(tools[0]["function"]["name"].is_string());
    }

    #[test]
    fn test_generated_token_notice_carries_the_token_and_endpoint() {
        let notice = McpServerBuilder::generated_token_notice("deadbeef", "127.0.0.1", 9000);
        assert!(
            notice.contains("Authorization: Bearer deadbeef"),
            "{notice}"
        );
        assert!(notice.contains("http://127.0.0.1:9000"), "{notice}");
        assert!(notice.contains("--auth-token"), "{notice}");
        assert!(notice.contains("CALLPACT_AUTH_TOKEN"), "{notice}");
    }

    fn announce(auth: &ResolvedAuth) -> String {
        let mut sink: Vec<u8> = Vec::new();
        McpServerBuilder::announce_auth(auth, "127.0.0.1", 8000, &mut sink);
        String::from_utf8(sink).expect("the notice is UTF-8")
    }

    #[test]
    fn test_announce_auth_writes_a_generated_token_to_the_notice_sink() {
        // The token must not depend on `tracing`: `resolve_auth` installs it
        // whatever the log level is, so an `info!` dropped at `--log-level
        // warn` leaves a server whose credential nothing can recover.
        let auth = resolve_auth("http", "127.0.0.1", &AuthOptions::default()).unwrap();
        let ResolvedAuth::Token {
            ref token,
            generated,
            ..
        } = auth
        else {
            panic!("http on loopback defaults to a generated token");
        };
        assert!(generated);
        let expected = token.clone();
        assert!(announce(&auth).contains(&expected));
    }

    #[test]
    fn test_announce_auth_never_echoes_a_supplied_token() {
        let opts = AuthOptions {
            token: Some("operator-secret".to_string()),
            ..AuthOptions::default()
        };
        let auth = resolve_auth("http", "127.0.0.1", &opts).unwrap();
        let notice = announce(&auth);
        assert!(!notice.contains("operator-secret"), "{notice}");
        assert!(notice.is_empty(), "{notice}");
    }

    #[test]
    fn test_announce_auth_writes_nothing_when_auth_is_disabled() {
        let auth = resolve_auth("stdio", "127.0.0.1", &AuthOptions::default()).unwrap();
        assert!(announce(&auth).is_empty());
    }

    #[test]
    fn test_explorer_is_mounted_only_where_it_can_be_reached() {
        // stdio has no HTTP surface, so the effect is unobservable from
        // outside — the integration test can only see the warning. This pins
        // the other half: that the flag stops wiring anything.
        assert!(!McpServerBuilder::serves_explorer(true, "stdio"));
        assert!(McpServerBuilder::serves_explorer(true, "streamable-http"));
        assert!(McpServerBuilder::serves_explorer(true, "sse"));
        assert!(
            !McpServerBuilder::serves_explorer(false, "streamable-http"),
            "the flag still has to be asked for"
        );
    }

    #[test]
    fn test_generated_token_notice_warns_that_a_public_bind_is_cleartext() {
        // `resolve_auth` warns through `tracing`, which the operator can
        // redirect or filter out by level. This notice is the line they
        // copy — at `--log-level error` it would otherwise read "connect to
        // http://..." with nothing saying the token crosses the wire in the
        // clear, which is exactly the gap that makes the auth default moot.
        let notice = McpServerBuilder::generated_token_notice("deadbeef", "0.0.0.0", 9000);
        assert!(notice.contains("cleartext"), "{notice}");
        assert!(notice.contains("reverse proxy"), "{notice}");
    }

    #[test]
    fn test_a_supplied_token_on_a_public_bind_still_warns_about_cleartext() {
        // The hazard is the transport, not who minted the credential. This arm
        // builds no notice — there is no value to print — so before this the
        // only warning was the `tracing::warn!` in resolve_auth, which is the
        // channel the stderr notice exists to route around: at `--log-level
        // error` the operator saw nothing at all.
        let opts = AuthOptions {
            token: Some("operator-secret".to_string()),
            ..AuthOptions::default()
        };
        let auth = resolve_auth("http", "0.0.0.0", &opts).unwrap();
        let mut sink: Vec<u8> = Vec::new();
        McpServerBuilder::announce_auth(&auth, "0.0.0.0", 9000, &mut sink);
        let notice = String::from_utf8(sink).unwrap();

        assert!(notice.contains("cleartext"), "{notice}");
        assert!(
            !notice.contains("operator-secret"),
            "a supplied token is still never echoed: {notice}"
        );
    }

    #[test]
    fn test_jwt_on_a_public_bind_still_warns_about_cleartext() {
        let opts = AuthOptions {
            mode: Some(crate::auth::AuthMode::Jwt),
            jwt_secret: Some("s3cret".to_string()),
            ..AuthOptions::default()
        };
        let auth = resolve_auth("http", "0.0.0.0", &opts).unwrap();
        let mut sink: Vec<u8> = Vec::new();
        McpServerBuilder::announce_auth(&auth, "0.0.0.0", 9000, &mut sink);
        let notice = String::from_utf8(sink).unwrap();

        assert!(notice.contains("cleartext"), "{notice}");
        assert!(
            !notice.contains("s3cret"),
            "the secret is never echoed: {notice}"
        );
    }

    #[test]
    fn test_a_supplied_token_on_loopback_stays_silent() {
        let opts = AuthOptions {
            token: Some("operator-secret".to_string()),
            ..AuthOptions::default()
        };
        let auth = resolve_auth("http", "127.0.0.1", &opts).unwrap();
        let mut sink: Vec<u8> = Vec::new();
        McpServerBuilder::announce_auth(&auth, "127.0.0.1", 9000, &mut sink);
        assert!(String::from_utf8(sink).unwrap().is_empty());
    }

    #[test]
    fn test_generated_token_notice_stays_quiet_on_loopback() {
        // A local dev server is the case the generated token exists to make
        // painless; its traffic reaches no network interface.
        let notice = McpServerBuilder::generated_token_notice("deadbeef", "127.0.0.1", 9000);
        assert!(!notice.contains("cleartext"), "{notice}");
        assert!(
            notice.contains("Authorization: Bearer deadbeef"),
            "{notice}"
        );
    }

    #[test]
    fn test_mcp_http_refuses_to_start_without_acl_or_audit_sink() {
        let (_dir, acl, audit) = network_fixture();

        let no_acl = McpServerBuilder::new()
            .transport("http")
            .audit_path(audit)
            .auth(AuthOptions {
                token: Some("network-test-token".into()),
                ..AuthOptions::default()
            })
            .build()
            .err()
            .expect("network MCP without an ACL must refuse to start");
        assert_eq!(no_acl.code, ErrorCode::GeneralInvalidInput);
        assert!(
            no_acl.message.contains("without an ACL"),
            "{}",
            no_acl.message
        );

        let no_audit = McpServerBuilder::new()
            .transport("http")
            .acl_path(acl)
            .auth(AuthOptions {
                token: Some("network-test-token".into()),
                ..AuthOptions::default()
            })
            .build()
            .err()
            .expect("network MCP without an audit sink must refuse to start");
        assert_eq!(no_audit.code, ErrorCode::GeneralInvalidInput);
        assert!(
            no_audit.message.contains("without an audit sink"),
            "{}",
            no_audit.message
        );
    }

    #[test]
    fn test_host_approval_handler_takes_precedence_over_approval_store_wiring() {
        use apcore_kit::core::InMemoryApprovalHandler;
        use apcore_kit::mcp::InMemoryApprovalStore;

        let host: Arc<dyn ApprovalHandler> = Arc::new(InMemoryApprovalHandler::new("approved"));
        let store: Arc<dyn ApprovalStore> = Arc::new(InMemoryApprovalStore::new());
        let builder = McpServerBuilder::new()
            .enable_approval(true)
            .approval_store(store)
            .governed_approval_handler(host);
        assert!(
            matches!(
                builder.approval_wiring("streamable-http"),
                ApprovalWiring::Host
            ),
            "host handler must own the approval decision"
        );
        assert!(
            builder.surface_approval_store("streamable-http").is_some(),
            "the store must remain available for status polling"
        );
    }
}
