use std::sync::Arc;

use apcore_kit::a2a::{APCoreA2AConfig, BackendSource};
use apcore_kit::core::entry::BoundEntry;
use apcore_kit::core::{ApprovalHandler, ErrorCode, Executor, ModuleError};
use apcore_kit::mcp::ApprovalStore;

use crate::auth::ResolvedAuth;
use crate::module::registry::{
    build_executor_with_approval, build_openapi_executor_with_approval, ApprovalWiring,
};
use crate::module::{build_executor, ExecutorOptions};

/// Builder for serving CLI modules and imported OpenAPI operations through A2A.
///
/// Shares [`build_executor`](crate::module::build_executor) with
/// [`crate::mcp::McpServerBuilder`], so the governed stack (ACL authorizer,
/// governed audit sink, approval handler and Step 8 admission guard) applies
/// identically whether a module is served over MCP or A2A.
/// [`Self::prepare_with_openapi`] also registers HTTP operations in that executor.
pub struct A2aServerBuilder {
    auth_options: Option<crate::auth::AuthOptions>,
    name: String,
    url: String,
    explorer: bool,
    bindings_dir: Option<std::path::PathBuf>,
    bindings_pattern: Option<String>,
    timeout_ms: u64,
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
    /// Enable the Step 8 `HealthOnlyCircuitBreaker` admission guard
    /// (short-circuit a hanging/broken tool).
    enable_circuit_breaker: bool,
    /// Accepted for compatibility; has no effect. Automatic re-dispatch is
    /// retired and no retry driver is installed.
    enable_retry: bool,
    /// Optional pluggable approval store (library-only, no CLI flag). See
    /// [`ExecutorOptions::approval_store`](crate::module::ExecutorOptions::approval_store).
    /// apcore-a2a has no meta-tool equivalent to MCP's
    /// `__apcore_approval_check`; setting this only affects how the shared
    /// `Executor` handles a `requires_approval` call (non-blocking vs. the
    /// default synchronous elicitation).
    approval_store: Option<Arc<dyn ApprovalStore>>,
    /// Host-supplied governed approval handler.
    governed_approval_handler: Option<Arc<dyn ApprovalHandler>>,
    /// Optional coordinator confirming a pending approval's audit gate.
    approval_audit_coordinator: Option<Arc<dyn apcore_kit::core::ApprovalAuditCoordinator>>,
    /// Per-task execution timeout in seconds (A2A tasks run async).
    execution_timeout: u64,
    /// Allowed CORS origins. Empty = no CORS layer.
    cors_origins: Vec<String>,
    /// Restrict the served skills to a subset of the scanned modules.
    ///
    /// Enforced at registration, exactly as on the MCP side: an excluded
    /// module does not exist on the server, so it is absent from the agent
    /// card *and* uncallable. See [`ModuleFilter`](crate::module::ModuleFilter).
    filter: crate::module::ModuleFilter,
    /// Acknowledge a non-loopback bind only when authentication is disabled.
    allow_unauthenticated_bind: bool,
}

/// The address `apcore_kit::a2a::async_serve` will actually listen on.
#[derive(Debug, PartialEq, Eq)]
struct BindAddress {
    host: String,
    port: u16,
}

/// The default `--url`, and the only value that needs no acknowledgement.
const DEFAULT_A2A_URL: &str = "http://127.0.0.1:8000";

/// Reject a `--url` value, saying what is wrong and what to give instead.
#[allow(clippy::result_large_err)] // ModuleError is the crate-wide domain error
fn refuse_bind_url(url: &str, detail: &str) -> ModuleError {
    ModuleError::new(
        ErrorCode::GeneralInvalidInput,
        format!(
            "Refusing to start: --url '{url}' {detail} Give a full \
             `http://<host>:<port>` with no path, for example `{DEFAULT_A2A_URL}`."
        ),
    )
}

/// Strip the scheme, refusing anything that is not a bare `http://` authority.
///
/// The A2A server derives its listen address by splitting this value on `://`
/// and passing everything after it verbatim to the socket bind, which is why a
/// missing scheme and a trailing path are both fatal rather than cosmetic.
#[allow(clippy::result_large_err)] // ModuleError is the crate-wide domain error
fn http_authority(url: &str) -> Result<&str, ModuleError> {
    let Some((scheme, authority)) = url.split_once("://") else {
        return Err(refuse_bind_url(
            url,
            "has no scheme, and the A2A server derives its listen address by \
             splitting on '://' — with no scheme it falls back to 0.0.0.0:8000 and \
             serves every wrapped binary on every interface, unauthenticated.",
        ));
    };
    if scheme != "http" {
        return Err(refuse_bind_url(
            url,
            &format!(
                "uses the '{scheme}' scheme, but the A2A server both serves plain HTTP \
                 and derives its listen address from this value, so '{scheme}' describes \
                 neither the listener nor a reachable endpoint."
            ),
        ));
    }
    if authority.contains(['/', '?', '#']) {
        return Err(refuse_bind_url(
            url,
            "carries a path, query or fragment. Everything after '://' is passed \
             verbatim to the socket bind, so it would fail to start.",
        ));
    }
    Ok(authority)
}

/// Split a validated authority into the address the server binds.
#[allow(clippy::result_large_err)] // ModuleError is the crate-wide domain error
fn bind_address(url: &str, authority: &str) -> Result<BindAddress, ModuleError> {
    let (host, port) = split_host_port(authority).ok_or_else(|| {
        refuse_bind_url(
            url,
            "names no port. The whole authority is passed verbatim to the socket \
             bind, which needs an explicit `host:port`.",
        )
    })?;
    if host.is_empty() {
        return Err(refuse_bind_url(url, "names no host."));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| refuse_bind_url(url, &format!("has '{port}' where a port number belongs.")))?;
    if port == 0 {
        return Err(refuse_bind_url(
            url,
            "asks for port 0, which binds an arbitrary port the agent card \
             would then misreport.",
        ));
    }
    Ok(BindAddress {
        host: host.to_string(),
        port,
    })
}

/// Parse `--url` into the address apcore-a2a will bind, refusing anything whose
/// listener would not be the one the operator described.
///
/// apcore-a2a derives its socket as `url.split("://").nth(1)` with a fallback of
/// `"0.0.0.0:8000"`, and hands the result straight to `TcpListener::bind`. Three
/// consequences, all silent:
///
/// * A scheme-less value takes the fallback. `callpact a2a --url 127.0.0.1:18999`
///   listens on **every interface, on port 8000**, and serves the full agent
///   card to any host. An operator typing a loopback address got the exact
///   opposite of what they asked for.
/// * A trailing path or slash is passed through to `bind`, which fails with an
///   address-parse error that names neither the URL nor the slash.
/// * A missing port does the same.
///
/// None of that can be fixed downstream, so it is refused here. The `https`
/// case is refused for the same reason rather than a different one: apcore-a2a
/// serves plain HTTP and derives the bind address from this same field, so a
/// TLS URL describes neither the listener nor a reachable endpoint.
#[allow(clippy::result_large_err)] // ModuleError is the crate-wide domain error
fn parse_bind_url(url: &str) -> Result<BindAddress, ModuleError> {
    bind_address(url, http_authority(url)?)
}

/// Split an authority into host and port, keeping a bracketed IPv6 literal
/// whole. Returns `None` when no port is present.
fn split_host_port(authority: &str) -> Option<(&str, &str)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        return after.strip_prefix(':').map(|port| (host, port));
    }
    let (host, port) = authority.rsplit_once(':')?;
    // An unbracketed IPv6 literal has several colons; `rsplit_once` would take
    // the last hextet for a port. Refuse rather than guess.
    if host.contains(':') {
        return None;
    }
    Some((host, port))
}

impl A2aServerBuilder {
    /// Create a new builder with sensible defaults.
    pub fn new() -> Self {
        Self {
            auth_options: None,
            name: crate::cli::COMMAND_NAME.to_string(),
            url: DEFAULT_A2A_URL.to_string(),
            explorer: false,
            bindings_dir: None,
            bindings_pattern: None,
            timeout_ms: 30_000,
            acl_path: None,
            filter: crate::module::ModuleFilter::default(),
            audit_path: None,
            enable_logging: true,
            log_arguments: true,
            enable_approval: false,
            enable_circuit_breaker: true,
            enable_retry: true,
            approval_store: None,
            governed_approval_handler: None,
            approval_audit_coordinator: None,
            execution_timeout: 300,
            cors_origins: vec![],
            allow_unauthenticated_bind: false,
        }
    }

    /// Configure token, JWT or explicitly unauthenticated A2A transport.
    pub fn auth(mut self, options: crate::auth::AuthOptions) -> Self {
        self.allow_unauthenticated_bind = options.allow_unauthenticated_bind;
        self.auth_options = Some(options);
        self
    }

    #[allow(clippy::result_large_err)] // Preserve the shared ModuleError boundary.
    pub fn transport_auth(
        &self,
    ) -> Result<Option<Arc<dyn apcore_kit::a2a::Authenticator>>, ModuleError> {
        let auth = self.resolve_transport_auth()?;
        super::auth::announce_generated_token(&auth);
        Ok(super::auth::adapt(&auth))
    }

    #[allow(clippy::result_large_err)] // Preserve the shared ModuleError boundary.
    fn resolve_transport_auth(&self) -> Result<ResolvedAuth, ModuleError> {
        let host = parse_bind_url(&self.url)?.host;
        let options = self.auth_options.clone().unwrap_or_default();
        crate::auth::resolve_auth("http", &host, &options)
    }

    #[allow(clippy::result_large_err)] // Preserve the shared ModuleError boundary.
    fn validate_endpoint(&self) -> Result<BindAddress, ModuleError> {
        parse_bind_url(&self.url)
    }

    /// Set the A2A agent name.
    pub fn name(mut self, name: &str) -> Self {
        self.name = name.to_string();
        self
    }

    /// Set the base URL to bind the A2A server to.
    ///
    /// Must be a full `http://<host>:<port>` with no path — a scheme-less or
    /// path-bearing value is refused rather than normalized. Network serving
    /// always requires authentication; the check runs when the server is
    /// prepared, not here, so the builder stays infallible.
    pub fn url(mut self, url: &str) -> Self {
        self.url = url.to_string();
        self
    }

    /// Deprecated and ignored. APCore Kit 0.3 requires authentication on every
    /// network surface, so `--auth none` is refused.
    pub fn allow_unauthenticated_bind(mut self, acknowledged: bool) -> Self {
        self.allow_unauthenticated_bind = acknowledged;
        self
    }

    /// Enable or disable the built-in Explorer UI.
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

    /// Enable ElicitationApprovalHandler for destructive commands.
    pub fn enable_approval(mut self, enabled: bool) -> Self {
        self.enable_approval = enabled;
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

    /// Set a pluggable approval store, switching approvals to the
    /// non-blocking `StorageBackedApprovalHandler`. Library-only; see
    /// [`ExecutorOptions::approval_store`](crate::module::ExecutorOptions::approval_store).
    pub fn approval_store(mut self, store: Arc<dyn ApprovalStore>) -> Self {
        self.approval_store = Some(store);
        self
    }

    /// Install a host-supplied governed approval handler.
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

    /// Set the per-task execution timeout in seconds.
    pub fn execution_timeout(mut self, secs: u64) -> Self {
        self.execution_timeout = secs;
        self
    }

    /// Set the allowed CORS origins (empty disables the CORS layer).
    pub fn cors_origins(mut self, origins: Vec<String>) -> Self {
        self.cors_origins = origins;
        self
    }

    /// The governed `Executor` this builder will hand to apcore-a2a.
    ///
    /// Runs the exact `serve` assembly — ACL, governed audit sink, approval
    /// handler and admission guard
    /// — without binding a port, so a caller (or a test) can drive a real
    /// `Executor::call` through the same governance a live A2A request meets.
    /// The in-process counterpart of [`agent_card`](Self::agent_card), which
    /// exercises the same assembly from the discovery side.
    #[allow(clippy::result_large_err)] // ModuleError is the crate-wide domain error
    pub fn executor(&self) -> Result<Arc<Executor>, ModuleError> {
        self.prepare().map(|(executor, _config)| executor)
    }

    /// The `APCoreA2AConfig` this builder will hand to apcore-a2a.
    ///
    /// The executor is only half the assembly: since apcore-a2a 0.6 the
    /// refusal-disclosure policy lives on the *config*, so a test that builds
    /// its own config exercises a server CallPact would never serve. Exposed for
    /// the same reason [`executor`](Self::executor) is — to pin the wiring
    /// without binding a port.
    #[allow(clippy::result_large_err)] // ModuleError is the crate-wide domain error
    pub fn config(&self) -> Result<APCoreA2AConfig, ModuleError> {
        self.prepare().map(|(_executor, config)| config)
    }

    /// The surface filter this builder will register modules through.
    ///
    /// Exposed so a test can pin the CLI-to-builder wiring without binding a
    /// port; the filter itself is enforced at registration.
    pub fn module_filter(&self) -> &crate::module::ModuleFilter {
        &self.filter
    }

    /// Serve only modules whose `module_id` starts with `prefix`.
    ///
    /// Excluded modules are absent from the agent card and uncallable because
    /// the filter runs at registration rather than over the card.
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.filter.prefix = Some(prefix.into());
        self
    }

    /// Serve only modules carrying every tag in `tags`.
    ///
    /// See [`prefix`](Self::prefix) for why this is enforced at registration.
    pub fn tags(mut self, tags: Vec<String>) -> Self {
        self.filter.tags = Some(tags);
        self
    }

    /// Options shared with the MCP builder for assembling a governed `Executor`.
    fn executor_options(&self) -> ExecutorOptions<'_> {
        ExecutorOptions {
            bindings_dir: self.bindings_dir.as_deref(),
            bindings_pattern: self.bindings_pattern.as_deref(),
            timeout_ms: self.timeout_ms,
            acl_path: self.acl_path.as_deref(),
            filter: self.filter.clone(),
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
            network_surface: true,
        }
    }

    /// Load modules, register them, and serve as an A2A agent until the
    /// server stops or errors. Must be driven from a Tokio runtime.
    // ModuleError is the crate-wide domain error; boxing it would diverge from
    // the rest of the apexe/apcore API surface.
    #[allow(clippy::result_large_err)]
    pub async fn serve(self) -> Result<(), ModuleError> {
        self.serve_on_ready(None, || {}).await
    }

    /// Import OpenAPI operations alongside CLI bindings and serve A2A.
    #[allow(clippy::result_large_err)] // Preserve the shared ModuleError boundary.
    pub async fn serve_with_openapi(
        self,
        openapi: &crate::openapi::OpenApiOptions,
    ) -> Result<(), ModuleError> {
        self.serve_on_ready(Some(openapi), || {}).await
    }

    #[allow(clippy::result_large_err)] // Preserve the shared ModuleError boundary.
    pub(crate) async fn serve_on_ready(
        self,
        openapi: Option<&crate::openapi::OpenApiOptions>,
        on_ready: impl FnOnce(),
    ) -> Result<(), ModuleError> {
        let ((router, _), auth) = self.prepare_app(openapi).await?;
        let listener = self.listener().await?;
        super::auth::announce_generated_token(&auth);
        on_ready();
        Self::serve_router(listener, router).await
    }

    #[allow(clippy::result_large_err)] // Preserve the shared ModuleError boundary.
    async fn listener(&self) -> Result<tokio::net::TcpListener, ModuleError> {
        let bind = self.validate_endpoint()?;
        tokio::net::TcpListener::bind((bind.host.as_str(), bind.port))
            .await
            .map_err(|error| {
                ModuleError::new(
                    ErrorCode::GeneralInternalError,
                    format!("A2A bind failed: {error}"),
                )
            })
    }

    #[allow(clippy::result_large_err)] // Preserve the shared ModuleError boundary.
    async fn serve_router(
        listener: tokio::net::TcpListener,
        router: axum::Router,
    ) -> Result<(), ModuleError> {
        axum::serve(listener, router).await.map_err(|error| {
            ModuleError::new(
                ErrorCode::GeneralInternalError,
                format!("A2A server failed: {error}"),
            )
        })
    }

    /// Assemble the exact router used by both A2A serving paths.
    #[allow(clippy::result_large_err)] // Preserve the shared ModuleError boundary.
    pub async fn app(
        &self,
        openapi: Option<&crate::openapi::OpenApiOptions>,
    ) -> Result<(axum::Router, serde_json::Value), ModuleError> {
        let (app, auth) = self.prepare_app(openapi).await?;
        super::auth::announce_generated_token(&auth);
        Ok(app)
    }

    #[allow(clippy::result_large_err)] // Preserve the shared ModuleError boundary.
    async fn prepare_app(
        &self,
        openapi: Option<&crate::openapi::OpenApiOptions>,
    ) -> Result<((axum::Router, serde_json::Value), ResolvedAuth), ModuleError> {
        self.validate_endpoint()?;
        let auth = self.resolve_transport_auth()?;
        let executor = match openapi {
            Some(options) => {
                build_openapi_executor_with_approval(
                    &self.executor_options(),
                    options,
                    ApprovalWiring::Host,
                )
                .await?
            }
            None => build_executor_with_approval(&self.executor_options(), ApprovalWiring::Host)?,
        };
        let config = self.prepare_config()?;
        let entry = executor.bind_remote("callpact.a2a", None)?;
        let app = self
            .assemble_app(entry, config, super::auth::adapt(&auth))
            .await?;
        Ok((app, auth))
    }

    #[allow(clippy::result_large_err)] // Preserve the shared ModuleError boundary.
    async fn assemble_app(
        &self,
        entry: Arc<BoundEntry>,
        config: APCoreA2AConfig,
        auth: Option<Arc<dyn apcore_kit::a2a::Authenticator>>,
    ) -> Result<(axum::Router, serde_json::Value), ModuleError> {
        let (router, card) =
            apcore_kit::a2a::build_app_with_auth(BackendSource::BoundEntry(entry), config, auth)
                .await
                .map_err(|error| {
                    ModuleError::new(
                        ErrorCode::GeneralInternalError,
                        format!("A2A assembly failed: {error}"),
                    )
                })?;
        let router = router.layer(axum::middleware::from_fn(
            super::notifications::suppress_reply,
        ));
        let card = serde_json::to_value(card).map_err(|error| {
            ModuleError::new(ErrorCode::GeneralInternalError, error.to_string())
        })?;
        Ok((router, card))
    }

    /// Assemble the same governed HTTP and CLI surface without binding a port.
    #[allow(clippy::result_large_err)] // Match the crate-wide ModuleError boundary.
    pub async fn prepare_with_openapi(
        &self,
        openapi: &crate::openapi::OpenApiOptions,
    ) -> Result<(Arc<Executor>, APCoreA2AConfig), ModuleError> {
        self.validate_endpoint()?;
        let executor =
            crate::module::build_executor_with_openapi(&self.executor_options(), openapi).await?;
        self.finish_prepare(executor)
    }

    /// Build the A2A agent card without binding a port.
    ///
    /// Assembles the same governed `Executor` and config `serve` would, then
    /// asks apcore-a2a to build the app in-process and returns the resulting
    /// agent card as JSON. Symmetric with
    /// [`McpServerBuilder::export_openai_tools`](crate::mcp::McpServerBuilder::export_openai_tools):
    /// an embedding/test affordance that exercises the serve assembly without a
    /// live server. Returns `Err` when no modules are present (empty registry).
    #[allow(clippy::result_large_err)] // ModuleError is 184 bytes; acceptable at crate boundary
    pub async fn agent_card(self) -> Result<serde_json::Value, ModuleError> {
        self.app(None).await.map(|(_, card)| card)
    }

    /// Shared assembly for `serve` and `agent_card`: enforce the approval
    /// precondition, build the governed executor, and construct the A2A config.
    #[allow(clippy::result_large_err)] // ModuleError is 184 bytes; acceptable at crate boundary
    fn prepare(&self) -> Result<(Arc<Executor>, APCoreA2AConfig), ModuleError> {
        self.validate_endpoint()?;
        let executor = build_executor(&self.executor_options())?;
        self.finish_prepare(executor)
    }

    #[allow(clippy::result_large_err)] // Match the crate-wide ModuleError boundary.
    fn finish_prepare(
        &self,
        executor: Arc<Executor>,
    ) -> Result<(Arc<Executor>, APCoreA2AConfig), ModuleError> {
        Ok((executor, self.prepare_config()?))
    }

    #[allow(clippy::result_large_err)]
    fn prepare_config(&self) -> Result<APCoreA2AConfig, ModuleError> {
        // Before anything else: a bad `--url` is the one failure that would
        // otherwise succeed loudly on the wrong socket.
        self.validate_endpoint()?;

        if self.enable_approval && self.approval_store.is_none() {
            return Err(ModuleError::new(
                ErrorCode::GeneralInvalidInput,
                "A2A server has no session/elicitation mechanism, so --enable-approval without \
                 an approval_store would reject every requires_approval call",
            )
            .with_retryable(false)
            .with_ai_guidance(
                "apcore-a2a has no MCP-style session/elicitation to prompt a human for \
                 approval, so the default ElicitationApprovalHandler can never resolve here. \
                 Provide `.approval_store(...)` (a persistent ApprovalStore) via the library \
                 API, or disable `.enable_approval(false)`.",
            ));
        }

        let config = APCoreA2AConfig {
            name: self.name.clone(),
            description: format!("CallPact A2A agent '{}'", self.name),
            // The agent card's `version` describes THIS agent, not the
            // framework serving it. The default is apcore-a2a's package
            // version, so override it with CallPact's package version.
            version: crate::VERSION.to_string(),
            url: self.url.clone(),
            execution_timeout: self.execution_timeout,
            explorer: self.explorer,
            sys_modules: false,
            cors_origins: self.cors_origins.clone(),
            // Authenticated transports mask detailed reasons across principals.
            // Explicit unauthenticated surfaces retain actionable refusal details.
            disclose_refusal_reason: self
                .auth_options
                .as_ref()
                .is_none_or(|options| options.mode == Some(crate::auth::AuthMode::None)),
            ..APCoreA2AConfig::default()
        };

        Ok(config)
    }
}

impl Default for A2aServerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal ACL + audit destination for a network A2A build.
    fn network_fixture() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let dir = tempfile::TempDir::new().unwrap();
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
    fn test_a2a_server_builder_defaults() {
        let builder = A2aServerBuilder::new();
        assert_eq!(builder.name, "callpact");
        assert_eq!(builder.url, "http://127.0.0.1:8000");
        assert!(!builder.explorer);
        assert!(builder.bindings_dir.is_none());
        assert_eq!(builder.timeout_ms, 30_000);
        assert_eq!(builder.execution_timeout, 300);
        assert!(builder.cors_origins.is_empty());
    }

    #[test]
    fn test_a2a_server_builder_chain() {
        let builder = A2aServerBuilder::new()
            .name("my-agent")
            .url("http://0.0.0.0:9090")
            .explorer(true)
            .bindings_dir("/tmp/modules")
            .timeout_ms(60_000)
            .execution_timeout(600)
            .cors_origins(vec!["https://example.com".to_string()]);

        assert_eq!(builder.name, "my-agent");
        assert_eq!(builder.url, "http://0.0.0.0:9090");
        assert!(builder.explorer);
        assert_eq!(
            builder.bindings_dir,
            Some(std::path::PathBuf::from("/tmp/modules"))
        );
        assert_eq!(builder.timeout_ms, 60_000);
        assert_eq!(builder.execution_timeout, 600);
        assert_eq!(builder.cors_origins, vec!["https://example.com"]);
    }

    #[test]
    fn test_a2a_server_builder_default_impl() {
        let builder = A2aServerBuilder::default();
        assert_eq!(builder.name, "callpact");
        assert_eq!(builder.url, "http://127.0.0.1:8000");
    }

    #[test]
    fn test_a2a_server_builder_logging_default_enabled() {
        let builder = A2aServerBuilder::new();
        assert!(builder.enable_logging);
        assert!(!builder.enable_approval);
    }

    #[tokio::test]
    async fn test_a2a_app_preserves_host_logging_configuration() {
        use apcore_kit::toolkit::ScannedModule;
        use serde_json::json;
        let directory = tempfile::TempDir::new().unwrap();
        let module = ScannedModule::new(
            "cli.echo".into(),
            "Echo".into(),
            json!({"type":"object"}),
            json!({"type":"object"}),
            vec![],
            "exec:///bin/echo".into(),
        );
        crate::output::YamlOutput::without_verification()
            .write(&[module], directory.path(), false)
            .unwrap();
        let (_acl_dir, acl, audit) = network_fixture();
        for (logging, arguments) in [(true, true), (true, false), (false, true), (false, false)] {
            let builder = A2aServerBuilder::new()
                .bindings_dir(directory.path())
                .acl_path(&acl)
                .audit_path(&audit)
                .enable_logging(logging)
                .log_arguments(arguments);
            let surface =
                build_executor_with_approval(&builder.executor_options(), ApprovalWiring::Host)
                    .unwrap();
            let entry = surface.bind_remote("callpact.a2a", None).unwrap();
            let executor = entry.executor();
            let config = builder.prepare_config().unwrap();
            let auth = builder.resolve_transport_auth().unwrap();
            let before_guards = executor
                .governed_config()
                .map_or(0, |cfg| cfg.admission_guards.len());
            let before_observers = executor
                .governed_config()
                .map_or(0, |cfg| cfg.outcome_observers.len());
            let _app = builder
                .assemble_app(entry.clone(), config, super::super::auth::adapt(&auth))
                .await
                .unwrap();
            let after_guards = executor
                .governed_config()
                .map_or(0, |cfg| cfg.admission_guards.len());
            let after_observers = executor
                .governed_config()
                .map_or(0, |cfg| cfg.outcome_observers.len());
            assert_eq!(
                after_guards, before_guards,
                "A2A assembly changed the configured admission guards"
            );
            assert_eq!(
                after_observers, before_observers,
                "A2A assembly changed the configured outcome observers"
            );
        }
    }

    #[test]
    fn test_a2a_prepare_sets_apexe_version_on_the_agent_card() {
        // #35 item 4: the card reported apcore-a2a's `VERSION` constant
        // ("0.4.1", itself stale on apcore-a2a 0.4.4) because `config.version`
        // was never set. `prepare` must stamp CallPact's own version.
        let (_dir, acl, audit) = network_fixture();
        let builder = A2aServerBuilder::new().acl_path(acl).audit_path(audit);
        let (_executor, config) = builder.prepare().expect("prepare should succeed");
        assert_eq!(config.version, crate::VERSION);
        assert_eq!(config.version, env!("CARGO_PKG_VERSION"));

        // There used to be an `assert_ne!` against
        // `APCoreA2AConfig::default().version` here, on the reasoning that the
        // card must not carry the framework's constant. It was removed when
        // CallPact 0.7.0 met apcore-a2a 0.7.0: two independently versioned crates
        // are free to collide, and on that day the guard failed while the
        // behaviour it guards was correct. It could not have caught the
        // regression then either -- if `prepare` had forgotten to set
        // `config.version`, the fallback would have been "0.7.0" and the
        // assertion would have passed. The equality assertions above are the
        // load-bearing ones: they pin the value to CallPact's own version
        // whatever the framework's happens to be.
    }

    #[tokio::test]
    async fn test_a2a_server_builder_empty_registry_errors() {
        // apcore-a2a refuses to serve an empty registry (APCoreA2AError::EmptyRegistry),
        // which build_executor surfaces as a generic internal error here.
        let result = A2aServerBuilder::new().serve().await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_a2a_server_builder_enable_approval_without_store_fails_fast() {
        // apcore-a2a has no session/elicitation mechanism, so
        // ElicitationApprovalHandler(None) would reject every requires_approval
        // call. serve() must refuse to start instead of silently building a
        // permanently-broken approval handler.
        let (_dir, acl, audit) = network_fixture();
        let result = A2aServerBuilder::new()
            .acl_path(acl)
            .audit_path(audit)
            .enable_approval(true)
            .serve()
            .await;
        let err = result.expect_err("enable_approval without approval_store must fail fast");
        assert_eq!(err.code, ErrorCode::GeneralInvalidInput);
        assert!(err
            .ai_guidance
            .as_ref()
            .expect("guidance should explain the fix")
            .contains("approval_store"));
    }

    #[tokio::test]
    async fn test_a2a_server_builder_enable_approval_with_store_does_not_fail_fast() {
        use apcore_kit::mcp::InMemoryApprovalStore;

        let store: Arc<dyn ApprovalStore> = Arc::new(InMemoryApprovalStore::new());
        let (_dir, acl, audit) = network_fixture();
        let result = A2aServerBuilder::new()
            .acl_path(acl)
            .audit_path(audit)
            .enable_approval(true)
            .approval_store(store)
            .serve()
            .await;
        // Still fails (empty registry), but NOT via the fail-fast validation —
        // proves the check is specific to the missing-store case.
        let err = result.expect_err("empty registry should still error");
        assert_ne!(err.code, ErrorCode::GeneralInvalidInput);
    }
}
