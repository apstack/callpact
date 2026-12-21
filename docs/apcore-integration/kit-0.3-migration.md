# APCore Kit 0.3 migration — completed

> Branch: `refocus/0.3-governed`
> The governed assembly uses APCore `0.35.0` and APCore Kit `0.3.0` from crates.io.

## What changed

### Dependency and features

- `apcore-kit` raised to `0.3.0`.
- Features: `config`, `a2a`, `cli`, `mcp-openai`, `mcp-host`, `http-proxy`.

### Imports

- `apcore_kit::core::Config` → `apcore_kit::config::Config`
- `ACL` / `ACLRule` / `AuditEntry` → `apcore_kit::config`
- The execution middleware chain (`core::middleware::{circuit_breaker,retry,logging}`)
  is gone. The circuit breaker is now `apcore_kit::runtime::CircuitBreakerGuard`
  wrapped as a Core Step 8 `AdmissionGuard` (`HealthOnlyCircuitBreaker`); there
  is no retry driver and no execution logging middleware.
- `Executor::new` / `with_strategy` → typed `ExecutorSettings` constructors.

### Governed assembly

CallPact now always builds a governed `Executor`:

- **Authorizer** — the loaded ACL is wrapped in `apcore_kit::config::ACLAuthorizer`.
  A local/stdin executor without an ACL sets `GovernedConfig::local_zero_config`
  (local-only); a network executor without an ACL is refused.
- **AuditSink** — `AuditManager` is adapted into a fail-closed `AuditSink`.
  Intent and outcome records are written as `event: "governed_audit"`; the
  adapter drops `redacted_inputs` / `redacted_output` so CallPact's audit file
  still holds no argument or output values. A network executor without an audit
  path is refused.
- **Approval** — `ApprovalGate` directly implements Core's three-method
  `ApprovalHandler` (`request_approval` / `verify_approval` /
  `consume_approval`); no pass-through adapter is needed. Store-backed approvals
  use Kit's `GovernedStorageBackedApprovalHandler` over the scoped
  `ApprovalStore`. A host can inject a handler through
  `McpServerBuilder::governed_approval_handler` (and the A2A twin); the host
  handler takes precedence over an approval store, which remains available for
  approval status polling.
- **Audit ownership** — Core's governed audit sink records every intent/outcome,
  including approval denials (`APPROVAL_DENIED`), as `event: "governed_audit"`.
  `ApprovalGate` keeps no audit sink and writes no separate `refusal` row.
- **Audit failure** — governed dispatch is fail-closed: a sink write failure
  denies the call.

### Network policy (product decision)

APCore Kit 0.3 makes authentication mandatory for every network MCP/A2A
surface, and requires a non-permissive authorizer plus a fail-closed audit sink.
CallPact now enforces the same preconditions:

- `--auth none` is refused on HTTP, SSE and A2A. A loopback HTTP server still
  defaults to a generated bearer token.
- Network serving requires `--acl`. Omitting it no longer means "warn and
  allow"; it refuses to start.
- Network serving uses the configured `audit.jsonl` as the fail-closed sink.
- The Explorer is no longer an unauthenticated exception; its GET routes
  require the same credential as `/mcp`.
- `--allow-unauthenticated-bind` is retained only so existing invocations
  parse. It no longer unlocks an unauthenticated server.

### Resilience and compatibility flags

`build_executor` installs one Core Step 8 admission guard, the
`HealthOnlyCircuitBreaker`, on by default and removed by `--no-circuit-breaker`.
It refuses dispatch once a module's dependency failures open the circuit; it is
not a middleware and there is no retry driver. `--no-retry` and
`--no-log-arguments` are accepted for compatibility and change nothing:
CallPact never re-dispatches a call automatically and never logs argument or
output payloads. `--no-logging` disables only the governed audit sink's
payload-free `ERROR` tracing record; per-call execution events still follow
`--log-level`, and `audit.jsonl` is unaffected.

## Verification

```text
lib                 1368 passed
main                  12 passed
integration          508 passed, 3 ignored
CLI runtime matrix     1 passed (255 checks, full compiled-parameter coverage)
Rust examples          3 passed
Python validators     97 passed
Live example checks   15 passed
```

The migration is exercised by:

- MCP HTTP/stdio structured results, filtering, logging and auth.
- A2A agent card, filters, auth, ACL refusal, streaming and notifications.
- Store-backed approval: pending, resolve, single-use consume, and governed
  audit records.
- Local execution and native shims under the governed executor.
- The full CLI runtime-validation matrix.

Kit verification:

```text
2607 lib tests + 1269 integration tests
```

## Verify the locked dependencies

`Cargo.lock` records the registry source and checksums for both SDK crates. Run
the build and tests with the committed lockfile:

```bash
cargo build --all-features --examples --locked
cargo test --all-features --locked
```
