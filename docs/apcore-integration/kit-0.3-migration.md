# APCore Kit 0.3 migration — completed

> Branch: `refocus/0.3-governed`
> Status: governed assembly complete; all CallPact tests pass against the local
> `apcore-kit 0.3.0-rc.0` candidate.

## What changed

### Dependency and features

- `apcore-kit` raised to `0.3.0-rc.0`.
- Features: `config`, `a2a`, `cli`, `mcp-openai`, `mcp-host`, `http-proxy`.

### Imports

- `apcore_kit::core::Config` → `apcore_kit::config::Config`
- `ACL` / `ACLRule` / `AuditEntry` → `apcore_kit::config`
- `core::middleware::{circuit_breaker,retry,logging}` → `apcore_kit::runtime`
- `Executor::new` / `with_strategy` → typed `ExecutorSettings` constructors.

### Governed assembly

CallPact now always builds a governed `Executor`:

- **Authorizer** — the loaded ACL is wrapped in `apcore_kit::config::ACLAuthorizer`.
  A local/stdin executor without an ACL uses `AllowAllAuthorizer` (local-only).
  A network executor without an ACL is refused.
- **AuditSink** — `AuditManager` is adapted into a fail-closed `AuditSink`.
  Intent and outcome records are written as `event: "governed_audit"`; the
  adapter drops `redacted_inputs` / `redacted_output` so CallPact's audit file
  still holds no argument or output values. A network executor without an audit
  path is refused.
- **Approval** — the existing `ApprovalGate` is wrapped in a
  `GovernedApprovalHandler`. Store-backed approvals use Kit's new
  `GovernedStorageBackedApprovalHandler`, which implements Core's
  verify/consume contract over the scoped `ApprovalStore`. A host can inject a
  handler through `McpServerBuilder::governed_approval_handler` (and the A2A
  twin).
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

### Resilience middleware

Circuit breaker and retry remain installed for their operational traces, but
Core's governed pipeline runs module middleware as observers only. They cannot
short-circuit or re-dispatch a governed call. `--no-circuit-breaker` and
`--no-retry` now control whether those observers are present, not whether a
call is retried or refused.

## Verification

```text
lib                 1377 passed
main                  12 passed
integration          498 passed, 3 ignored
CLI runtime matrix     1 passed (243 scenarios, full compiled-parameter coverage)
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

## Before merging or releasing

The migration branch currently resolves `apcore` and `apcore-kit` from the local
candidate worktrees (`Cargo.lock` has no registry source or checksum). After the
candidates are published:

```bash
cargo update -p apcore -p apcore-kit
```

Commit the resulting registry lock and rerun the suite before merging. A
path-patched lock is not a valid release artifact.

## Remaining before final 0.35 / 0.3

- FlowVane host migration.
- Decide the legacy compatibility exit for final `0.35.0`.
- Publish `apcore-macros`, Core and Kit only after explicit release approval.
