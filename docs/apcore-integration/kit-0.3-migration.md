# APCore Kit 0.3 migration — status and remaining work

> Branch: `refocus/0.3-governed`  
> Status: mechanical migration complete; governed assembly pending. Not mergeable.

## Done

- `apcore-kit` dependency raised to `0.3.0-rc.0`.
- Features: `config`, `a2a`, `cli`, `mcp-openai`, `mcp-host`, `http-proxy`.
- Imports moved:
  - `apcore_kit::core::Config` → `apcore_kit::config::Config`
  - `ACL` / `ACLRule` / `AuditEntry` → `apcore_kit::config`
  - `core::middleware::{circuit_breaker,retry,logging}` → `apcore_kit::runtime`
- `Executor::new` / `with_strategy` → typed `ExecutorSettings` constructors.
- Temporary `LegacyAclProvider` bridge keeps the old ACL path compiling.
- Unit/integration tests compile; `lib 1377` and `main 12` pass.

## Current blocker

Network `serve` refuses to start:

```text
network serving requires a governed Executor with a non-permissive
Authorizer and a fail-closed AuditSink
```

Seven CLI runtime-validation scenarios fail at server startup because CallPact
still builds a legacy executor. This is the intended 0.3 security model, not a
toolkit bug.

## Required migration

1. **Governed assembly**
   - Build `Executor` with `GovernedConfig`.
   - Use `ACLAuthorizer` when an ACL is configured.
   - Decide the no-ACL network policy. 0.3 requires a non-permissive authorizer;
     `AllowAllAuthorizer` is rejected by the network gate. Denying by default
     changes CallPact's historical "no ACL = warn and allow" behavior.
2. **AuditSink**
   - Adapt `AuditManager` to `apcore::audit::AuditSink`:
     - write intent/outcome records to `audit.jsonl` (or a governance event),
     - `discards_records() == false`,
     - fail-closed audit policy.
3. **Approval**
   - Wrap `ApprovalGate` as `GovernedApprovalHandler`:
     - `request_approval` delegates to the existing gate,
     - `verify_approval` / `consume_approval` provide the single-use contract.
   - Preserve audit on refusal; governed denials do not pass through legacy
     `on_error` middleware.
4. **Middleware**
   - `FailureLogMiddleware` currently records ACL/approval refusals via
     `on_error`; governed mode finalizes audit before observer hooks. Move
     refusal recording into the `AuditSink`/`GovernedApprovalHandler` path.
   - Retain circuit breaker/retry only where governed execution allows them.
5. **Network auth policy**
   - 0.3 network serving also requires an `Authenticator` and `require_auth`.
     The `serve network none` validation case must be removed or changed to
     assert refusal; this is a product decision, not a code fix.
6. **Tests**
   - Re-run the 7 failing network scenarios after the governed assembly.
   - Add a no-ACL network decision test.
   - Add an approval-refusal audit test.

## Decision needed

CallPact's historical network defaults (no auth, no ACL) are incompatible with
APCore Kit 0.3's governed-network contract. The migration must either:

- adopt the 0.3 policy (network requires auth + governed authorizer + audit),
  updating the CLI/tests/docs; or
- keep old network behavior on a legacy surface outside Kit 0.3 (not
  recommended, and it would block removing Core's legacy bridge).

Until that is decided, the branch remains a WIP migration and must not be
merged.
