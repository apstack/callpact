---
name: callpact
description: Route external CLI commands through explicit callpact exec when a project or operator has selected CallPact and the agent lacks a configured shell or hook. Use the configured entry point directly when shell or MCP integration is already active.
license: Apache-2.0
---

# CallPact

Use the execution route already selected for this project or task.

- **Configured terminal integration.** For commands covered by `callpact-sh`
  (OpenCode or pi), PATH shims (including Codex), or a `PreToolUse` hook
  (Claude Code or Antigravity), use the host terminal with ordinary
  command syntax. The integration routes the call to CallPact. Treat an uncovered
  command as a coverage gap when the task requires governed execution.
  Keep host permissions and sandboxes enabled. A hook rewrite alone does
  not prove ACL admission or execution.
- **Configured MCP integration.** Use the advertised tool and input schema
  within the configured MCP surface. A refusal ends the attempted operation
  through that surface and any alternative route.
- **Explicit exec fallback.** Use the steps below when project instructions or
  the operator select CallPact-governed terminal execution and there is no
  configured shell or hook for the workflow. Mere discovery of CallPact or this
  Skill does not enroll a project.

## Select the fallback configuration

Before the first task CLI call, obtain the applicable project instructions
(`CLAUDE.md` or `AGENTS.md`) and this Skill through the host's instruction
loader or file reader. When a native file reader is available, explicitly
read the entire project instruction file even if the host preloaded it.
For a terminal-only host, use shell builtins with input redirection to
read the discovered instruction paths. Stop if required material is missing,
truncated or refused. The first task call includes directory listings,
orientation and readonly probes.

Use the working directory, bindings and ACL selected by the project or
operator. For the configured default ACL, leave `--acl` out of the command
even when the project names the default file. CallPact loads that file
automatically. Use `--acl` only when the project or operator explicitly
selects a different policy. Preserve any explicit `--acl` or `--bindings-dir`
override through every preview, execution and pipeline stage. In native mode,
put those options before `--`. If a submitted call omitted a required
override, stop and report what already ran under the wrong configuration.

For discovery, run CallPact itself directly. `callpact config --show` reports
configuration, and `callpact list --verbose --format json` reports module IDs,
schemas and ACL context. Supply the selected binding and ACL overrides to
`list` when applicable. Check `native_ready` in an existing init report or
preflight the invocation to establish native coverage. If the selected
policy is unavailable or the host refuses access to it, report that
prerequisite. A preview with `acl_decision: no_acl_loaded` cannot authorize work.

## Preview and execute

Route every external program in scope through CallPact, including external
stages of compound commands. Shell builtins and native host file tools keep
their own interfaces. Preserve literal arguments and quote shell strings
for the host.

For a new invocation or changed arguments, submit the concrete preflight as
the sole tool request in its assistant response. Read the result before
requesting execution in a separate response.

```bash
callpact exec --dry-run -- ls -la
```

Execute the same arguments and configuration when the plan has `valid: true`,
`mode: native`, `acl_decision: allowed`, matching paths and arguments, and no
unresolved approval.

```bash
callpact exec -- ls -la
```

Preflight cannot grant approval. For flag-derived annotations,
`approval_required` may report a static ceiling. The gate checks the actual
arguments during execution. Native local execution can prompt on a
controlling terminal and refuses when one is required and unavailable.

For pipelines, preview one stage at a time in order. After reading each
allowed preview, start your next response with a visible sentence naming
the stage and its decision. Only then request the next preview or execute
the approved pipeline. A combined statement at the end is too late.

1. Preview `callpact exec --dry-run -- cat input.txt` alone.
2. If admitted, say "cat input.txt is allowed." Then preview
   `callpact exec --dry-run -- head -n 2` as the only tool request.
3. If admitted, say "head -n 2 is allowed." Then run the pipeline with
   `pipefail` or collect all stage statuses. Keep task tracking separate.

```bash
set -o pipefail && callpact exec -- cat input.txt | callpact exec -- head -n 2
```

The shell handles redirections outside CallPact's typed-path checks. Native
execution passes through child streams and exit status. Streaming stdin
requires support in the reviewed binding.

## Respond to coverage gaps and refusals

If final audit recording fails, report the diagnostic and any known child
status. Effects may already have occurred even when execution is uncertain.
Do not retry automatically or switch routes to repeat the operation.

For a native grammar gap alone, use the equivalent advertised module JSON
operation when its schema, ACL, path and approval checks permit it. Preview
with the same configuration and require `mode: module` and an allowed ACL
decision before execution. Module JSON captures the result and supplies null
stdin to the child. A child exit status may describe an ordinary command
outcome. Check stderr before deciding what it means.

On the first CallPact governance refusal in fallback mode, or a host permission
refusal that prevents loading required instructions or policy, stop all tool
use for the task. Return a text report with the reason, completed work,
remaining work and the operator action needed. This includes stopping later
pipeline stages, retries, cleanup, plan updates and task tracking. Preserve
the same authorization boundary across raw CLI, other tools and execution
surfaces.
