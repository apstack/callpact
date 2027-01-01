# Overlay protocol releases

CallPact implements the [cli-permissions protocol](https://github.com/aiperceivable/cli-permissions/blob/main/PROTOCOL.md).
A new command, platform variant, reviewed flag, conflict or approval trigger
can ship independently whenever the existing grammar can express it. Refresh
bindings to apply new facts. Upgrade the engine when it needs a new behavior.

## Version contract

| Layer | Supported by CallPact 0.21 | Evolution |
|---|---|---|
| Corpus snapshot | SemVer from 0.1.0 up to but excluding 2.0.0 | Publish immutable versions. Restrictive corrections are patches and wider admission is a minor change. Breaking the consumption contract requires a major release. |
| Manifest | 1.0 | Bump for incompatible package structure. |
| Overlay | frozen 1.0 and 1.1, formal 2.0 | Preserve flat data. Require a new format for incompatible changes to existing meanings. |
| Required capabilities | [consumer contract](overlay-consumers.md) | Add a stable name and vectors before publishing a new behavior. Only namespaced metadata is inert. |
| Generated bindings | 4 | Regenerate when the compiled execution contract changes. Raw scan cache revision 7 is separate. |

## Release sequence

1. Review the protocol change and its portable vectors in cli-permissions.
   Run the current consumer against that candidate locally. Include negative
   cases for unknown requirements, wrong argv placement and unsafe paths.
2. Run `make check` with `CALLPACT_TEST_CORPUS` set to the candidate overlays
   and `CALLPACT_REQUIRE_CONFORMANCE=1`. Run the legacy and current package
   matrix described below. Review the ACL and route differences separately.
3. Update Cargo.toml, Cargo.lock, the versioned changelog and docs. Tag the
   consumer only after its CI passes. The first consumer of a new capability
   should be available before publishing overlays that require it.
4. Release the corpus following its CONTRIBUTING guide. Ordinary data changes
   need only the corpus release and both compatibility gates. Never rewrite
   historical assets or remove unknown fields to manufacture a compatible file.

## Upgrade and recovery

The official latest URL for this consumer ends in
`cli-permissions-schema2.tar.gz`. Older clients still request
`cli-permissions.tar.gz`, which holds the original v0.2.0 bytes. That snapshot
is frozen and receives no new coverage or corrections. The alias applies to
official GitHub releases only. A Git branch tracks the branch directly.
Pin legacy Git installations to v0.2.0 before switching branches.

Only an HTTP 404 before adopting corpus 1.x allows the legacy alias as a
bootstrap source. After adoption a missing asset, invalid snapshot or version
rollback fails the refresh. The installed snapshot remains available.
A pinned archive or Git ref is an explicit operator choice.

On CallPact 0.21.1 and later, local archive paths can be reused directly for refresh.
On 0.21.0, use the recorded `file://` URI. Linux release binaries for 0.21.1
are built and run on Debian 12 with glibc 2.36.

Run `callpact init --refresh --format json` for init-owned bindings. Look for
`degraded`, `unsupported` and `retired`. An explicit source replacement or
changed Git ref also refreshes unchanged init-owned bindings. A complete
inventory allows retirement even after local directory edits. Inspect
`native_ready` and the generated ACL after reloading effective files. Re-scan custom tools,
review operator-owned bindings and ACL grants, and reload enabled shims with
`callpact env --reload`. Restart already-running servers after a policy change.
Unsupported requirements close the detected variant before using cached
grammar. This covers the same variant on another path and a replacement
at the same path. A malformed local file fails discovery and
keeps the previous binding. Obsolete generated files are recoverable under `.retired-*`.
Handwritten and edited init-owned bindings remain operator declarations.
A missing binary cannot be matched during refresh. Review those files separately.

## Compatibility gates

Run `make check-protocol` on the development reader. Every candidate entry
and vector must work. On the minimum 2.0 reader run
`make check-protocol-minimum` against the same archive. It must isolate
unknown requirements before decoding future fields and run all understood
cases. An invalid known document fails both gates. Pass
`CORPUS=/path/to/extracted/overlays` to test the packaged files.

Use the publisher's `tools/check-consumer.py --consumer CURRENT --previous OLD`
to compare fresh and in-place upgrades in separate homes. Generated denials
must precede overlapping generated grants. Preserve operator rules and check
both ACL decisions and prompts. Compare every installed module for local and
external callers, all generated targets and the native inventory. The required
fixture checks command retirement, an edited sibling, writes and conditional
approval. Failed updates must preserve policy bytes alongside the snapshot
and bindings.
Run the legacy tests with `CALLPACT_TEST_CORPUS` pointing to a v0.2.0 archive's
overlays directory and without `CALLPACT_REQUIRE_CONFORMANCE`. A legacy
consumer must accept the frozen package and refuse the current one without
losing the installed snapshot. The current consumer must read both, execute
the shared vectors and isolate an unknown capability without widening access.
A successful parse alone does not establish execution or permission compatibility.
