#!/usr/bin/env bash
# CallPact basic example: scan tools, inspect results, start MCP server.
set -euo pipefail

OUTPUT_DIR="./output"
BINDINGS_DIR="$OUTPUT_DIR/modules"
ACL_PATH="${HOME}/.callpact/acl.yaml"
PORT="${CALLPACT_EXAMPLE_PORT-${APEXE_EXAMPLE_PORT-}}"
PORT="${PORT:-8000}"

echo "=== Step 1: Scan tools ==="
echo "  ls   — options and operands; schema depends on your implementation"
echo "  jq   — boolean flags, parsed from GNU-format help"
echo "  curl — the widest surface here; flag count depends on your build"
echo
# `--write-acl` is the compatibility spelling: a scan produces the inventory,
# `acl init` writes the policy once, and this applies the scan to it in one step.
# Without it the ACL below would not exist — `scan` no longer writes policy.
callpact scan ls jq curl --no-cache --output-dir "$BINDINGS_DIR" --format table \
    --write-acl
echo

echo "=== Step 2: List generated modules ==="
callpact list --bindings-dir "$BINDINGS_DIR"
echo

echo "=== Step 3: Inspect binding file (check the schema properties) ==="
FIRST_BINDING=$(ls "$BINDINGS_DIR"/*.binding.yaml 2>/dev/null | head -1)
if [ -n "$FIRST_BINDING" ]; then
    echo "Binding file: $FIRST_BINDING"
    head -50 "$FIRST_BINDING"
    echo "..."
fi
echo

echo "=== Step 4: Review the generated ACL ==="
echo "ACL path: $ACL_PATH"
if [ -f "$ACL_PATH" ]; then
    sed -n '1,160p' "$ACL_PATH"
else
    echo "ACL was not found. Run 'callpact acl init' to write a starter policy."
fi
echo

# The approval handler lets flag-scoped modules run when no escalating flag was sent.
SERVE_ARGS=(--bindings-dir "$BINDINGS_DIR" --acl "$ACL_PATH" --enable-approval)
echo "=== Step 5: Integration configs with ACL and approval enabled ==="
echo "--- Claude Desktop ---"
callpact serve --show-config claude-desktop "${SERVE_ARGS[@]}"
echo
echo "--- Cursor ---"
callpact serve --show-config cursor "${SERVE_ARGS[@]}"
echo

echo "=== Step 6: Start HTTP server with Explorer UI, ACL and approval enabled ==="
echo "Open http://127.0.0.1:${PORT}/explorer with a client that sends Authorization: Bearer <token>."
echo "Use CALLPACT_AUTH_TOKEN or the generated token printed when the server starts."
echo "Click 'cli.ls', fill in JSON input, then click Call."
echo ""
echo "Explorer shows only required fields. Replace null with a real value before"
echo "calling a required string input such as curl's URL."
echo ""
echo "Try in Explorer:"
echo '  cli.ls   → {}                                          → listing of the current directory'
echo '  cli.ls   → {"l": true, "file": ["/etc/hosts"]}          → BSD/GNU long listing'
echo '           → {"long": true, "file": ["/etc/hosts"]}       → uutils long listing'
echo '             Use the schema property declaring -l; the JSON key varies by implementation.'
echo "The generated ACL hides cli.curl from the tool list and denies direct calls."
echo "Review $ACL_PATH before adding a narrow allow rule for a real use case."
echo ""
echo "Press Ctrl+C to stop."
echo
callpact serve --transport http --port "$PORT" --explorer "${SERVE_ARGS[@]}"
