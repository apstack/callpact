# Source this file in sh, bash or zsh to enable shims and activate this terminal.
# Reload retains installed settings and performs enable when no manifest exists.
if command -v callpact >/dev/null 2>&1; then
  _APEXE_ACTIVATION_COMMAND=callpact
else
  _APEXE_ACTIVATION_COMMAND=apexe
fi
if [ -n "${CALLPACT_SHIM_DIR-${APEXE_SHIM_DIR-}}" ]; then
  if ! command "$_APEXE_ACTIVATION_COMMAND" env --reload --shim-dir "${CALLPACT_SHIM_DIR-${APEXE_SHIM_DIR}}"; then unset _APEXE_ACTIVATION_COMMAND; return 1; fi
  _APEXE_ACTIVATION_OUTPUT="$(command "$_APEXE_ACTIVATION_COMMAND" env --shim-dir "${CALLPACT_SHIM_DIR-${APEXE_SHIM_DIR}}" --shell sh)" || { unset _APEXE_ACTIVATION_COMMAND _APEXE_ACTIVATION_OUTPUT; return 1; }
else
  if ! command "$_APEXE_ACTIVATION_COMMAND" env --reload; then unset _APEXE_ACTIVATION_COMMAND; return 1; fi
  _APEXE_ACTIVATION_OUTPUT="$(command "$_APEXE_ACTIVATION_COMMAND" env --shell sh)" || { unset _APEXE_ACTIVATION_COMMAND _APEXE_ACTIVATION_OUTPUT; return 1; }
fi
unset _APEXE_ACTIVATION_COMMAND
if ! eval "$_APEXE_ACTIVATION_OUTPUT"; then unset _APEXE_ACTIVATION_OUTPUT; return 1; fi
unset _APEXE_ACTIVATION_OUTPUT
