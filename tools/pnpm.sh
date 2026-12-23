#!/usr/bin/env bash
set -euo pipefail
if ! command -v node >/dev/null 2>&1; then
  runtime_node="${HOME}/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node"
  if [[ -x "$runtime_node" ]]; then
    export PATH="$(dirname "$runtime_node"):$PATH"
  fi
fi
if command -v pnpm >/dev/null 2>&1; then
  exec pnpm "$@"
fi
runtime_pnpm="${HOME}/.cache/codex-runtimes/codex-primary-runtime/dependencies/bin/fallback/pnpm"
if [[ -x "$runtime_pnpm" ]]; then
  exec "$runtime_pnpm" "$@"
fi
echo "pnpm 11.25.0 is required; set PNPM to its executable path" >&2
exit 2
