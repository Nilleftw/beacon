#!/usr/bin/env bash
# Backward-compatible setup-only entry point.
set -euo pipefail
exec "$(dirname "$0")/start.sh" --configure-only "$@"
