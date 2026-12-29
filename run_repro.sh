#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

TMP_OUT="$(mktemp)"
trap 'rm -f "$TMP_OUT"' EXIT

echo "=== SEP-3635 / experimental-ext-file-uploads#25 Repro Run ===" > "$TMP_OUT"
echo "UTC: $(date -u +"%Y-%m-%dT%H:%M:%SZ")" >> "$TMP_OUT"
echo "UV_OFFLINE: ${UV_OFFLINE:-0}" >> "$TMP_OUT"
echo "Env: $(uv run --no-project --with 'mcp==2.4.1' python -c "import sys, importlib.metadata as m; print('python=' + sys.version.split()[0], 'mcp=' + m.version('mcp'), 'mcp-types=' + m.version('mcp-types'), 'pydantic=' + m.version('pydantic'))")" >> "$TMP_OUT"
echo "" >> "$TMP_OUT"

uv run --no-project --with 'mcp==2.4.1' python -m unittest -v test_repro.py >> "$TMP_OUT" 2>&1

# Sanitize any accidental local home directory path before saving verified log.
HOME_ESC="$(printf '%s' "$HOME" | sed 's/[|&]/\\&/g')"
sed -E "s|${HOME_ESC}|<HOME>|g" "$TMP_OUT" > VERIFIED_RUN_LOG.txt
cat VERIFIED_RUN_LOG.txt
