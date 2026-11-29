#!/usr/bin/env bash
# Explicit CI log audit: Yaegi guardrails, secret leaks and provider stop errors.
# Usage: bash e2e/audit.sh <directory-with-scenario-logs>
set -euo pipefail

DIR="${1:?usage: audit.sh <log-directory>}"
[[ -d "$DIR" ]] || { echo "not a directory: $DIR" >&2; exit 1; }

shopt -s nullglob
FILES=("$DIR"/*.log)
(( ${#FILES[@]} > 0 )) || { echo "no scenario logs in $DIR" >&2; exit 1; }

hits="$(grep -nEH 'budget exceeded|undefined:|interpretation failed|invalid operation|guardrail' \
  "${FILES[@]}" 2>/dev/null || true)"
[[ -z "$hits" ]] || { echo "Yaegi guardrail errors:" >&2; echo "$hits" >&2; exit 1; }

hits="$(grep -nEH 'Failed to stop the provider|Timeout while stopping the provider' \
  "${FILES[@]}" 2>/dev/null || true)"
[[ -z "$hits" ]] || { echo "Provider stop errors:" >&2; echo "$hits" >&2; exit 1; }

hits="$(grep -nEF -e 'TP-E2E-SECRET-DO-NOT-LOG-9f3a' -e 'BEGIN CERTIFICATE' -e 'PRIVATE KEY' \
  "${FILES[@]}" 2>/dev/null || true)"
[[ -z "$hits" ]] || { echo "Secret leak in logs:" >&2; echo "$hits" >&2; exit 1; }

if ! grep -lF 'yaegi/v2' "${FILES[@]}" > /dev/null 2>&1; then
  echo "no Yaegi v2 runtime evidence found in the logs" >&2
  exit 1
fi

echo "OK: audited ${#FILES[@]} log files: 0 guardrail errors, 0 secret leaks, 0 stop errors, Yaegi v2 seen"
