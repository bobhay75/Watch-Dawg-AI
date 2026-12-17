#!/usr/bin/env bash
# Record the actual exit code even when a bounded collector fails.
set -uo pipefail
if [[ $# -lt 2 || "$1" != [a-zA-Z0-9_-]* || "$1" =~ [^a-zA-Z0-9_-] ]]; then
    exit 64
fi
name="$1"
shift
export SENTINEL_EVIDENCE_DIR="${RUNNER_TEMP:?}/evidence"
mkdir -p "$SENTINEL_EVIDENCE_DIR"
if "$@"; then rc=0; else rc=$?; fi
printf '%s\t%s\n' "$name" "$rc" >> "$SENTINEL_EVIDENCE_DIR/exit-codes.tsv"
echo "EXECUTION_RECEIPT $name exit=$rc"
exit "$rc"
