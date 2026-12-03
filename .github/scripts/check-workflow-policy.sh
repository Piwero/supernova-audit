#!/usr/bin/env bash
# Workflow policy checks that actionlint and zizmor do not cover
# (supernova-meta#408, #445). Run from the repo root; exits 1 on any violation.
#
#   1. every workflow sets a top-level `permissions:` block (read-only default)
#   2. every third-party `uses:` is pinned to a 40-character commit SHA
#   3. an audit workflow that scans history also fetches the PR refs, which
#      `fetch-depth: 0` does not bring (W1-09)
set -euo pipefail

dir=${1:-.github/workflows}
fail=0
bad() { echo "::error file=$1::$2"; fail=1; }

shopt -s nullglob
files=("$dir"/*.yml "$dir"/*.yaml)
(( ${#files[@]} )) || { echo "no workflows in $dir"; exit 0; }

for f in "${files[@]}"; do
  grep -qE '^permissions:' "$f" || bad "$f" "no top-level permissions: block"

  while IFS= read -r line; do
    ref=${line#*uses:}
    ref=${ref//[[:space:]]/}
    ref=${ref%%#*}
    case $ref in ./*|docker://*) continue ;; esac
    [[ $ref =~ @[0-9a-f]{40}$ ]] || bad "$f" "action not pinned to a commit SHA: $ref"
  done < <(grep -E '^[[:space:]-]*uses:' "$f" || true)

  case $(basename "$f") in
    audit.yml|audit.yaml)
      grep -qF 'refs/pull/*/head' "$f" || bad "$f" "audit does not fetch refs/pull/*/head"
      ;;
  esac
done

(( fail == 0 )) && echo "workflow policy: ${#files[@]} workflows ok"
exit "$fail"
