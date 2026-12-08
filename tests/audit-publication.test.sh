#!/usr/bin/env bash
# Tests for scripts/audit-publication.sh, through its external contract only:
# exit code, plus the rule ids and severities in --format=json. Never message
# wording or internals (specs/public-release.md, Testing Decisions; meta#8).
#
#   scripts/tests/audit-publication.test.sh
#
# Each case builds its own throwaway fixture repo in a temp directory: one
# fixture per scenario, the tests/fixtures/ idea from the Proxmox repo, built at
# run time because history and archives can't be checked in as plain files.
# Every credential-shaped string is random and generated here, so this file
# never holds a real, previously-real or even fixed token.
#
# Optional environment:
#   AUDIT_LARGE_REPO    path to the largest real repo, for the fast-mode budget
#                       case (default: a synthetic repo of 3000 files)
#   AUDIT_HOOK_BUDGET   commit-hook budget in seconds (default 10)
#
# Test-only tools: python3 or jq to validate JSON (case skipped if neither).
set -uo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
AUDIT=$HERE/../audit-publication.sh
WORK=$(mktemp -d "${TMPDIR:-/tmp}/audit-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
PASS=0 FAIL=0 SKIP=0

# --- fixtures ---------------------------------------------------------------
rnd() { local s=""; while (( ${#s} < $1 )); do s+=$(head -c 256 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9'); done; printf '%s' "${s:0:$1}"; }
gh_token() { printf 'ghp_%s' "$(rnd 36)"; }
ts_key() { printf 'tskey-auth-k%sCNTRL-%s' "$(rnd 9)" "$(rnd 32)"; }

new_repo() { # [--no-license]
  local d; d=$(mktemp -d "$WORK/repo.XXXXXX")
  git -C "$d" init -q
  git -C "$d" config user.name "Fixture Owner"
  git -C "$d" config user.email owner@fixture.example
  git -C "$d" config commit.gpgsign false
  [[ ${1:-} == --no-license ]] || printf 'MIT License\n\nCopyright (c) 2026 Fixture Owner\n' >"$d/LICENSE"
  printf '# fixture\n' >"$d/README.md"
  commit "$d" initial
  printf '%s' "$d"
}
commit() { git -C "$1" add -A && git -C "$1" commit -qm "${2:-fixture}" --allow-empty; }

# state_json <serial>: minimal Terraform state. The key names are passed as
# arguments so this file never carries the state signature itself, and can be
# audited like any other code.
state_json() {
  printf '{"version":4,"%s":"1.9.8","serial":%d,"%s":"%s","resources":[]}\n' \
    terraform_version "$1" lineage "$(rnd 8)"
}

# mkplan <out> <secret>: a Terraform-plan-shaped zip (tfplan, tfstate,
# tfstate-prev), deflated by git archive. The padding makes the members
# compressible, so the secret never appears as plain bytes in the zip.
mkplan() {
  local src i; src=$(mktemp -d "$WORK/plan.XXXXXX")
  git -C "$src" init -q
  {
    printf '{"format_version":"1.2","resource_changes":[\n'
    for i in $(seq 1 300); do printf '{"type":"null_resource","name":"pad%d","change":{"actions":["create"]}},\n' "$i"; done
    printf '{"type":"tailscale_tailnet_key","change":{"after":{"key":"%s"}}}]}\n' "$2"
  } >"$src/tfplan"
  state_json 1 >"$src/tfstate"
  cp "$src/tfstate" "$src/tfstate-prev"
  git -C "$src" add -A
  git -C "$src" -c user.name=f -c user.email=f@fixture.example commit -qm plan
  git -C "$src" archive --format=zip -9 -o "$1" HEAD
}

# --- assertions -------------------------------------------------------------
OUT=$WORK/out.json
run() { "$AUDIT" "$@" --format=json >"$OUT" 2>"$WORK/err"; }
has() { grep -q "\"severity\":\"$1\",\"rule\":\"$2\"" "$OUT"; }

# check <case> <want-exit> <got-exit> [sev:rule ...] [!rule ...]
check() {
  local name=$1 want=$2 got=$3 ok=1 e; shift 3
  (( got == want )) || ok=0
  for e in "$@"; do
    if [[ $e == !* ]]; then grep -q "\"rule\":\"${e#!}\"" "$OUT" && ok=0
    else has "${e%%:*}" "${e#*:}" || ok=0; fi
  done
  if (( ok )); then PASS=$((PASS + 1)); printf 'ok    %s\n' "$name"
  else FAIL=$((FAIL + 1)); printf 'FAIL  %s (exit %s, want %s; expected %s)\n' "$name" "$got" "$want" "$*"
       sed 's/^/      /' "$WORK/err" | head -5; fi
}
skip() { SKIP=$((SKIP + 1)); printf 'skip  %s (%s)\n' "$1" "$2"; }

# --- cases ------------------------------------------------------------------
r=$(new_repo); run "$r"
check "clean repo with LICENSE" 0 $? '!credential' '!archive-credential' '!terraform-state' '!license-missing' '!third-party-email'

r=$(new_repo); printf 'GITHUB_TOKEN=%s\n' "$(gh_token)" >"$r/app.env"; commit "$r"; run "$r"
check "plaintext token in working tree" 1 $? critical:credential

r=$(new_repo); printf 'GITHUB_TOKEN=%s\n' "$(gh_token)" >"$r/app.env"; commit "$r" add
git -C "$r" rm -q app.env; commit "$r" remove; run "$r"
check "token in history only, deleted at HEAD" 1 $? critical:credential

r=$(new_repo); mkplan "$r/recreate-k3s.tfplan" "$(ts_key)"; commit "$r"
gitleaks dir "$r/recreate-k3s.tfplan" --no-banner --log-level error --exit-code 7 >/dev/null 2>&1
[[ $? == 7 ]] && printf 'note  plain gitleaks now sees inside the zip; the archive cases still guard the audit\n'
run "$r"
check "token inside archive in working tree" 1 $? critical:archive-credential

r=$(new_repo); mkplan "$r/destroy-k3s.tfplan" "$(ts_key)"; commit "$r" add
git -C "$r" rm -q destroy-k3s.tfplan; commit "$r" remove; run "$r"
check "token inside archive in history only" 1 $? critical:archive-credential

r=$(new_repo); mkplan "$r/tfplan_ollama" "$(ts_key)"; commit "$r"; run "$r"
check "plan file, unconventional name, no extension" 1 $? critical:archive-credential

# An "at" entry pins one commit: the same file name in another commit stays flagged.
r=$(new_repo); mkplan "$r/destroy-k3s.tfplan" "$(ts_key)"; commit "$r"
h=$(git -C "$r" rev-parse --short=12 HEAD); git -C "$r" rm -q destroy-k3s.tfplan; commit "$r" remove
printf 'at\t^%s:destroy-k3s\\.tfplan!\tpinned test entry\n' "$h" >"$WORK/at.allow"
AUDIT_ALLOWLIST=$WORK/at.allow run "$r"; check "at entry hides the pinned commit's plan" 0 $? '!archive-credential'
r2=$(new_repo); mkplan "$r2/destroy-k3s.tfplan" "$(ts_key)"; commit "$r2"; git -C "$r2" rm -q destroy-k3s.tfplan; commit "$r2" remove
AUDIT_ALLOWLIST=$WORK/at.allow run "$r2"; check "  ... but not the same file in another commit" 1 $? critical:archive-credential

r=$(new_repo); state_json 3 >"$r/terraform.tfstate"
commit "$r" add; git -C "$r" rm -q terraform.tfstate; commit "$r" remove; run "$r"
check "state file tracked in history" 1 $? critical:terraform-state

r=$(new_repo); printf 'GITHUB_TOKEN="op://homelab-vault/github-%s/credential"\n' "$(rnd 10)" >"$r/app.env"; commit "$r"; run "$r"
check "op:// reference" 0 $? '!credential'

# Random tails occasionally fall under gitleaks' entropy floor or hit one of its
# stopwords, so regenerate until the raw rules flag the line.
for _ in 1 2 3 4 5 6 7 8; do
  printf 'api_key = "REPLACE_WITH_API_KEY_%s"\n' "$(rnd 40)" >"$WORK/probe.tf"
  gitleaks dir "$WORK/probe.tf" --no-banner --log-level error --exit-code 9 >/dev/null 2>&1; [[ $? == 9 ]] && break
done
r=$(new_repo); cp "$WORK/probe.tf" "$r/config.tf"; commit "$r"; run "$r"
check "REPLACE_WITH_* placeholder" 0 $? '!credential'
# The raw rules flag this one, so an empty allowlist must too: it proves the
# allowlist did the suppressing. (op:// and repeated-character placeholders
# are already below gitleaks' entropy floor; their entries are defence in depth.)
: >"$WORK/empty.allow"
AUDIT_ALLOWLIST=$WORK/empty.allow run "$r"; check "  ... and flagged without the allowlist" 1 $? critical:credential

r=$(new_repo); printf 'export GITHUB_TOKEN=ghp_%s\n' "$(printf 'x%.0s' $(seq 36))" >"$r/README.md"; commit "$r"; run "$r"
check "repeated-character doc placeholder" 0 $? '!credential'

r=$(new_repo); printf 'GITHUB_TOKEN=ghp_AUDITFIXTURE%s\n' "$(rnd 24)" >"$r/fixture.env"; commit "$r"; run "$r"
check "named test fixture credential" 0 $? '!credential'
AUDIT_ALLOWLIST=$WORK/empty.allow run "$r"; check "  ... and flagged without the allowlist" 1 $? critical:credential

r=$(new_repo); id=$(rnd 26 | tr 'A-Z' 'a-z')
printf 'data:\n  TUK_TUK_1PASSWORD_VAULT_ID: "%s"\n  OP_VAULT_ID: "%s"\n' "$id" "$id" >"$r/vars.yaml"; commit "$r"; run "$r"
check "1Password vault ID under a key that names it" 0 $? '!credential'
r=$(new_repo); printf 'data:\n  SERVICE_API_KEY: "%s"\n' "$id" >"$r/vars.yaml"; commit "$r"; run "$r"
check "  ... the same value under an API key name is still flagged" 1 $? critical:credential

r=$(new_repo --no-license); run "$r"
check "repo without LICENSE" 1 $? medium:license-missing
run "$r" --fail-on=high
check "  ... passes with --fail-on=high, finding still reported" 0 $? medium:license-missing
run "$r" --fail-on=critical
check "  ... passes with --fail-on=critical" 0 $? medium:license-missing
run "$r" --fail-on=bogus
check "  ... --fail-on with an unknown severity is an invocation error" 2 $?

r=$(new_repo --no-license); printf 'GITHUB_TOKEN=%s\n' "$(gh_token)" >"$r/app.env"; commit "$r"; run "$r" --mode=fast --fail-on=high
check "credential still blocks with --fail-on=high" 1 $? critical:credential

# The third-party address is assembled here, so no address sits in this file.
r=$(new_repo); printf '{"groups":{"group:exit":["owner@fixture.example","friend.%s@%s.%s"]}}\n' "$(rnd 6 | tr 'A-Z' 'a-z')" mail-fixture org >"$r/acl.json"
commit "$r"; run "$r"
check "third-party email in config" 1 $? high:third-party-email '!credential'

r=$(new_repo); printf 'hosts:\n  nas: 192.168.1.20\n  node: 100.101.102.103\n' >"$r/hosts.yml"; commit "$r"; run "$r"
check "private address only" 0 $? info:private-address

"$AUDIT" "$WORK/does-not-exist" >/dev/null 2>&1
check "nonexistent path" 2 $?

bin=$WORK/bin; mkdir -p "$bin"
gl_dir=$(dirname "$(command -v gitleaks)")
if [[ $gl_dir == /usr/bin || $gl_dir == /bin ]]; then
  skip "missing dependency" "gitleaks lives in $gl_dir, can't hide it with PATH"
else
  ln -s "$(command -v git)" "$bin/git"; ln -s "$(command -v unzip)" "$bin/unzip"
  r=$(new_repo)
  PATH="$bin:/usr/bin:/bin" "$AUDIT" "$r" >/dev/null 2>"$WORK/err"; got=$?
  : >"$OUT"
  grep -q 'gitleaks' "$WORK/err" && grep -qi 'install' "$WORK/err" || got="$got (message not actionable)"
  check "missing dependency" 2 "${got%% *}"
fi

budget=${AUDIT_HOOK_BUDGET:-10}
if [[ -n ${AUDIT_LARGE_REPO:-} ]]; then big=$AUDIT_LARGE_REPO; label="$(basename "$big")"
else
  big=$(new_repo); label="synthetic, 3000 files"
  for i in $(seq 1 30); do mkdir -p "$big/d$i"; for j in $(seq 1 100); do printf 'resource "x" "r%d" { value = "%d" }\n' "$j" "$j" >"$big/d$i/f$j.tf"; done; done
  commit "$big" bulk
fi
start=$(date +%s%N); "$AUDIT" "$big" --mode=fast --format=json >"$OUT" 2>"$WORK/err"; got=$?
ms=$(( ($(date +%s%N) - start) / 1000000 ))
(( got != 2 && ms <= budget * 1000 )) && got=0 || got=1
check "--mode=fast within ${budget}s on $label (${ms} ms)" 0 $got

r=$(new_repo); printf 'GITHUB_TOKEN=%s\nnas: 10.0.0.5\n' "$(gh_token)" >"$r/app.env"; commit "$r"; run "$r"
if command -v python3 >/dev/null; then python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert isinstance(d["findings"], list) and d["findings"]' "$OUT"; check "--format=json is valid" 0 $?
elif command -v jq >/dev/null; then jq -e '.findings | length > 0' "$OUT" >/dev/null; check "--format=json is valid" 0 $?
else skip "--format=json is valid" "no python3 or jq to parse it"; fi

printf '\n%d passed, %d failed, %d skipped\n' "$PASS" "$FAIL" "$SKIP"
(( FAIL == 0 ))
