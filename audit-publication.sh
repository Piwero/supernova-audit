#!/usr/bin/env bash
# audit-publication.sh: is this git repository safe to publish?
#
#   audit-publication.sh <repo-path> [--mode=fast|full] [--format=text|json]
#                        [--fail-on=critical|high|medium]
#
#   exit 0  no findings at or above the --fail-on severity
#   exit 1  one or more findings at or above it (default medium)
#   exit 2  invocation error (bad path or option, missing dependency, scan failure)
#
#   --mode=fast  tracked files in the working tree, plus staged content that
#                differs from it. For pre-commit.
#   --mode=full  fast, plus every commit on every ref, with every zip archive
#                found in history unpacked and scanned. For CI and before
#                publication. This is the default.
#   --fail-on    lowest severity that fails the run. Every finding is still
#                reported, and the publication-safe verdict always counts
#                medium and up. Private repos' commit hooks use high, so a
#                missing LICENSE does not block them.
#
# Dependencies: bash 4+, git, gitleaks 8.x, unzip.
# Spec: specs/public-release.md in the private supernova-meta repo (meta#8, meta#9).
#
# Rules (severity is fixed by the spec, not configurable):
#   credential          critical  credential pattern in the tree or history
#   archive-credential  critical  credential inside an unpacked zip (.tfplan)
#   terraform-state     critical  Terraform state, by content, anywhere
#   archive-unscanned   medium    zip signature but unzip cannot read it
#   third-party-email   high      an address that is not one of the repo's own
#                                 commit identities or in AUDIT_FIRST_PARTY
#   license-missing     medium    no LICENSE/LICENCE/COPYING at the root
#   private-address     info      RFC 1918 or CGNAT address (one per path)
#
# Suppressions live in audit-publication.allow next to this script (override
# with AUDIT_ALLOWLIST). The audited repository is only read: history is
# scanned from a throwaway mirror in a temp directory.
set -uo pipefail

PROG=audit-publication
die() { printf '%s: %s\n' "$PROG" "$*" >&2; exit 2; }
usage() { sed -n '4,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; }

(( BASH_VERSINFO[0] >= 4 )) || die "needs bash 4 or newer (this is $BASH_VERSION)"

# --- arguments --------------------------------------------------------------
REPO="" MODE=full FORMAT=text FAIL_ON=medium
for arg in "$@"; do
  case $arg in
    --mode=fast|--mode=full) MODE=${arg#--mode=} ;;
    --format=text|--format=json) FORMAT=${arg#--format=} ;;
    --fail-on=critical|--fail-on=high|--fail-on=medium) FAIL_ON=${arg#--fail-on=} ;;
    -h|--help) usage; exit 0 ;;
    -*) usage; die "unknown option: $arg" ;;
    *) [[ -z $REPO ]] || die "one repository path only (got '$REPO' and '$arg')"; REPO=$arg ;;
  esac
done
[[ -n $REPO ]] || { usage; die "missing <repo-path>"; }

# --- dependencies -----------------------------------------------------------
missing=()
for dep in git gitleaks unzip; do command -v "$dep" >/dev/null 2>&1 || missing+=("$dep"); done
if (( ${#missing[@]} )); then
  die "missing dependency: ${missing[*]}. Install it and re-run" \
      "(gitleaks: https://github.com/gitleaks/gitleaks/releases, unzip: your package manager)."
fi
glv=$(gitleaks version 2>/dev/null); glv=${glv#v}
[[ $glv =~ ^8\. ]] || die "gitleaks 8.x is required (found '${glv:-unknown}')"

[[ -d $REPO ]] || die "not a directory: $REPO"
ROOT=$(git -C "$REPO" rev-parse --show-toplevel 2>/dev/null) || die "not a git working tree: $REPO"
NAME=${ROOT##*/}

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ALLOW_FILE=${AUDIT_ALLOWLIST:-$HERE/audit-publication.allow}
GL_CONFIG=${AUDIT_GITLEAKS_CONFIG:-$HERE/audit-publication.gitleaks.toml}
[[ -r $ALLOW_FILE ]] || die "allowlist not readable: $ALLOW_FILE"
[[ -r $GL_CONFIG ]] || die "gitleaks config not readable: $GL_CONFIG"

# Read the repo without running its hooks or fsmonitor.
G() { git -C "$ROOT" -c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.quotePath=false "$@"; }

# --- allowlist --------------------------------------------------------------
A_KIND=() A_RE=()
lineno=0
while IFS= read -r line || [[ -n $line ]]; do
  lineno=$((lineno + 1))
  [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
  IFS=$'\t' read -r kind re why <<<"$line"
  case $kind in secret|match|path|email|at) ;;
    *) die "$ALLOW_FILE:$lineno: unknown kind '$kind' (use secret, match, path, email or at, TAB-separated)" ;;
  esac
  [[ -n ${re:-} && -n ${why//[[:space:]]/} ]] \
    || die "$ALLOW_FILE:$lineno: needs a pattern and a justification, TAB-separated"
  [[ "" =~ $re ]]; (( $? == 2 )) && die "$ALLOW_FILE:$lineno: invalid regular expression: $re"
  A_KIND+=("$kind") A_RE+=("$re")
done <"$ALLOW_FILE"

allowed() { # <kind> <value>
  local i
  for i in "${!A_KIND[@]}"; do
    [[ ${A_KIND[i]} == "$1" && $2 =~ ${A_RE[i]} ]] && return 0
  done
  return 1
}

# --- workspace and findings -------------------------------------------------
TMP=$(mktemp -d "${TMPDIR:-/tmp}/$PROG.XXXXXX") || die "cannot create a temp directory"
trap 'rm -rf "$TMP"' EXIT
FIND=$TMP/findings.tsv
: >"$FIND"

clean() { local s=${1//[$'\t\n\r']/ }; printf '%s' "${s//[[:cntrl:]]/}"; }

# add <severity> <rule> <commit> <path> <match> <detail>, \x1f-separated: a
# TAB is IFS whitespace, so an empty field would collapse on read.
add() {
  printf '%s\037%s\037%s\037%s\037%s\037%s\n' "$1" "$2" "$(clean "$3")" "$(clean "$4")" \
    "$(clean "$5")" "$(clean "$6")" >>"$FIND"
}

# Redaction: only a short prefix and the length ever leave this script.
redact() {
  local v=$1 n=${#1} k
  k=$(( n / 4 )); (( k > 6 )) && k=6; (( n < 8 )) && k=0
  printf '%s...(%d chars)' "${v:0:k}" "$n"
}
redact_email() { local l=${1%@*}; printf '%s...@%s' "${l:0:2}" "${1##*@}"; }
redact_ip() { local IFS=.; set -- $1; printf '%s.%s.x.x' "$1" "$2"; }

# --- gitleaks ---------------------------------------------------------------
# gitleaks CSV (RFC 4180, as Go writes it) -> RuleID, Commit, File, Secret and
# Match, separated by \x1f, records ended by \x1e. Fields may hold commas,
# quotes and newlines. POSIX awk, no jq.
read -r -d '' AWK_CSV <<'AWK'
function emit() { rec[nf++] = field; field = "" }
{
  s = $0; n = length(s)
  if (inq) field = field "\n"
  for (i = 1; i <= n; i++) {
    c = substr(s, i, 1)
    if (inq) {
      if (c == "\"") { if (substr(s, i + 1, 1) == "\"") { field = field c; i++ } else inq = 0 }
      else field = field c
    } else if (c == "\"") inq = 1
    else if (c == ",") emit()
    else field = field c
  }
  if (!inq) {
    emit()
    if (nrec++ > 0) printf "%s\037%s\037%s\037%s\037%s\036", rec[0], rec[1], rec[2], rec[4], rec[5]
    nf = 0
  }
}
AWK
: >"$TMP/empty.gitleaksignore"

# gl <dir|git> <source> <report> [args...]: run from $TMP, so no .gitleaksignore
# from the audited repo or the caller's directory applies.
gl() {
  local sub=$1 src=$2 out=$3; shift 3
  ( cd "$TMP" && gitleaks "$sub" "$src" "$@" --config "$GL_CONFIG" --no-banner --no-color \
      --log-level error --exit-code 0 --gitleaks-ignore-path "$TMP/empty.gitleaksignore" \
      --report-format csv --report-path "$out.csv" ) \
    || die "gitleaks failed on $src"
  LC_ALL=C awk "$AWK_CSV" "$out.csv" >"$out"
}

# parse_gl <report> <rule> <strip-prefix> <path-prefix> <commit-override> <detail-suffix>
parse_gl() {
  local rid commit file secret match path
  [[ -s $1 ]] || return 0
  while IFS=$'\x1f' read -r -d $'\x1e' rid commit file secret match; do
    path=$4${file#"$3"}
    secret=${secret#[\"\']}; secret=${secret%[\"\']}   # some rules keep the quotes
    [[ -n $5 ]] && commit=$5
    allowed secret "$secret" && continue
    allowed match "$match" && continue
    allowed path "$path" && continue
    allowed at "${commit:0:12}:$path" && continue
    add critical "$2" "${commit:0:12}" "$path" "$(redact "$secret")" "$rid$6"
  done <"$1"
}

# --- text scan: state signature, email addresses, private addresses ---------
# Input is either files (key = file name) or a `git cat-file --batch` stream
# (key = blob id). POSIX awk only: CI runners may have mawk.
IPRE='(^|[^0-9.])(10\.[0-9]+\.[0-9]+\.[0-9]+|192\.168\.[0-9]+\.[0-9]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[0-9]+)([^0-9.]|$)'
read -r -d '' AWK_SCAN <<'AWK'
BEGIN { ipre = ENVIRON["IPRE"] }
function reset(k) { key = k; sv = 0; sl = 0; sd = 0; ipd = 0 }
function scan(line,   s, e, m) {
  if (!sd) {
    if (index(line, "\"terraform_version\"")) sv = 1
    if (index(line, "\"lineage\"")) sl = 1
    if (sv && sl) { print "STATE\t" key "\t-"; sd = 1 }
  }
  s = line
  while (match(s, /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z][A-Za-z]+/)) {
    e = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
    if (!((key, e) in seen)) { seen[key, e] = 1; print "EMAIL\t" key "\t" e }
  }
  if (!ipd && match(line, ipre)) {
    m = substr(line, RSTART, RLENGTH); gsub(/^[^0-9]+|[^0-9]+$/, "", m)
    print "ADDR\t" key "\t" m; ipd = 1
  }
}
mode == "files" { if (FNR == 1) reset(FILENAME); scan($0); next }
mode == "batch" {
  if (!inobj) {
    if (skip) { skip = 0; if ($0 == "") next }
    n = split($0, h, " ")
    if (n >= 3 && h[2] == "blob") { reset(h[1]); rem = h[3] + 0; if (rem > 0) inobj = 1; else skip = 1 }
    next
  }
  rem -= length($0) + 1
  if (rem <= 0) { inobj = 0; if (rem == 0) skip = 1 }
  scan($0)
}
AWK
export IPRE   # read through ENVIRON: awk -v would eat the backslashes
SCAN_FILES=(env LC_ALL=C awk -v mode=files "$AWK_SCAN")
scan_text_files() { LC_ALL=C grep -rIlZ '' "$@" 2>/dev/null | xargs -0 -r "${SCAN_FILES[@]}"; }
scan_batch() { LC_ALL=C awk -v mode=batch "$AWK_SCAN"; }

# First-party addresses: every author and committer identity in the repo, plus
# AUDIT_FIRST_PARTY (comma-separated) for the owner's own addresses, so they
# never have to be committed to the allowlist.
declare -A FIRST=()
IFS=, read -r -a _fp <<<"${AUDIT_FIRST_PARTY:-}"
for e in "${_fp[@]}"; do e=${e//[[:space:]]/}; [[ -n $e ]] && FIRST[${e,,}]=1; done
while IFS= read -r e; do [[ -n $e ]] && FIRST[${e,,}]=1; done \
  < <(G log --all --format='%ae%n%ce' 2>/dev/null | sort -u)

declare -A ADDR_SEEN=()
# handle_scan <commit-resolver> : reads KIND key value; the resolver maps a key
# to "commit<TAB>path" (commit may be empty).
handle_scan() {
  local resolver=$1 kind key val loc commit path
  while IFS=$'\t' read -r kind key val; do
    loc=$("$resolver" "$key" "$kind"); commit=${loc%%$'\t'*}; path=${loc#*$'\t'}
    [[ -z $path ]] && continue
    allowed path "$path" && continue
    allowed at "${commit:0:12}:$path" && continue
    case $kind in
      STATE) add critical terraform-state "$commit" "$path" "-" "state signature (terraform_version, lineage)" ;;
      EMAIL)
        [[ -n ${FIRST[${val,,}]:-} ]] && continue
        allowed email "${val,,}" && continue
        add high third-party-email "$commit" "$path" "$(redact_email "$val")" "not a commit identity of this repo" ;;
      ADDR)
        [[ -n ${ADDR_SEEN[$path]:-} ]] && continue
        ADDR_SEEN[$path]=1
        add info private-address "$commit" "$path" "$(redact_ip "$val")" "first private address in this path" ;;
    esac
  done
}

# --- archives ---------------------------------------------------------------
AX=0
is_zip() { local m=""; IFS= LC_ALL=C read -r -n 4 m <"$1" 2>/dev/null; [[ $m == $'PK\x03\x04' ]]; }

# scan_archive <file> <commit> <display-path> [depth]
scan_archive() {
  local f=$1 commit=$2 path=$3 depth=${4:-0} d members kind inner
  AX=$((AX + 1)); d=$TMP/x$AX
  mkdir -p "$d"
  if ! members=$(unzip -Z1 "$f" 2>/dev/null); then
    add medium archive-unscanned "$commit" "$path" "-" "zip signature, but unzip cannot list it"
    return
  fi
  kind=zip; grep -qxE '(.*/)?tfplan' <<<"$members" && kind="terraform plan"
  # unzip strips ../ and absolute member paths, so members stay under $d.
  unzip -qq -o "$f" -d "$d" >/dev/null 2>&1
  gl dir "$d" "$TMP/gl-x$AX"
  parse_gl "$TMP/gl-x$AX" archive-credential "$d/" "$path!" "$commit" " (inside $kind)"
  arch_loc() { printf '%s\t%s' "$ARCH_COMMIT" "$ARCH_PATH!${1#"$ARCH_DIR/"}"; }
  ARCH_COMMIT=$commit ARCH_PATH=$path ARCH_DIR=$d
  scan_text_files "$d" | handle_scan arch_loc
  if (( depth < 2 )); then
    while IFS= read -r -d '' inner; do
      is_zip "$inner" && scan_archive "$inner" "$commit" "$path!${inner#"$d/"}" $((depth + 1))
    done < <(find "$d" -type f -print0)
  fi
  rm -rf "$d"
}

# --- working tree and index (both modes) ------------------------------------
WT=$TMP/tree IDX=$TMP/index
mkdir -p "$WT" "$IDX"

# Tracked regular files, minus git-crypt ones (the tree holds their plaintext;
# what is published is ciphertext) and a root .gitleaksignore.
declare -A CRYPT=()
while IFS= read -r -d '' p && IFS= read -r -d '' attr && IFS= read -r -d '' val; do
  [[ $val == git-crypt ]] && CRYPT[$p]=1
done < <(G ls-files -z | G check-attr -z --stdin filter 2>/dev/null)

: >"$TMP/tree.lst"
while IFS= read -r -d '' p; do
  [[ -f $ROOT/$p && ! -L $ROOT/$p && -z ${CRYPT[$p]:-} && $p != .gitleaksignore ]] || continue
  printf '%s\0' "$p" >>"$TMP/tree.lst"
done < <(G ls-files -z)
if [[ -s $TMP/tree.lst ]]; then
  ( cd "$ROOT" && xargs -0 cp -P --parents -t "$WT" <"$TMP/tree.lst" ) 2>/dev/null \
  || while IFS= read -r -d '' p; do mkdir -p "$WT/${p%/*}"; cp -P "$ROOT/$p" "$WT/$p"; done <"$TMP/tree.lst"
fi

# Staged content differs from the tree only where a staged file was edited again.
while IFS= read -r -d '' p; do
  [[ -n ${CRYPT[$p]:-} ]] && continue
  mkdir -p "$IDX/$(dirname -- "$p")"
  G cat-file blob ":$p" >"$IDX/$p" 2>/dev/null || rm -f "$IDX/$p"
done < <(comm -z -12 <(G diff --cached --name-only -z --diff-filter=AM | sort -z) \
                      <(G diff --name-only -z | sort -z))

gl dir "$WT" "$TMP/gl-tree"
parse_gl "$TMP/gl-tree" credential "$WT/" "" "" ""
if [[ -n $(find "$IDX" -type f -print -quit) ]]; then
  gl dir "$IDX" "$TMP/gl-index"
  parse_gl "$TMP/gl-index" credential "$IDX/" "" "" " (staged)"
fi

tree_loc() { local p=${1#"$WT/"}; p=${p#"$IDX/"}; printf '\t%s' "$p"; }
scan_text_files "$WT" "$IDX" | handle_scan tree_loc

while IFS= read -r -d '' f; do
  is_zip "$f" && scan_archive "$f" "" "${f#"$WT/"}"
done < <(LC_ALL=C grep -rlZF -- $'PK\x03\x04' "$WT" 2>/dev/null)

shopt -s nocaseglob
lic=("$WT"/LICEN[CS]E "$WT"/LICEN[CS]E.* "$WT"/COPYING "$WT"/COPYING.*)
shopt -u nocaseglob
found_license=0
for f in "${lic[@]}"; do [[ -f $f ]] && found_license=1; done
(( found_license )) || add medium license-missing "" "LICENSE" "-" "no LICENSE, LICENCE or COPYING file at the root"

# --- history (full mode) ----------------------------------------------------
if [[ $MODE == full ]]; then
  MIRROR=$TMP/mirror.git
  git clone -q --mirror --no-local "$ROOT" "$MIRROR" 2>/dev/null \
    || git clone -q --mirror "$ROOT" "$MIRROR" 2>/dev/null || die "cannot read history of $ROOT"
  M() { git -C "$MIRROR" -c core.quotePath=false "$@"; }
  M update-ref -d refs/stash 2>/dev/null   # a stash is never published

  gl git "$MIRROR" "$TMP/gl-hist" --log-opts=--all
  parse_gl "$TMP/gl-hist" credential "" "" "" ""

  # Every blob on every ref, with the first path it was seen at.
  declare -A BPATH=() BIN=()
  while IFS=' ' read -r sha type size rest; do
    [[ $type == blob ]] && BPATH[$sha]=$rest
  done < <(M rev-list --objects --all | M cat-file --batch-check='%(objectname) %(objecttype) %(objectsize) %(rest)')

  # Binary blobs, as git's diff heuristic sees them, with the commit that added them.
  declare -A BCOMMIT=()
  M log --all --no-renames --numstat --format='commit %H' \
    | awk -F'\t' '/^commit /{c = substr($0, 8); next} $1 == "-" && $2 == "-" && NF >= 3 {print c ":" $3}' \
    >"$TMP/bin.cands"
  paste -d '\t' "$TMP/bin.cands" <(M cat-file --batch-check='%(objectname) %(objecttype)' <"$TMP/bin.cands") \
    | while IFS=$'\t' read -r ref res; do
        [[ $res == *" blob" ]] && printf '%s\t%s\n' "${res%% *}" "${ref%%:*}"
      done >"$TMP/bin.blobs"
  while IFS=$'\t' read -r sha commit; do BIN[$sha]=1; BCOMMIT[$sha]=$commit; done <"$TMP/bin.blobs"

  # Archives in history: match on the zip signature, never on the file name.
  for sha in "${!BIN[@]}"; do
    M cat-file blob "$sha" >"$TMP/blob" 2>/dev/null || continue
    is_zip "$TMP/blob" && scan_archive "$TMP/blob" "${BCOMMIT[$sha]:0:12}" "${BPATH[$sha]:-$sha}"
  done

  commit_of() { M log --all --format=%H --find-object="$1" | tail -n 1; }
  hist_loc() {
    local c=""
    [[ $2 == ADDR ]] || c=$(commit_of "$1")
    printf '%s\t%s' "${c:0:12}" "${BPATH[$1]:-}"
  }
  for sha in "${!BPATH[@]}"; do [[ -n ${BIN[$sha]:-} ]] || printf '%s\n' "$sha"; done >"$TMP/text.blobs"
  M cat-file --batch <"$TMP/text.blobs" | scan_batch | handle_scan hist_loc
fi

# --- report -----------------------------------------------------------------
# Deduplicate (first occurrence wins, so tree findings beat history ones),
# then order by severity.
awk -F'\037' 'BEGIN { r["critical"] = 0; r["high"] = 1; r["medium"] = 2; r["info"] = 3 }
  { k = ($2 == "private-address") ? $2 FS $4 : $2 FS $4 FS $5 FS $6; if (!(k in s)) { s[k] = 1; print r[$1] "\037" $0 } }' "$FIND" \
  | sort -t $'\x1f' -k1,1n -k3,3 -k5,5 | cut -d $'\x1f' -f2- >"$TMP/report.tsv"

declare -A COUNT=([critical]=0 [high]=0 [medium]=0 [info]=0)
while IFS=$'\x1f' read -r sev _; do COUNT[$sev]=$(( COUNT[$sev] + 1 )); done <"$TMP/report.tsv"
blocking=$(( COUNT[critical] + COUNT[high] + COUNT[medium] ))
case $FAIL_ON in
  critical) failing=${COUNT[critical]} ;;
  high) failing=$(( COUNT[critical] + COUNT[high] )) ;;
  *) failing=$blocking ;;
esac

je() { local s=${1//\\/\\\\}; s=${s//\"/\\\"}; printf '"%s"' "$s"; }

if [[ $FORMAT == json ]]; then
  printf '{"repo":%s,"path":%s,"mode":%s,"safe":%s,"counts":{"critical":%d,"high":%d,"medium":%d,"info":%d},"findings":[' \
    "$(je "$NAME")" "$(je "$ROOT")" "$(je "$MODE")" "$( ((blocking)) && echo false || echo true)" \
    "${COUNT[critical]}" "${COUNT[high]}" "${COUNT[medium]}" "${COUNT[info]}"
  sep=""
  while IFS=$'\x1f' read -r sev rule commit path match detail; do
    printf '%s{"severity":%s,"rule":%s,"commit":%s,"path":%s,"match":%s,"detail":%s}' "$sep" \
      "$(je "$sev")" "$(je "$rule")" "$( [[ -n $commit ]] && je "$commit" || echo null)" \
      "$(je "$path")" "$(je "$match")" "$(je "$detail")"
    sep=","
  done <"$TMP/report.tsv"
  printf ']}\n'
else
  printf '%s: %s (mode=%s)\n' "$PROG" "$NAME" "$MODE"
  while IFS=$'\x1f' read -r sev rule commit path match detail; do
    printf '  %-8s  %-18s  %s  %s  [%s]\n' "${sev^^}" "$rule" "${commit:+$commit:}$path" "$match" "$detail"
  done <"$TMP/report.tsv"
  printf '  %d critical, %d high, %d medium, %d info: %s\n' "${COUNT[critical]}" "${COUNT[high]}" \
    "${COUNT[medium]}" "${COUNT[info]}" "$( ((blocking)) && echo 'NOT publication-safe' || echo 'publication-safe')"
fi

(( failing )) && exit 1
exit 0
