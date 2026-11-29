#!/usr/bin/env bash
# Scenarios for the revocation list in builder/rings.sh: the published list
# never drops a revoked module. Needs hvpatch-tool on PATH and python3; uses
# temporary directories only, no network. Exits non-zero if a check fails.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
RINGS=$HERE/../rings.sh
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cd "$T" || exit 1
hvpatch-tool keygen --secret k.sec --public k.pub >/dev/null || exit 1
export MANIFEST_KEY=$T/k.sec
REPO=$T/repo; STATE=$T/state
mkdir -p "$REPO/v1" "$STATE"
LIST=$REPO/v1/revoked.json
KNOWN=$STATE/revoked.known.json

# ent <letter>: entry with sha256 of 64 times the letter, level 1 for "a" ...
ent() {
  printf '{"sha256":"%s","kernel":"7.3.5-1-pve","level":%d,"reason":"t","revoked":"2026-01-01T00:00:00Z"}' \
    "$(printf '%64s' '' | tr ' ' "$1")" "$(( $(printf %d "'$1") - 96 ))"
}
# body <sequence> <letter>...
body() {
  local seq=$1 e="" c; shift
  for c in "$@"; do e="$e$(ent "$c"),"; done
  echo "{\"format\":1,\"sequence\":$seq,\"issued\":\"$(date -u +%FT%TZ)\",\"revoked\":[${e%,}]}"
}
# put <sequence> <letter>...: a signed list on the mirror
put() {
  body "$@" > "$LIST"; rm -f "$LIST.minisig"
  hvpatch-tool sign --key k.sec "$LIST" >/dev/null || exit 1
}
# shas <file>: "seq <n> entries <letters>"
shas() {
  python3 -I -c "import json,sys; d=json.load(open(sys.argv[1])); print('seq',d['sequence'],'entries',''.join(sorted(r['sha256'][0] for r in d['revoked'])))" "$1"
}
# run [trusted]: rings.sh; sets RC, output in $T/out
run() {
  bash "$RINGS" "$REPO" k.pub "$STATE" "" "${1:-}" > "$T/out" 2>&1; RC=$?
}
FAIL=0
expect() { # expect <what> <got> <want>
  [ "$2" = "$3" ] || { echo "FAIL: $1: got '$2', want '$3'; last rings.sh output:"; sed 's/^/  | /' "$T/out"; FAIL=1; }
}

put 1 a; run
expect "first run" "$RC" 0
expect "known after first run" "$(shas "$KNOWN")" "seq 1 entries a"

put 2 a b; run
expect "mirror adds an entry" "$RC" 0
expect "known has the new entry" "$(shas "$KNOWN")" "seq 2 entries ab"

# Mirror serves a validly signed older list that dropped b.
put 3 a; run
expect "dropped entry: exit code" "$RC" 1
expect "dropped entry: republished" "$(shas "$LIST")" "seq 4 entries ab"
hvpatch-tool verify --pubkey k.pub "$LIST" >/dev/null || { echo "FAIL: republished list does not verify"; FAIL=1; }

# Trusted file adds an entry the mirror lacks.
put 5 a b
body 1 c > trusted.json; run "$T/trusted.json"
expect "trusted-only entry: exit code" "$RC" 0
expect "trusted-only entry published" "$(shas "$LIST")" "seq 6 entries abc"
# KNOWN has c now: the mirror dropping it is a rollback again.
put 7 a b; run "$T/trusted.json"
expect "dropped entry with trusted file: exit code" "$RC" 1
expect "dropped entry with trusted file: republished" "$(shas "$LIST")" "seq 8 entries abc"

# An explicit trusted path that does not exist is an error.
before=$(shas "$LIST"); run "$T/nope.json"
expect "missing trusted file: exit code" "$RC" 1
expect "missing trusted file: nothing published" "$(shas "$LIST")" "$before"

# An invalid trusted file stops before anything is published.
echo '{}' > bad.json; run "$T/bad.json"
expect "invalid trusted file: exit code" "$RC" 1
expect "invalid trusted file: nothing published" "$(shas "$LIST")" "$before"

# revoked() looks at the union, not at the mirror's file.
put 10 a
# shellcheck disable=SC1090 # only the function, cut out of rings.sh
eval "$(sed -n '/^# revoked <kver>/,/^}/p' "$RINGS")"
revoked 7.3.5-1-pve 2 "" || { echo "FAIL: level 2 is revoked in KNOWN"; FAIL=1; }
! revoked 7.3.5-1-pve 9 "" || { echo "FAIL: level 9 is not revoked"; FAIL=1; }

# Only the trusted file, empty mirror, fresh state.
rm -rf "$LIST" "$LIST.minisig" "$STATE"; mkdir -p "$STATE"
run "$T/trusted.json"
expect "trusted only: exit code" "$RC" 0
expect "trusted only: published" "$(shas "$LIST")" "seq 2 entries c"

# The mirror goes back after a publish: the next sequence is above it.
rm -rf "$LIST" "$LIST.minisig" "$STATE"; mkdir -p "$STATE"
put 5 a; REVOCATIONS_REISSUE_DAYS=0 run
expect "reissue: first" "$(shas "$LIST")" "seq 6 entries a"
put 5 a; REVOCATIONS_REISSUE_DAYS=0 run
expect "mirror went back: exit code" "$RC" 0
expect "mirror went back: next sequence" "$(shas "$LIST")" "seq 7 entries a"

# revoke.sh keeps an entry that exists only in RINGS_REVOKED (checkout).
REV=$HERE/../revoke.sh
rm -rf "$LIST" "$LIST.minisig"
mkdir -p "$REPO/v1/7.3.5-1-pve"
name=$(hvpatch-tool module-name --kernel 7.3.5-1-pve --level 2)
echo dummy > "$REPO/v1/7.3.5-1-pve/$name.ko" # its sha256 starts with d
put 1 a
body 1 c > checkout.json
RINGS_REVOKED=$T/checkout.json bash "$REV" "$REPO" 7.3.5-1-pve 2 test > "$T/out" 2>&1; RC=$?
expect "revoke.sh: exit code" "$RC" 0
expect "revoke.sh: published list" "$(shas "$LIST")" "seq 2 entries acd"
expect "revoke.sh: RINGS_REVOKED" "$(shas "$T/checkout.json")" "seq 2 entries acd"
# No list on the mirror: start from RINGS_REVOKED.
rm -f "$LIST" "$LIST.minisig"; body 1 c > checkout.json
RINGS_REVOKED=$T/checkout.json bash "$REV" "$REPO" 7.3.5-1-pve 2 test > "$T/out" 2>&1; RC=$?
expect "revoke.sh without mirror list: exit code" "$RC" 0
expect "revoke.sh without mirror list: published list" "$(shas "$LIST")" "seq 2 entries cd"

[ "$FAIL" = 0 ] && echo "rings-revocations: ok"
exit "$FAIL"
