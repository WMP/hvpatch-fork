#!/usr/bin/env bash
# Revoke a published module: nodes stop loading it, and nodes that run it
# put the highest cached level below it back (or unload it) on their next
# `hvpatch apply` (the timer).
#
# usage: revoke.sh <repo-root> <kver> <level> <reason>
#
# Updates <repo>/v1/revoked.json (sequence + 1) and signs it with
# MANIFEST_KEY (hvpatch-tool key) or MINISIGN_KEY (minisign). Then publish a
# fixed level, or point the rings at a level that is not revoked.
#
# With the unattended pipeline (docs/pipeline.md) this is only safe once the
# revocation is in rings/revoked.json in the checkout (committed). A run
# against the mirror alone can be overwritten by a publish that runs at the
# same time (rsync --delete), and the entry is then lost.
#
#   RINGS_REVOKED=<path>   also write the new list there (unsigned, same
#                          format; atomic). Use <checkout>/rings/revoked.json
#                          and commit it (pull request).
source "$(dirname "$0")/lib.sh"
REPO=${1:?usage: revoke.sh <repo-root> <kver> <level> <reason>}; KVER=${2:?kver}; LEVEL=${3:?level}; REASON=${4:?reason}
require hvpatch-tool
NAME=$(hvpatch-tool module-name --kernel "$KVER" --level "$LEVEL")
KO="$REPO/v1/$KVER/$NAME.ko"
regular "$KO"
LIST="$REPO/v1/revoked.json"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
[ -f "$LIST" ] && cp "$LIST" "$TMP/revoked.json"
# Keep entries that exist only in the checkout; without a mirror list, start from them.
if [ -n "${RINGS_REVOKED:-}" ] && [ -f "$RINGS_REVOKED" ]; then
  if [ -f "$TMP/revoked.json" ]; then
    hvpatch-tool merge-revocations --list "$TMP/revoked.json" --from "$RINGS_REVOKED" >/dev/null
  else
    hvpatch-tool check-revocations --list "$RINGS_REVOKED" >/dev/null
    cp "$RINGS_REVOKED" "$TMP/revoked.json"
  fi
fi
hvpatch-tool revoke --list "$TMP/revoked.json" --module "$KO" --kernel "$KVER" --level "$LEVEL" --reason "$REASON"
publish_revocations "$TMP/revoked.json" "$LIST"
SEQ=$REVOCATIONS_SEQUENCE
log "revoked $KVER level $LEVEL (list sequence $SEQ)"
if [ -n "${RINGS_REVOKED:-}" ]; then
  cp "$TMP/revoked.json" "$RINGS_REVOKED.tmp" && mv "$RINGS_REVOKED.tmp" "$RINGS_REVOKED" || die "cannot write $RINGS_REVOKED"
  log "wrote $RINGS_REVOKED: commit it (pull request) so the pipeline keeps the revocation"
else
  log "WARNING: with the unattended pipeline this revocation can be lost if a publish runs at the same time."
  log "WARNING: set RINGS_REVOKED=<checkout>/rings/revoked.json and commit that file, or commit $LIST as rings/revoked.json"
fi
