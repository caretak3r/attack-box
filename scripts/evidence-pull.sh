#!/bin/bash
set -euo pipefail

ARCHIVE_ROOT="${ATTACKBOX_EVIDENCE_ARCHIVE:-$HOME/.local/share/attackbox-evidence}"
SSH="${ATTACKBOX_SSH:-ssh}"
REMOTE_ROOT="${ATTACKBOX_REMOTE_ROOT:-}"
REMOTE_HOST="attackbox"
LOCK="$ARCHIVE_ROOT/.pull.pid"

umask 077
mkdir -p "$ARCHIVE_ROOT"

# The lock holds the PID of its run. A killed run leaves its PID behind, and the next run takes the lock over.
# shortcut: two runs that take over one stale lock at the same moment can both run; launchd starts one run at a time.
if ! (set -o noclobber; echo $$ > "$LOCK") 2>/dev/null; then
	holder=$(cat "$LOCK" 2>/dev/null || true)
	if [[ $holder =~ ^[0-9]+$ ]] && kill -0 "$holder" 2>/dev/null; then
		echo "evidence-pull already running" >&2
		exit 1
	fi
	echo $$ > "$LOCK"
fi
trap 'rm -f "$LOCK"' EXIT

# --inplace keeps each archive file: the dashboard follows them with tail -F, which reads a replaced file again from its start.
files=0
bytes=0
while IFS= read -r line; do
	if [[ $line =~ ^sent\ ([0-9]+)\ bytes\ +received\ ([0-9]+)\ bytes ]]; then
		bytes=$((bytes + ${BASH_REMATCH[2]}))
	elif [[ $line != "" && $line != *"/"  && $line != "sending incremental file list" ]]; then
		files=$((files + 1))
	fi
done < <(rsync -av --inplace --relative -e "$SSH" \
	"$REMOTE_HOST:$REMOTE_ROOT/./var/lib/attackbox-public-capture/requests/" \
	"$REMOTE_HOST:$REMOTE_ROOT/./var/lib/attackbox-evidence/" \
	"$REMOTE_HOST:$REMOTE_ROOT/./var/log/attackbox-audit/" \
	"$REMOTE_HOST:$REMOTE_ROOT/./var/log/falco-events.jsonl" \
	"$ARCHIVE_ROOT/" 2>&1)

find "$ARCHIVE_ROOT" -type d -exec chmod 0700 {} +

echo "$files files, $bytes bytes"
