#!/bin/bash
set -euo pipefail

ARCHIVE_ROOT="${ATTACKBOX_EVIDENCE_ARCHIVE:-$HOME/.local/share/attackbox-evidence}"
SSH="${ATTACKBOX_SSH:-ssh}"
REMOTE_ROOT="${ATTACKBOX_REMOTE_ROOT:-}"
REMOTE_HOST="attackbox"
# The archive holds raw requests, which carry personal data. Files older than this are deleted.
RETAIN_DAYS="${ATTACKBOX_EVIDENCE_RETAIN_DAYS:-90}"
[[ $RETAIN_DAYS =~ ^[1-9][0-9]*$ ]] || { echo "evidence-pull: ATTACKBOX_EVIDENCE_RETAIN_DAYS must be a positive integer" >&2; exit 2; }
# Without PATH (launchd), rsync is openrsync. Homebrew rsync 3.4 and later has the fixes against a hostile sender.
RSYNC=/opt/homebrew/bin/rsync

umask 077
mkdir -p "$ARCHIVE_ROOT"
# The rsync sandbox below matches resolved paths.
ARCHIVE_ROOT=$(cd "$ARCHIVE_ROOT" && pwd -P)
LOCK="$ARCHIVE_ROOT/.pull.pid"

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

# A symlink in the archive could steer an append onto another archive file. Nothing here creates one.
if [[ -n $(find "$ARCHIVE_ROOT" -type l -print -quit) ]]; then
	echo "evidence-pull: $ARCHIVE_ROOT holds a symlink; remove it before pulling" >&2
	exit 1
fi

kept="superseded/$(date -u +%Y%m%dT%H%M%SZ)-$$"
safe='^([A-Za-z0-9_-][A-Za-z0-9._-]*/)*[A-Za-z0-9_-][A-Za-z0-9._-]*$'
probe="$ARCHIVE_ROOT/.probe"

# The staging copy starts as an APFS clone of the archive, so rsync writes only what the host changed. It sits
# outside the home directory: under the sandbox below, rsync cannot enter a directory below one it may not read.
incoming=$(mktemp -d "$(getconf DARWIN_USER_TEMP_DIR)attackbox-pull.XXXXXX")
incoming=$(cd "$incoming" && pwd -P)
trap 'rm -rf "$incoming"; rm -f "$LOCK"' EXIT
if [[ -d $ARCHIVE_ROOT/var ]]; then
	cp -cRp "$ARCHIVE_ROOT/var" "$incoming/"
fi

# rsync and ssh parse what a possibly compromised host sends, so they run in a sandbox: writes only into the
# staging copy; in the home directory, reads only of the SSH config, the files it includes and the repo's .vultr
# key files; outbound connections only to port 22.
home=$(cd "$HOME" && pwd -P)
repo=$(cd "$(dirname "$0")/.." && pwd -P)
# ssh stops when it cannot read a file that its config includes.
# shortcut: Include lines of ~/.ssh/config only, not those inside included files.
n=0
includes=()
reads=
while IFS= read -r pattern; do
	case $pattern in
	"~/"*) pattern="$home/${pattern#"~/"}" ;;
	/*) ;;
	*) pattern="$home/.ssh/$pattern" ;;
	esac
	for f in $pattern; do
		if [[ -f $f ]]; then
			n=$((n + 1))
			includes+=(-D "INCLUDE$n=$(cd "$(dirname "$f")" && pwd -P)/$(basename "$f")")
			reads+=" (literal (param \"INCLUDE$n\"))"
		fi
	done
done < <(awk 'tolower($1) == "include" { for (i = 2; i <= NF; i++) print $i }' "$home/.ssh/config" 2>/dev/null)
rc=0
# The sandbox refuses getcwd() in the home directory, so rsync starts in the staging copy.
(cd "$incoming" && exec /usr/bin/sandbox-exec -D INCOMING="$incoming" -D HOME="$home" \
	-D SSH_CONFIG="$home/.ssh/config" -D SSH_FILES="$repo/.vultr" ${includes[@]+"${includes[@]}"} -p '(version 1)
(allow default)
(deny file-write*)
(allow file-write* (subpath (param "INCOMING")) (literal "/dev/null"))
(deny file-read-data (subpath (param "HOME")))
(allow file-read-data (subpath (param "INCOMING")) (literal (param "SSH_CONFIG")) (subpath (param "SSH_FILES"))'"$reads"')
(deny network-outbound)
(allow network-outbound (remote tcp "*:22") (literal "/private/var/run/mDNSResponder"))' \
	"$RSYNC" -rt --inplace --relative --max-size=256M --timeout=300 --info=skip1 -e "$SSH" \
	"$REMOTE_HOST:$REMOTE_ROOT/./var/lib/attackbox-public-capture/requests/" \
	"$REMOTE_HOST:$REMOTE_ROOT/./var/lib/attackbox-evidence/" \
	"$REMOTE_HOST:$REMOTE_ROOT/./var/log/attackbox-audit/" \
	"$REMOTE_HOST:$REMOTE_ROOT/./var/log/falco-events.jsonl" \
	"$incoming/") >&2 || rc=$?
# 24: a file vanished during the transfer, as log rotation does.
if ((rc == 24)); then
	rc=0
fi

# True when file $2 starts with every byte of file $1. macOS cmp -n reports EOF when the lengths differ,
# so compare $1 with a clone of $2 cut to the same length.
starts_with() {
	local have
	have=$(stat -f %z "$1")
	rm -f "$probe"
	(($(stat -f %z "$2") >= have)) && cp -c "$2" "$probe" &&
		dd if=/dev/null of="$probe" bs=1 seek="$have" 2>/dev/null && cmp -s "$1" "$probe"
}

# Prints append when the host copy extends the archived bytes. Otherwise prints how those bytes left this name:
# moved:<file> when another host file in the directory now starts with them (log rotation), dropped for a
# numbered rotation file, diverged for anything else.
classify() {
	local old=$1 new=$2 cand
	if starts_with "$old" "$new"; then
		echo append
		return
	fi
	for cand in "${new%/*}"/*; do
		if [[ -f $cand && $cand != "$new" && ${cand#"$incoming"/} =~ $safe ]] && starts_with "$old" "$cand"; then
			echo "moved:${cand#"$incoming"/}"
			return
		fi
	done
	if [[ $new =~ \.[0-9]+$ ]]; then
		echo dropped
	else
		echo diverged
	fi
}

# Decide every action before changing anything, so each decision sees the archive as it was.
rels=()
acts=()
rejected=0
while IFS= read -r -d '' new; do
	rel=${new#"$incoming"/}
	main="$ARCHIVE_ROOT/$rel"
	if [[ ! $rel =~ $safe || (-e $main && ! -f $main) ]]; then
		rejected=$((rejected + 1))
	elif [[ ! -e $main ]]; then
		rels+=("$rel")
		acts+=(new)
	elif [[ $(stat -f '%z %m' "$main") != "$(stat -f '%z %m' "$new")" ]]; then
		rels+=("$rel")
		acts+=("$(classify "$main" "$new")")
	fi
done < <(find "$incoming" -type f -print0)

files=0
bytes=0
diverged=0
failed=0
moved=()
for ((i = 0; i < ${#rels[@]}; i++)); do
	rel=${rels[i]}
	act=${acts[i]}
	main="$ARCHIVE_ROOT/$rel"
	new="$incoming/$rel"
	old="$ARCHIVE_ROOT/$kept/$rel"
	size=$(stat -f %z "$new")
	have=0
	case $act in
	new)
		mkdir -p "${main%/*}" && cp -cp "$new" "$main"
		;;
	append)
		have=$(stat -f %z "$main")
		tail -c "+$((have + 1))" "$new" >>"$main" && touch -r "$new" "$main"
		;;
	*)
		# The host no longer holds these archived bytes under this name: keep them unchanged, then take its copy.
		mkdir -p "${old%/*}" && [[ ! -e $old ]] && mv "$main" "$old" && chmod 0400 "$old" && cp -cp "$new" "$main"
		;;
	esac || {
		echo "evidence-pull: could not archive $rel" >&2
		failed=1
		continue
	}
	if [[ $act != append ]] || ((size > have)); then
		files=$((files + 1))
		bytes=$((bytes + size - have))
	fi
	case $act in
	diverged)
		diverged=$((diverged + 1))
		echo "evidence-pull: DIVERGED $rel: the host changed or cut bytes the archive already held; they are kept in $kept/$rel" >&2
		;;
	moved:*)
		moved+=("$rel" "${act#moved:}")
		;;
	esac
done

# Log rotation renamed these files on the host. Drop the kept copy only when the archive holds its bytes
# at the start of the continuation file.
for ((i = 0; i < ${#moved[@]}; i += 2)); do
	old="$ARCHIVE_ROOT/$kept/${moved[i]}"
	cont="$ARCHIVE_ROOT/${moved[i + 1]}"
	if [[ -f $cont ]] && starts_with "$old" "$cont"; then
		rm -f "$old"
	fi
done

rm -f "$probe"
# File times are host times (rsync -t). A host file older than the limit comes back on each pull and goes again.
pruned=$(find "$ARCHIVE_ROOT" -type f -mtime +"$RETAIN_DAYS" ! -name .pull.pid -print -delete | wc -l | tr -d ' ')
if ((pruned)); then
	echo "evidence-pull: deleted $pruned files older than $RETAIN_DAYS days" >&2
fi
if [[ -d $ARCHIVE_ROOT/superseded ]]; then
	find "$ARCHIVE_ROOT/superseded" -type d -empty -delete
fi
find "$ARCHIVE_ROOT" -type d -exec chmod 0700 {} +

held=0
if [[ -d $ARCHIVE_ROOT/$kept ]]; then
	held=$(find "$ARCHIVE_ROOT/$kept" -type f | wc -l | tr -d ' ')
fi
echo "$files files, $bytes bytes, $held kept in superseded, $diverged diverged"
if ((rejected)); then
	echo "evidence-pull: skipped $rejected host files with unsafe names" >&2
fi
if ((rc)); then
	exit "$rc"
fi
if ((failed)); then
	exit 1
fi
# 65 (EX_DATAERR), apart from the rsync codes: the host changed bytes that the archive already held.
if ((diverged)); then
	exit 65
fi
