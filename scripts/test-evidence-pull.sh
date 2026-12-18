#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

FIXTURE="$(mktemp -d)"
# The real archive lives in the home directory, where the rsync sandbox denies reads; so does this one.
ARCHIVE="$(mktemp -d "$HOME/.attackbox-pull-test.XXXXXX")"
OUTSIDE="$(mktemp -d)"
SCRATCH="$(mktemp -d)"
LOCK_TEST="$(mktemp -d)"
FAKE_SSH="$(mktemp)"
ERR="$(mktemp)"
# The sandbox must stop the host side from reading the home directory. This file is the proof.
CANARY="$(mktemp "$HOME/.attackbox-pull-test.XXXXXX")"
trap 'rm -rf "$FIXTURE" "$ARCHIVE" "$OUTSIDE" "$SCRATCH" "$LOCK_TEST" "$FAKE_SSH" "$ERR" "$CANARY"' EXIT
echo "canary-secret" > "$CANARY"

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

# A hostile host: before it acts as the rsync server, it writes outside its staging copy (the working directory)
# and copies a home-directory file into that copy, which the pull then archives.
cat > "$FAKE_SSH" <<EOSSH
#!/bin/bash
echo escaped 2>/dev/null > "$OUTSIDE/escaped"
echo escaped 2>/dev/null > "$ARCHIVE/escaped"
cat "$CANARY" 2>/dev/null > leak
shift
PATH="/opt/homebrew/bin:\$PATH" exec "\$@"
EOSSH
chmod +x "$FAKE_SSH"

export ATTACKBOX_REMOTE_ROOT="$FIXTURE"
export ATTACKBOX_EVIDENCE_ARCHIVE="$ARCHIVE"
export ATTACKBOX_SSH="$FAKE_SSH"
# The fixture uses fixed 2026 file times; keep them inside retention until the retention case below.
export ATTACKBOX_EVIDENCE_RETAIN_DAYS=3650

# launchd runs the pull with /bin/bash and the system tools; so does this test.
pull() {
	rc=0
	out=$(/bin/bash scripts/evidence-pull.sh 2>"$ERR") || rc=$?
}

# Each change gets a new host time, as a real writer gives it; rsync compares whole seconds.
step=0
touch_host() {
	step=$((step + 1))
	touch -t "$((202611280000 + step))" "$@"
}

requests=var/lib/attackbox-public-capture/requests
shipper=var/lib/attackbox-evidence/shipper
spans=var/lib/attackbox-evidence/public-otel
audit=var/log/attackbox-audit
falco=var/log/falco-events.jsonl
mkdir -p "$FIXTURE/$requests" "$FIXTURE/$shipper" "$FIXTURE/$spans" "$FIXTURE/$audit"
echo "test-capture-27" > "$FIXTURE/$requests/capture-20261127.jsonl"
echo "test-capture-28" > "$FIXTURE/$requests/capture-20261128.jsonl"
printf 'test-capture-29a\ntest-capture-29b\n' > "$FIXTURE/$requests/capture-20261129.jsonl"
echo "test-evidence" > "$FIXTURE/$shipper/events-20261128.jsonl"
echo "test-span-1" > "$FIXTURE/$spans/traces.jsonl"
echo "test-falco-1" > "$FIXTURE/$falco"
echo "test-audit-3333" > "$FIXTURE/$audit/events.jsonl.3"
touch_host "$FIXTURE/$audit/events.jsonl.3"
echo "test-audit-222" > "$FIXTURE/$audit/events.jsonl.2"
touch_host "$FIXTURE/$audit/events.jsonl.2"
echo "test-audit-11" > "$FIXTURE/$audit/events.jsonl.1"
touch_host "$FIXTURE/$audit/events.jsonl.1"
echo "test-audit-0" > "$FIXTURE/$audit/events.jsonl"
touch_host "$FIXTURE/$audit/events.jsonl"

pull
((rc == 0)) || fail "first pull exited $rc: $(cat "$ERR")"
for f in "$requests/capture-20261128.jsonl" "$shipper/events-20261128.jsonl" "$spans/traces.jsonl" "$falco" \
	"$audit/events.jsonl" "$audit/events.jsonl.3"; do
	cmp -s "$FIXTURE/$f" "$ARCHIVE/$f" || fail "$f not archived"
done
[[ $(stat -f %Lp "$ARCHIVE/var") == 700 ]] || fail "archive directories are not private"
[[ $out == *files*bytes* ]] || fail "no summary: $out"
[[ $out != *test-* ]] || fail "the summary prints captured content"

# A file that the host deletes stays in the archive.
rm "$FIXTURE/$requests/capture-20261128.jsonl"
pull
((rc == 0)) || fail "pull after a host delete exited $rc"
[[ -f $ARCHIVE/$requests/capture-20261128.jsonl ]] || fail "a file deleted on the host left the archive"

# The dashboard follows archive files by name: growth must append to the same file, not replace it.
followed="$ARCHIVE/$shipper/events-20261128.jsonl"
inode=$(stat -f %i "$followed")
echo "test-more" >> "$FIXTURE/$shipper/events-20261128.jsonl"
touch_host "$FIXTURE/$shipper/events-20261128.jsonl"
pull
((rc == 0)) || fail "append pull exited $rc: $(cat "$ERR")"
[[ $(stat -f %i "$followed") == "$inode" ]] && cmp -s "$FIXTURE/$shipper/events-20261128.jsonl" "$followed" ||
	fail "growth replaced the followed file"

# Collector rotation: the host renames the file after it wrote more, and starts a new one. No alarm, no extra copy.
backup="$spans/traces-2026-11-29T00-00-00.000.jsonl"
mv "$FIXTURE/$spans/traces.jsonl" "$FIXTURE/$backup"
echo "test-span-2" >> "$FIXTURE/$backup"
echo "test-span-3-new-stream" > "$FIXTURE/$spans/traces.jsonl"
touch_host "$FIXTURE/$backup" "$FIXTURE/$spans/traces.jsonl"
pull
((rc == 0)) || fail "collector rotation exited $rc: $(cat "$ERR")"
cmp -s "$FIXTURE/$backup" "$ARCHIVE/$backup" && cmp -s "$FIXTURE/$spans/traces.jsonl" "$ARCHIVE/$spans/traces.jsonl" ||
	fail "rotated span files differ from the host"
[[ ! -e $ARCHIVE/superseded ]] || fail "rotation kept a copy of bytes that the archive already holds"
! grep -q DIVERGED "$ERR" || fail "collector rotation reported as divergence"

# Audit rotation: .2 -> .3 (the old .3 leaves the host), .1 -> .2, events.jsonl -> .1, new events.jsonl.
mv "$FIXTURE/$audit/events.jsonl.2" "$FIXTURE/$audit/events.jsonl.3"
mv "$FIXTURE/$audit/events.jsonl.1" "$FIXTURE/$audit/events.jsonl.2"
mv "$FIXTURE/$audit/events.jsonl" "$FIXTURE/$audit/events.jsonl.1"
echo "test-audit-new" > "$FIXTURE/$audit/events.jsonl"
touch_host "$FIXTURE/$audit/events.jsonl"
pull
((rc == 0)) || fail "audit rotation exited $rc: $(cat "$ERR")"
for n in "" .1 .2 .3; do
	cmp -s "$FIXTURE/$audit/events.jsonl$n" "$ARCHIVE/$audit/events.jsonl$n" || fail "audit chain differs at events.jsonl$n"
done
kept=$(find "$ARCHIVE/superseded" -type f)
[[ $kept == */$audit/events.jsonl.3 && $(cat "$kept") == test-audit-3333 ]] || fail "audit rotation lost the oldest file"
! grep -q DIVERGED "$ERR" || fail "audit rotation reported as divergence"

# Tampering: the host cuts a capture file. The archive keeps the cut bytes and reports it.
cp "$FIXTURE/$requests/capture-20261129.jsonl" "$SCRATCH/capture"
printf 'test-capture-29a\n' > "$FIXTURE/$requests/capture-20261129.jsonl"
touch_host "$FIXTURE/$requests/capture-20261129.jsonl"
pull
((rc == 65)) || fail "a cut file exited $rc, want 65: $(cat "$ERR")"
grep -q "DIVERGED $requests/capture-20261129.jsonl" "$ERR" || fail "a cut file was not reported"
cmp -s "$SCRATCH/capture" "$(find "$ARCHIVE/superseded" -path "*/$requests/capture-20261129.jsonl")" ||
	fail "the archive lost the bytes the host cut"
cmp -s "$FIXTURE/$requests/capture-20261129.jsonl" "$ARCHIVE/$requests/capture-20261129.jsonl" ||
	fail "the archive does not show the host copy"

# Tampering: the host edits bytes in place and keeps the size.
cp "$FIXTURE/$falco" "$SCRATCH/falco"
echo "test-falco-X" > "$FIXTURE/$falco"
touch_host "$FIXTURE/$falco"
pull
((rc == 65)) || fail "an edited file exited $rc, want 65: $(cat "$ERR")"
grep -q "DIVERGED $falco" "$ERR" || fail "an edited file was not reported"
cmp -s "$SCRATCH/falco" "$(find "$ARCHIVE/superseded" -path "*/$falco")" || fail "the archive lost the edited bytes"

# A rename on the host adds the new name; the archived file stays.
mv "$FIXTURE/$requests/capture-20261127.jsonl" "$FIXTURE/$requests/capture-20261126.jsonl"
pull
((rc == 0)) || fail "rename pull exited $rc"
[[ $(cat "$ARCHIVE/$requests/capture-20261127.jsonl") == test-capture-27 && -f $ARCHIVE/$requests/capture-20261126.jsonl ]] ||
	fail "a host rename changed the archive"

# Symlinks from the host never reach the archive and never change an archived file.
cp "$ARCHIVE/$shipper/events-20261128.jsonl" "$SCRATCH/events"
rm "$FIXTURE/$shipper/events-20261128.jsonl"
ln -s /etc/hosts "$FIXTURE/$shipper/events-20261128.jsonl"
ln -s "$HOME" "$FIXTURE/var/lib/attackbox-evidence/home"
pull
((rc == 0)) || fail "symlink pull exited $rc: $(cat "$ERR")"
[[ -z $(find "$ARCHIVE" -type l) ]] || fail "a host symlink reached the archive"
cmp -s "$SCRATCH/events" "$ARCHIVE/$shipper/events-20261128.jsonl" || fail "a host symlink changed an archived file"

# Host file names outside the safe set are skipped and counted.
echo "test-odd" > "$FIXTURE/var/lib/attackbox-evidence/odd name.jsonl"
echo "test-hidden" > "$FIXTURE/var/lib/attackbox-evidence/.hidden.jsonl"
pull
((rc == 0)) || fail "unsafe-name pull exited $rc"
[[ ! -e "$ARCHIVE/var/lib/attackbox-evidence/odd name.jsonl" && ! -e $ARCHIVE/var/lib/attackbox-evidence/.hidden.jsonl ]] ||
	fail "an unsafe host name reached the archive"
grep -q "unsafe names" "$ERR" || fail "skipped names were not reported"

# Retention deletes archive files older than the limit and keeps newer ones.
echo "old" > "$ARCHIVE/$requests/capture-20000101.jsonl"
mkdir -p "$ARCHIVE/superseded/old"
echo "old" > "$ARCHIVE/superseded/old/capture.jsonl"
touch -t 200001010000 "$ARCHIVE/$requests/capture-20000101.jsonl" "$ARCHIVE/superseded/old/capture.jsonl"
pull
[[ ! -e $ARCHIVE/$requests/capture-20000101.jsonl && ! -e $ARCHIVE/superseded/old ]] || fail "retention kept an expired file"
[[ -f $ARCHIVE/$requests/capture-20261127.jsonl ]] || fail "retention deleted a file inside the limit"
grep -q "deleted 2 files older than 3650 days" "$ERR" || fail "retention did not report the deletion: $(cat "$ERR")"

[[ ! -e $OUTSIDE/escaped && ! -e $ARCHIVE/escaped ]] || fail "the host side wrote outside its staging directory"
[[ -e $ARCHIVE/leak ]] && ! grep -q canary-secret "$ARCHIVE/leak" || fail "the host side read the home directory"

export ATTACKBOX_EVIDENCE_ARCHIVE="$LOCK_TEST"
sleep 30 &
holder=$!
echo "$holder" > "$LOCK_TEST/.pull.pid"
if /bin/bash scripts/evidence-pull.sh >/dev/null 2>"$ERR" || ! grep -q "already running" "$ERR"; then
	fail "a second run did not stop at the lock"
fi

# A killed run leaves its lock behind; the next run must take it over.
kill "$holder"
wait "$holder" 2>/dev/null || true
if ! /bin/bash scripts/evidence-pull.sh >/dev/null 2>"$ERR" || [[ -e $LOCK_TEST/.pull.pid ]]; then
	fail "a stale lock was not taken over: $(cat "$ERR")"
fi

echo "all tests passed"
