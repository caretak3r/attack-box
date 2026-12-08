#!/usr/bin/env bash
# Tests trusted-sync.sh with a throwaway GnuPG key: a signed change installs, an unsigned or foreign-signed change does not.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT
export GNUPGHOME="$tmp/gnupg"; mkdir -m 700 "$GNUPGHOME"
gen() { gpg --batch --quiet --passphrase '' --quick-generate-key "$1 <$1@example.invalid>" ed25519 sign never; gpg --list-keys --with-colons "$1@example.invalid" | awk -F: '/^fpr/{print $10; exit}'; }
good=$(gen good); other=$(gen other)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
repo="$tmp/repo"; trusted="$tmp/trusted"
mkdir -p "$repo/scripts" "$trusted/scripts"
git -C "$repo" init -q; git -C "$repo" config user.name t; git -C "$repo" config user.email t@example.invalid
printf 'one\n' > "$repo/scripts/a.py"; printf 'run\n' > "$repo/scripts/b.sh"; chmod +x "$repo/scripts/b.sh"
commit() { git -C "$repo" add -A; git -C "$repo" -c user.signingkey="$1" commit -q -S -m "$2"; }
commit "$good" first
cp "$repo/scripts/a.py" "$repo/scripts/b.sh" "$trusted/scripts/"
# shellcheck source=trusted-sync.sh
source "$here/trusted-sync.sh"
cd "$repo"
fail() { echo "FAIL: $*" >&2; exit 1; }

FINDINGS_SIGNER_FPR=$good sync_trusted_code "$trusted" scripts/a.py scripts/b.sh >/dev/null || fail "identical files must pass"

printf 'two\n' > scripts/a.py; commit "$other" "foreign key"
FINDINGS_SIGNER_FPR=$good sync_trusted_code "$trusted" scripts/a.py scripts/b.sh 2>/dev/null && fail "foreign signature must be refused"
[[ $(<"$trusted/scripts/a.py") == one ]] || fail "refused run changed the trusted copy"
sync_trusted_code "$trusted" scripts/a.py scripts/b.sh 2>/dev/null && fail "an unset pin must refuse"

printf 'three\n' > scripts/a.py; printf 'run2\n' > scripts/b.sh; commit "$good" "pinned key"
FINDINGS_SIGNER_FPR=$good sync_trusted_code "$trusted" scripts/a.py scripts/b.sh >/dev/null || fail "pinned signature must install"
[[ $(<"$trusted/scripts/a.py") == three && $(<"$trusted/scripts/b.sh") == run2 ]] || fail "files not installed"
[[ -x "$trusted/scripts/b.sh" && ! -x "$trusted/scripts/a.py" ]] || fail "modes wrong"
[[ -z $(ls -A "$trusted/scripts" | grep -v -E '^(a.py|b.sh)$') ]] || fail "temp file left behind"

ln -sf a.py scripts/b.sh; commit "$good" "symlink"
FINDINGS_SIGNER_FPR=$good sync_trusted_code "$trusted" scripts/a.py scripts/b.sh 2>/dev/null && fail "a symlink must be refused"
echo "trusted-sync: ok"
