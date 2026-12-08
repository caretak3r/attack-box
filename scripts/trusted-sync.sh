# shellcheck shell=bash
# Sourced by publish-daily-findings.sh from the trusted install; never run from a clone.
# sync_trusted_code TRUSTED_DIR FILE...   (cwd: the fresh clone)
# A file that differs from the trusted copy is installed only when the clone's HEAD commit
# carries a good signature from the pinned key. That signature covers the whole tree, so a
# push without the key (a stolen token, a bad merge) cannot change what the job runs.
# This file is the trust root and is not in the list it syncs: reinstall it by hand.
sync_trusted_code() {
  local trusted=$1 file tmp stale=()
  shift
  for file in "$@"; do
    if [[ ! -f "$file" || -L "$file" ]]; then
      echo "Publisher code missing: $file" >&2
      return 1
    fi
    cmp -s "$trusted/$file" "$file" || stale+=("$file")
  done
  ((${#stale[@]})) || return 0
  if [[ -z "${FINDINGS_SIGNER_FPR:-}" || "$(git log -1 --format='%G? %GF')" != "G $FINDINGS_SIGNER_FPR" ]]; then
    echo "Publisher code changed and HEAD is not signed by the pinned key: review and reinstall ${stale[*]}" >&2
    return 1
  fi
  for file in "${stale[@]}"; do
    tmp=$(mktemp "$trusted/$file.XXXXXXXX")
    cp -- "$file" "$tmp"
    if [[ -x "$file" ]]; then chmod 700 "$tmp"; else chmod 600 "$tmp"; fi
    mv -f -- "$tmp" "$trusted/$file"
    echo "Installed $file from signed commit $(git rev-parse --short HEAD)"
  done
}
