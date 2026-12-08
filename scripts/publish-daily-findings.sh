#!/bin/bash
# macOS LaunchAgent. Publish the reviewed day reports, then refresh the dashboard data files.
set -euo pipefail
umask 077
export GIT_TERMINAL_PROMPT=0 GIT_SSH_COMMAND='ssh -oBatchMode=yes -oConnectTimeout=10 -oForwardAgent=no -oClearAllForwardings=yes'
: "${FINDINGS_FIRST_DAY:?set the first UTC day to publish}"
: "${SECRETS_BLOCKLIST:?set the private blocklist path}"
[[ -r "$SECRETS_BLOCKLIST" && "$FINDINGS_FIRST_DAY" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]
trusted=$(cd "$(dirname "$0")/.." && pwd -P)
origin=git@github.com:caretak3r/attack-box.git
work=$(mktemp -d "${TMPDIR:-/tmp}/attackbox-daily.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
git clone --quiet --depth=1 --single-branch --branch main "$origin" "$work/repo"
cd "$work/repo"
# Never run new code from a remote checkout with the operator's SSH identity. Changed files install
# only when HEAD is signed by FINDINGS_SIGNER_FPR; otherwise the run stops until someone reinstalls them.
source "$trusted/scripts/trusted-sync.sh"
sync_trusted_code "$trusted" scripts/daily-findings.py scripts/export-findings-telemetry.py scripts/export-service-logs.py scripts/render-findings-readme.py scripts/scan-secrets.sh .githooks/pre-commit .githooks/pre-push
git config core.hooksPath "$trusted/.githooks"
git config commit.gpgsign true
# The VPS retains seven UTC dates, including today. Close missed days oldest first.
failed=0
for n in 6 5 4 3 2 1; do
  day=$(date -u -v-"${n}"d +%F)
  [[ "$day" < "$FINDINGS_FIRST_DAY" ]] && continue
  report="findings/$day/README.md"
  map="findings/$day/map.json"
  if [[ "$n" != 1 && -f "$map" && -f "$report" ]] && ! grep -q '^Partial day\.' "$report"; then continue; fi
  if ! python3 -I scripts/daily-findings.py "$day" "$@"; then failed=1; continue; fi
  git add -- "$report" "$map"
  if git diff --cached --quiet -- "$report" "$map"; then
    printf '%s UTC: already published\n' "$day"
  else
    git commit --only -m "docs(findings): close $day UTC" -- "$report" "$map"
    git push origin HEAD:refs/heads/main
  fi
done
# The site builds from these files, and every push to main deploys it. Nothing is committed unless both exports and the README render pass.
# findings/request-archive stays manual: its published days are immutable and reviewed before release.
data=(findings/telemetry.json findings/logs findings/README.md)
if python3 -I scripts/export-findings-telemetry.py "$@" &&
  python3 -I scripts/export-service-logs.py "$@" &&
  python3 -I scripts/render-findings-readme.py; then
  git add -- "${data[@]}"
  if git diff --cached --quiet -- "${data[@]}"; then
    echo 'dashboard data: already published'
  else
    git commit --only -m "chore(findings): refresh dashboard data through $(date -u +%F) UTC" -- "${data[@]}"
    git push origin HEAD:refs/heads/main
  fi
else
  echo 'dashboard data: export failed, nothing committed' >&2
  failed=1
fi
exit "$failed"
