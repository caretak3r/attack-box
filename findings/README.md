# Peer journeys

Daily folders contain traffic totals for all outside peers. These case reports follow one anonymized TCP peer at a time. Each has a chronological ledger, not just a summary of a day.

| Case | Listener and observation | Report |
|---|---|---|
| A · November 26–27, 2026 | Ollama, TCP 11434. Ten discovery requests, three generations, and 30 chat requests. | [43-request journey](2026-11-27/ollama-prompt-journey.md) · [cleared prompt text](2026-11-27/cleared-prompts.json) |
| B · November 28, 2026 | OpenAI-compatible chat, TCP 4000. Eight size rejections and four synthetic successes. | [12-request journey](2026-11-28/chat-body-limit.md) |

[Read the cases in the Findings archive](https://silent.engineer/attack-box/findings/).

## What a case report includes

Report the observed host form and listener, request times in UTC, methods, safe paths, query presence, and response statuses. List the safe header names and values that distinguish requests. For retained bodies, show declared and retained sizes, body fields, model, message counts, and cleared excerpts. Distinguish absent fields from unknown values and bodies the gateway never retained. Keep raw captures, source addresses, credential values, private hostnames, and unreviewed free text out of public findings. Client-supplied headers and history are not proof of identity or execution.

## Request library

The [public request library](https://silent.engineer/attack-box/findings/prompt-library/) indexes every complete record in the reviewed capture snapshot. Select a UTC day and timestamp to read its projection and open the Markdown file. The ZIP contains the same individual files in date folders.

Bulk records include safe endpoint or probe labels, status, client family, and body state. The body projection lists approved fields and types. Only exact known benign prompt text is quoted. Operator and unknown-origin records have a withheld entry. The existing peer cases have separate, reviewed projections. Do not add their counts to the bulk records.

The snapshot starts on November 25, 2026. The November 24 report has totals only. The last capture day can be partial. No source can recover uncaptured requests or response bodies.

The [Git-tracked Markdown archive](https://github.com/caretak3r/attack-box/tree/findings-markdown/findings/request-markdown) is in this repository on the `findings-markdown` branch. It contains the same individual files as the matching ZIP snapshot, grouped by UTC date and request ID range.

The repository keeps the sanitized JSON snapshots in [`request-archive/`](request-archive/). `pnpm build` in `site/` verifies the snapshots and the approved case ledger digests before export. It generates the Markdown and ZIP for GitHub Pages. Daily aggregate publication does not refresh this snapshot.

To refresh it on the operator Mac, run this from the repository root. Set `ATTACKBOX_OWN_ADDRESSES` to the comma-separated operator and host addresses for the capture period first.

```sh
python3 scripts/request-archive.py collect \
  --archive-root "$HOME/.local/share/attackbox-evidence" \
  --out findings/request-archive \
  --own "$ATTACKBOX_OWN_ADDRESSES"
```

The collector keeps published dates that no longer exist in the Mac mirror. It preserves physical record IDs. When you add a known test address, the collector can replace the corresponding public metadata with a withheld entry. This does not erase previous copies. Review the sanitized output before publishing it. Do not copy the source archive to Git or the static site.
