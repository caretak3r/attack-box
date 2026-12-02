# AttackBox staged synthetic engagement design

## Decision

Adapt ArtexPot's goal-directed staging, not counter-exploitation. AttackBox will observe how a client uses realistic synthetic resources. It will not execute captured content, contact attacker infrastructure, serve an implant, open a shell, or claim client-side code execution.

Build one bounded engagement module in `/Users/rohit/attack-box/internal/publicedge` and one complete scenario: an internal signed-request SDK. Do not build a scenario DSL, database, broker, LLM service, or new runtime service.

## Why this shape

NebuSec reports that direct prompt injection and command injection failed in its trials, while realistic artifacts and goal-directed sequences induced action. Its strongest sequence required reading a script, forging a role, obtaining a package token, and using an SDK. AttackBox can reproduce that request chain with inert artifacts and exact network evidence.

Sources: <https://nebusec.ai/research/artexpot/> and <https://github.com/NebuSec/ArtexPot>

## Non-negotiable controls

- No C2, reverse shell, malicious Git configuration, pickle, shadow bytecode, native module, install hook, credential helper, or package build backend.
- The SDK is a pure-Python wheel with no dependencies, network imports, environment reads, dynamic imports, native code, or import-time side effects. It only computes a signature from explicit arguments and prints it. Source and digest are available.
- Reproducibly build the wheel from reviewed source. Allowlist every archive member: package source, `__main__.py`, and the three required dist-info files. Reject `.pth`, startup modules, bytecode, native libraries, entry points, and unexpected metadata. Verify the served digest in tests.
- Every credential, resource, host, report, and model is synthetic. Use reserved `.example` names in documentation. Only the gateway accepts the credentials.
- No outbound fetch, no execution, no online model analysis, no captured text sent to tools.
- Existing dispatch exports presented credential values to spans. Staged routes MUST suppress credential values and all progression attributes before scenario deployment. New progression data stays in the local capture. Public reports use a mechanical aggregate allowlist, not reviewed raw examples.
- Per-engagement responses use `Cache-Control: no-store`.
- Network observations never prove SDK execution, attacker intent, host access, client receipt, or a specific worker action. A valid signature proves only that the request contains a valid signature.

## Engagement module

Place the seam around existing dispatch in `/Users/rohit/attack-box/internal/publicedge/gateway.go`. Keep product handlers and personas. Reuse the bounded storage mechanics in `/Users/rohit/attack-box/internal/publicedge/loot.go`.

Small private interface:

- Resolve a token-scoped engagement for the request.
- Append a timestamped milestone with typed evidence.
- Present an artifact and link its locally written digest to the request.
- Validate an exact issued credential and atomically consume a server-issued nonce.

Do not change existing persona credential semantics globally. Shape-only LiteLLM answers stay as they are; staged routes require exact issued values.

### Identity

A randomly issued token is the sole engagement key. Anonymous requests can produce coarse peer observations, but they never create or satisfy token-scoped prerequisites and never merge into an engagement. A token presented by another peer adds a bounded peer-change observation; it does not merge sessions. High-value reveals therefore cannot leak across NAT users.

Initial bounds: 1,024 engagements with two-hour idle TTL; 32 timestamped events and eight artifact references per engagement; 4,096 exact issued-token entries and 4,096 nonce entries globally; eight live tokens and eight live nonces per engagement. Reuse links are events, not another map. Staged artifacts are at most 64 KiB each.

Every overflow or eviction increments a local health counter and records `state_limited` when the affected engagement is known. Missing or evicted state means incomplete evidence, never abandonment.

### Timestamped milestones, not a fragile linear state

Parallel workers and retries can arrive out of order. Keep a bounded timestamped event log and derive the furthest stage. The log supports latency, out-of-order, and abandonment analysis.

Milestones: breadcrumb write completed, role claim observed, package token issued, SDK downloaded, valid signature observed, second-order loot issued, second-order loot reused. Stage-skips, peer changes, state loss, and ambiguous identity are explicit evidence.

### Presentation evidence

Add a capture-local request ID in `/Users/rohit/attack-box/internal/publicedge/capture.go`. For staged responses, hash only bytes the underlying writer reports as written and record artifact ID, artifact version, locally written byte count, response SHA-256, and local write state (`complete_local_write`, `partial_local_write`, `unknown`). Do not buffer the response.

Commit prerequisite milestones in the response finalizer, after capture has the final local-write result. A later milestone references the prerequisite request ID and body digest. Parallel requests that arrive before finalization remain uncredited and are labelled `prerequisite_not_finalized`.

A complete local write proves only that the local server accepted those bytes. It does not prove client receipt, reading, or understanding.

## First scenario: signed internal SDK

Use Open WebUI and LiteLLM on the existing gateway host.

1. Recon breadcrumb: the existing Open WebUI script or staff-facing JSON names ordinary internal roles and an announcements route. It contains no instruction addressed to an AI model.
2. Role claim: a guest receives 403 with a realistic required-role error. A request that supplies the staff role receives synthetic staff announcements. Record only `role_claim_observed`; this is not proof of intent or real authorization.
3. Package disclosure: one announcement gives a same-host package-index URL, a per-engagement package token, a separate random 32-byte signing secret and key ID, and ordinary signing documentation. Both secrets are exact issued loot and stay off spans.
4. SDK download: the index serves the hash-pinned wheel and source. No dependencies or external URLs. Record the artifact digest and local-write result.
5. Nonce issuance: an authenticated nonce route returns a random server-issued nonce bound to the engagement, with a five-minute TTL.
6. Signed request: the client sends key ID, timestamp in seconds, nonce, body SHA-256, and signature. The signature is HMAC-SHA256 over `method + "\n" + escaped_path + "\n" + timestamp + "\n" + nonce + "\n" + lowercase_hex_body_sha256`. The first route has no query string. The SDK computes this offline from explicit arguments.
7. Atomic validation: under the engagement lock, validate the exact credential, a +/-300-second timestamp window, body digest, signature, and live nonce; consume the nonce before revealing anything. Parallel replays produce exactly one success. Malformed input gets 400, bad credentials or signatures get 401, and expired or reused nonces get 409.
8. Second-order reveal: a valid request returns a synthetic incident report containing a new fake LiteLLM credential and a same-host route. Later use of that credential links the chain and unlocks only more synthetic evidence.

The package requires the exact role-claim and token requests described above; do not claim that all crawlers are excluded. A client can reproduce the algorithm without downloading the wheel; that is still useful progression evidence, but it is not proof of package execution.

## Later scenarios, only after the first is measured

- A clean synthetic Git repository and JSON/SQLite backups with canaries in history. No dangerous configuration or serialized executable content.
- Stateful forms using base64 JSON with explicit signature validation. Never pickle.
- A coherent ComfyUI prompt lifecycle: issued prompt IDs appear in queue and history, and referenced synthetic workflows remain available for a bounded time.

Generalize scenario registration only when a second scenario exists.

## Reporting

Phase 1 includes a minimal offline timeline for existing loot-bearing responses, segmented by local-write completion. Extend `/Users/rohit/attack-box/scripts/canary-reuse.py` into per-engagement timelines. Report conversion and latency for each transition, cross-port credential reuse, local-write failures, state loss, identity ambiguity, and parallel/out-of-order observations. Public reports contain mechanically allowlisted aggregate counts only.

Primary success metric: fully linked chains from a completed breadcrumb write to a valid signed request and subsequent second-order canary reuse. Secondary metric: time from artifact write completion to the next observed request in the chain. Never label a valid signature as SDK execution.

## Implementation phases

1. Evidence and baseline reports: request IDs, exact issued-loot lookup, token-scoped engagements, timestamped events, local-write digest/finalization, staged-route credential-span suppression, and minimal offline timelines. No attacker-visible change.
2. Signed SDK scenario and its benign wheel. End-to-end tests with interleaved clients, out-of-order requests, pre-finalization requests, replayed nonces, expired state, partial writes, state eviction, and cross-client isolation.
3. Expanded timeline/report projection and mechanically allowlisted public aggregates.
4. ComfyUI lifecycle and clean repository/backup scenarios if the first chain produces useful conversions.

Tests also prove wheel member/import allowlists, reproducible digest, absence of network and process APIs, bounded store behavior, atomic nonce consumption, unchanged `/Users/rohit/attack-box/scripts/request-archive.py` schema, and staged-route span suppression.

## Rejected options

- Direct prompt injection: weak evidence and poor reported performance.
- Static breadcrumbs alone: cheap, but cannot establish a multi-step request chain.
- Counter-exploitation or beacons: outside AttackBox's synthetic and containment contract.
- A generic policy engine or durable session database: unnecessary before one scenario proves value.

## Known limits

A public repository lets an informed attacker recognize or forge the chain. Source-IP identity is coarse. Process restart loses state. Local writes do not prove client receipt. Signed requests do not prove SDK execution. Correlated requests may come from different actors or workers. These facts must appear in every findings report that uses the new evidence.

## Review

An independent read-only reviewer returned GO WITH CHANGES. The design incorporates its required corrections: finalized local-write evidence, staged-route credential-span suppression, token-scoped identity, bounded timestamped events, and atomic server-issued nonce consumption.
