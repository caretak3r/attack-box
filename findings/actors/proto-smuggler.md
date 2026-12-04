# Actor-ProtoSmuggler · React Server Components Prototype-Pollution RCE Attacker

## Dossier Summary

| Field | Observed Value |
|---|---|
| **Actor Nickname** | `Actor-ProtoSmuggler` |
| **Anonymized ID** | `actor-30a73cc272` |
| **First Seen (UTC)** | `2026-11-25T22:17:18Z` |
| **Last Seen (UTC)** | `2026-12-04T14:20:03Z` |
| **Active UTC Days** | `2026-11-25`, `2026-11-26`, `2026-12-01`, `2026-12-02`, `2026-12-03`, `2026-12-04` |
| **Total Requests** | `73` (`68` HTTP `404`, `4` HTTP `405`, `1` HTTP `200`) |
| **Target Ports & Personas** | `:80` HTTP Edge (53), `:443` HTTPS Edge (8), `:8080` LocalAI Gateway (7), `:3000` Open WebUI (5) |
| **Primary Threat Class** | React Server Components (RSC) Flight Prototype-Pollution RCE |
| **Containment Result** | `0` executions — all 73 requests received synthetic responses (`68` HTTP `404`, `4` HTTP `405`, `1` HTTP `200`) |

> Summary metrics refreshed through 2026-12-04 UTC from the full capture. The journey and walkthrough below describe the original window, 2026-11-25 to 2026-11-26 (19 Flight exploit requests). Most later requests are plain `GET` requests to unmatched paths (44 of 54).

## Executive Profile & Reasoning

`Actor-ProtoSmuggler` is an automated opportunistic exploit sprayer targeting **React Server Components (RSC) / Next.js Flight deserialization vulnerabilities** across standard web and AI application ports. Rather than running reconnaissance or querying LLM APIs first, the actor immediately fires a multipart form payload (`POST /`) crafted to abuse prototype-chain resolution (`$1:__proto__:then` and `$1:constructor:constructor`) inside vulnerable Node.js / React Flight parsers.

Why target an AI honeypot? Self-hosted AI dashboards, chat frontends (like Open WebUI on `:3000`), and reverse-proxied AI gateways on `:80`, `:443`, and `:8080` are frequently built on Next.js or Node.js web stacks. By spraying the same compact multipart payload across every open web port over a 24-hour window, the attacker hopes to land an instant shell callback on any unpatched frontend without spending time fingerprinting the backend. Because AttackBox's public gateway is written in Go and serves strictly synthetic responses, the payload never touches a JavaScript runtime and every attempt receives HTTP `404`.

## Attack Journey

```mermaid
sequenceDiagram
    accTitle: Actor-ProtoSmuggler 24-hour RSC exploit spray
    accDescr: The actor sent 19 multipart POST requests containing React Flight prototype-pollution payloads across ports 443, 80, 8080, and 3000 over 24 hours. All 19 received synthetic HTTP 404 with zero execution.
    participant A as Actor-ProtoSmuggler
    participant G as AttackBox Public Gateway
    Note over A,G: Nov 25 22:17 UTC — Initial TLS & HTTP spray
    A->>G: POST / (:443, :80) · multipart React Flight $1:__proto__:then payload
    G-->>A: HTTP 404 (synthetic, Go handler — no JS parser)
    Note over A,G: Nov 26 01:07–22:10 UTC — Periodic multi-port retries
    A->>G: 17x POST / across :8080 (6), :80 (5), :443 (5), :3000 (1)
    G-->>A: HTTP 404 · 0 executions · 0 outbound connections
```

## Phase-by-Phase Walkthrough (Beginning → End)

### Phase 1: Initial Edge Spray (`2026-11-25 22:17–22:46 UTC`)
- **`2026-11-25T22:17:18Z` (`:443`)** and **`2026-11-25T22:46:39Z` (`:80`)**: The actor sent `POST` requests to the root path (`/unmatched`, probe class `root`) advertising a standard Windows Chrome `User-Agent` (`Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36`).
- Each request carried a `multipart/form-data` body (`WebKitFormBoundaryx8jO2oVc6SWP3Sad`) with two parts (`name="0"` and `name="1"`):

```text
Content-Disposition: form-data; name="0"

{"then":"$1:__proto__:then","status":"resolved_model","reason":-1,
 "value":"{\"then\":\"$B1337\"}",
 "_response":{"_prefix":"<Node.js child_process shell-callback attempt to [redacted-ip]:12323>",
 "_formData":{"get":"$1:constructor:constructor"}}}

Content-Disposition: form-data; name="1"

"$@0"
```

- **How the technique works:** In vulnerable React Flight / Server Action deserializers, a circular reference (`$@0`) paired with `$1:__proto__:then` and `$1:constructor:constructor` tricks the server into resolving `Function` constructor references and evaluating attacker-controlled `_prefix` JavaScript via `child_process`.

### Phase 2: Persistent Multi-Port Retries (`2026-11-26 01:07–22:10 UTC`)
- Over the next 21 hours, `Actor-ProtoSmuggler` repeatedly re-fired the exact same payload across `:8080` (6 times), `:80` (5 more times), `:443` (5 more times), and `:3000` (1 time), spacing attempts roughly 20–120 minutes apart.
- Even though every single request returned HTTP `404`, the scanner did not adapt or probe any other paths — classic behavior of a fire-and-forget internet-wide CVE sprayer waiting for an out-of-band callback.

## Defensive Takeaways & Detection Signals

1. **Patch React & Next.js Server Actions promptly:** Upgrade to patched React Flight / Next.js releases that reject `__proto__`, `constructor`, and prototype-chain traversal in Server Action form payloads.
2. **WAF & edge signature:** Alert immediately on `multipart/form-data` bodies containing `$1:__proto__:then`, `constructor:constructor`, or `"status":"resolved_model"` on root `POST /` routes.
3. **Strict container egress filtering:** Even if a Node.js frontend were compromised, blocking arbitrary outbound TCP egress (as AttackBox enforces via `CONTAINER-EGRESS-BLOCK` nftables rules) prevents outbound shell callbacks from succeeding.
