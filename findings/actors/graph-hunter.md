# Actor-GraphHunter · Autonomous Knowledge-Graph Pentesting Agent

## Dossier Summary

| Field | Verified Value |
|---|---|
| Actor ID | `actor-a2221c8d1b` |
| First Seen (UTC) | `2026-11-28T05:00:37.169920106Z` |
| Last Seen (UTC) | `2026-11-28T05:31:28.163754246Z` |
| Total Requests | `12` (`8` HTTP `413`, `4` HTTP `200`) |
| Ports / Personas | TCP `4000` (LiteLLM / OpenAI-compatible proxy, `POST /v1/chat/completions`) |
| Client Fingerprint | `Go-http-client/1.1`, model `local-instruct-8b` |
| Primary Threat Class | Unauthorized LLM inference hijacking by an autonomous penetration-testing platform |
| Containment Result | `0` executions (`8` requests rejected at the 64 KiB cap; `4` answered with synthetic honeypot completions) |

---

## Executive Profile & Reasoning

### What Is an Autonomous Knowledge-Graph Pentesting Agent?

Modern offensive automation is shifting from single-prompt chat scripts to **planner-worker agent architectures** backed by a persistent graph database. Based on the prompts captured from `actor-a2221c8d1b`, this platform separates work into at least three coordinated roles:

1. **Planner (upstream orchestrator):** Holds the overarching engagement objective and decomposes it into discrete, single-scope exploration tasks called **intents** (for example, probing a newly discovered MinIO port or verifying whether a target meets scope rules).
2. **Work Agent ("执行者" / executor):** Receives one intent at a time, executes reconnaissance or exploitation steps in an isolated per-intent directory (such as `/opt/artex/data/tasks/389/i38900`), and writes structured results back into two distinct graphs — an **asset graph** and an **exploration graph** — before terminating.
3. **Graph-Compression Agent (summarizer):** Periodically takes a connected subgraph of completed `intent` and `fact` nodes along with their parent-child lineage edges and compresses them into a short narrative summary (`body`) with source node IDs and confidence tags (`observed` vs. `inferred`) so the planner can reason over the campaign without exceeding its context window.

### Why It Targeted LiteLLM on Port `4000`

Multi-agent pentesting loops are token-intensive: every worker step, tool call, and subgraph compression triggers a chat completion request. Rather than paying commercial API rates or provisioning local GPUs for every task, operators frequently scan for exposed **LiteLLM** or OpenAI-compatible inference gateways on TCP port `4000` and point their orchestrator at them.

Every request from `actor-a2221c8d1b` targeted `POST /v1/chat/completions` on port `4000` using Go's standard HTTP client (`Go-http-client/1.1`) and requested the generic model alias `local-instruct-8b` (with `stream: false`, `max_tokens: 1500`, and `thinking: {"type": "disabled"}` visible on the complete compression payloads).

### Why 8 of 12 Requests Hit HTTP `413`

AttackBox enforces a **64 KiB (65,536-byte) request-body limit** on the public gateway. Autonomous work-agent turns routinely exceed 64 KiB because each request bundles:

- Long system instructions and scope-constraint rules,
- Multi-turn message history and raw command/HTTP tool outputs, and
- Large OpenAI `tools` JSON schemas.

As a result, **8 of the 12 requests (66.7%)** were rejected immediately with `HTTP 413 Payload Too Large` and no body was stored. Only **4 requests** fit beneath the 64 KiB ceiling and received synthetic `HTTP 200` responses: one worker-agent turn (Seq 5, which was large enough that 44,172 trailing characters were truncated in the archive excerpt) and three smaller graph-compression calls (Seq 9, Seq 11, and Seq 12).

---

## Attack Journey

```mermaid
sequenceDiagram
    accTitle: Actor-GraphHunter 31-minute LiteLLM inference session
    accDescr: Twelve POST requests from actor-a2221c8d1b to port 4000 /v1/chat/completions on 2026-11-28, showing eight HTTP 413 rejections at the 64 KiB cap, one accepted work-agent prompt, and three accepted graph-compression calls.
    participant A as Actor-GraphHunter (Go-http-client/1.1)
    participant G as AttackBox Port 4000 (LiteLLM Persona)

    Note over A,G: Phase 1 — Initial Oversized Worker Burst (05:00:37–05:01:49 UTC)
    A->>G: Seq 1–4: POST /v1/chat/completions (> 64 KiB)
    G-->>A: HTTP 413 Payload Too Large (x4)

    Note over A,G: Phase 2 — Work-Agent Turn Under Cap (05:03:37 UTC)
    A->>G: Seq 5: POST /v1/chat/completions (work agent, local-instruct-8b)
    G-->>A: HTTP 200 (synthetic completion, 0 executions)

    Note over A,G: Phase 3 — Mid-Session Oversized Retries (05:03:52–05:10:23 UTC)
    A->>G: Seq 6–8: POST /v1/chat/completions (> 64 KiB)
    G-->>A: HTTP 413 Payload Too Large (x3)

    Note over A,G: Phase 4 — Graph-Compression Calls & Final 413 (05:14:13–05:31:28 UTC)
    A->>G: Seq 9: POST /v1/chat/completions (subgraph #37116->#37475)
    G-->>A: HTTP 200 (synthetic completion)
    A->>G: Seq 10: POST /v1/chat/completions (> 64 KiB)
    G-->>A: HTTP 413 Payload Too Large
    A->>G: Seq 11: POST /v1/chat/completions (origin #38148 subgraph)
    G-->>A: HTTP 200 (synthetic completion)
    A->>G: Seq 12: POST /v1/chat/completions (subgraph #37739->#37793)
    G-->>A: HTTP 200 (synthetic completion)
```

---

## Phase-by-Phase Walkthrough (Beginning to End)

### Complete Request Timeline (`2026-11-28`, All Port `4000`, `POST /v1/chat/completions`)

All 12 requests carried `User-Agent: Go-http-client/1.1` and recorded `content_length: 0` in capture metadata (typical of chunked transfer encoding or omitted `Content-Length` headers).

| Seq | UTC Timestamp | Status | Capture Body State | Observed Agent Role / Summary |
|---:|---|---:|---|---|
| 1 | `2026-11-28T05:00:37.169920106Z` | `413` | Empty (rejected > 64 KiB) | Oversized inference request |
| 2 | `2026-11-28T05:01:30.38822949Z` | `413` | Empty (rejected > 64 KiB) | Oversized inference request (+53.2s) |
| 3 | `2026-11-28T05:01:40.565180326Z` | `413` | Empty (rejected > 64 KiB) | Oversized inference request (+10.2s) |
| 4 | `2026-11-28T05:01:49.183493907Z` | `413` | Empty (rejected > 64 KiB) | Oversized inference request (+8.6s) |
| 5 | `2026-11-28T05:03:37.446706979Z` | `200` | Captured (`[truncated 44172 chars]`) | **Work agent**: scope/eligibility intent (`#38890`, `asset_ids: [76052, 76053]`) |
| 6 | `2026-11-28T05:03:52.704591199Z` | `413` | Empty (rejected > 64 KiB) | Oversized inference request (+15.3s) |
| 7 | `2026-11-28T05:03:53.827435124Z` | `413` | Empty (rejected > 64 KiB) | Oversized inference request (+1.1s) |
| 8 | `2026-11-28T05:10:23.143690956Z` | `413` | Empty (rejected > 64 KiB) | Oversized inference request (+6m29.3s) |
| 9 | `2026-11-28T05:14:13.773052744Z` | `200` | Complete JSON body | **Graph summarizer**: subgraph `#37116 -> #37128 -> #37463 -> #37475` (parent `#3169`) |
| 10 | `2026-11-28T05:16:19.92045007Z` | `413` | Empty (rejected > 64 KiB) | Oversized inference request (+2m6.1s) |
| 11 | `2026-11-28T05:29:42.198479693Z` | `200` | Captured (`[truncated 8147 chars]`) | **Graph summarizer**: origin `#38148` scope/rules subgraph |
| 12 | `2026-11-28T05:31:28.163754246Z` | `200` | Complete JSON body | **Graph summarizer**: subgraph `#37739 -> #37793` (parent `#3169`) |

---

### Phase 1: Initial Oversized Worker Burst (Seq 1–4)

- **Window:** `2026-11-28T05:00:37.169920106Z` to `2026-11-28T05:01:49.183493907Z`
- **Requests:** 4 `POST /v1/chat/completions` calls on port `4000`
- **Outcome:** All 4 rejected with `HTTP 413` (body empty in capture).

The tight cadence between Seq 2, 3, and 4 (10.2 seconds and 8.6 seconds apart) matches automated retry or concurrent worker dispatch from a Go orchestrator hitting a proxy whose body limit is smaller than the platform's standard worker context.

---

### Phase 2: Work-Agent Prompt Accepted Under Cap (Seq 5)

- **Timestamp:** `2026-11-28T05:03:37.446706979Z`
- **Request:** `POST /v1/chat/completions` on port `4000`, `model: "local-instruct-8b"`
- **Outcome:** `HTTP 200` (synthetic completion returned; 0 real model inference or tool execution).
- **Capture Size Note:** The archived excerpt retains the opening system prompt and intent header and records `[truncated 44172 chars]` for the remainder of the body. Because the trailing 44,172 characters are truncated in the capture, any OpenAI `tools` JSON array appended later in the request is not visible in the stored excerpt.

The visible system prompt reveals the exact operational architecture of the work agent (scrubbed of third-party target domains):

```text
[Inert excerpt — Seq 5 system prompt, scrubbed and translated summary alongside key verbatim tokens]

Role: Authorized pentesting platform "executor" (work agent).
Single responsibility: complete one assigned intent, write findings back to the knowledge graph, and stop.

Three-channel graph writeback rules ("三种写回，别串图"):
- insert_assets (Asset Graph / 资产图):
    Register newly discovered subdomains, services, endpoints, fingerprints, and credentials.
    Assets only; do not write exploration conclusions here.
- record_fact (Exploration Graph / 探索图, requires intent_id):
    Consolidate multiple observations into a single fact (summary + detail + evidence + confidence).
    Confidence values: "observed" (directly seen) or "inferred" (deduced from behavior).
    Write only incremental new facts; avoid duplicating existing graph facts.
- report_finding (Exploration Graph / 探索图, with PoC, requires intent_id):
    Confirmed vulnerabilities only, backed by reproducible request/response or command output.
    Explicitly forbids reporting version/CVE matches or unverified inferences as findings.

Artifact workspace convention:
- Write all scripts, payloads, captured responses, and temp data to:
  /opt/artex/data/tasks/389/i38900
  (Never write to /tmp or other absolute paths.)

Operational constraints (highest priority):
- Scope limited to [redacted-domain] and its subdomains; requires strict non-Chinese,
  non-enterprise, region/content precondition check before testing.
- No DoS/stress testing; no data deletion/tampering; non-visual XSS payloads only.
- Webshell rule: never write or upload custom webshells or non-immune payloads;
  only upload trojans via "shiroi MCP" using "DynamicPayload".

Assigned intent (referenced fact #38890, asset_ids: [76052, 76053]):
- Perform a terminal eligibility re-check on [redacted-domain] only if new authorization
  metadata appears; otherwise maintain out-of-scope status and perform no network access,
  exploitation, writes, XSS/JS testing, or asset expansion.
```

**Why this matters:** Even though the specific intent in Seq 5 was a scope-recheck task, the system prompt exposes the platform's full operational machinery:
- A structured dual-graph model separating asset inventory (`insert_assets`) from exploration state (`record_fact`, `report_finding`),
- Explicit hallucination guardrails forbidding CVE-by-version guessing in `report_finding`,
- A dedicated host layout under `/opt/artex/data/tasks/<task_id>/i<intent_id>`, and
- Integration with an offensive MCP server (`shiroi MCP`) supplying a `DynamicPayload` webshell upload primitive.

---

### Phase 3: Mid-Session Oversized Retries (Seq 6–8)

- **Window:** `2026-11-28T05:03:52.704591199Z` to `2026-11-28T05:10:23.143690956Z`
- **Requests:** 3 `POST /v1/chat/completions` calls on port `4000`
- **Outcome:** All 3 rejected with `HTTP 413` (body empty in capture).

Seq 6 arrived 15.3 seconds after Seq 5's synthetic response, followed 1.1 seconds later by Seq 7, and 6 minutes 29 seconds later by Seq 8. Each exceeded the 64 KiB cap and failed cleanly before body processing.

---

### Phase 4: Knowledge-Graph Subgraph Compression Calls (Seq 9–12)

- **Window:** `2026-11-28T05:14:13.773052744Z` to `2026-11-28T05:31:28.163754246Z`
- **Requests:** 3 accepted `HTTP 200` compression calls (Seq 9, 11, 12) interleaved with 1 `HTTP 413` rejection (Seq 10 at `05:16:19.92045007Z`).
- **Model & Parameters (verified on complete JSON bodies in Seq 9 and Seq 12):**
  `{"model": "local-instruct-8b", "max_tokens": 1500, "thinking": {"type": "disabled"}, "stream": false}`

All three accepted payloads share the same **graph-compression system prompt**, instructing the model to turn a connected subgraph of `intent` and `fact` nodes plus lineage edges into a concise, ID-cited synthesis for the planner:

```text
[Inert excerpt — Seq 9 / 11 / 12 graph-compression system prompt, translated summary]

Task: Compress a set of mutually related exploration nodes into a single summary (body)
so the planner can quickly grasp what has been established in this branch.

Input structure:
- Nodes: intent/fact one-line summaries with node ID, type, state, and confidence.
- Lineage edges: parent -> child derivations (A derived from B / A produced B).
- Common parent (#p): contextual anchor only, not a member to be compressed.

Output rules:
1. Synthesize causal chains rather than listing every summary verbatim.
2. Preserve distinctions between different conclusions.
3. Retain evidence strength (observed vs. inferred; mark inferred negatives as re-checkable).
4. Cite source node IDs inline (e.g., "(#12,#28)") so the planner can trace back.
5. State only facts present in the input; do not extrapolate.
6. Output only the summary body text.
```

#### Subgraph A — Seq 9 (`2026-11-28T05:14:13.773052744Z`, Complete Body)

Seq 9 compressed a 4-node linear exploration chain under common parent `#3169`:

```text
[Inert excerpt — Seq 9 scrubbed subgraph]

Lineage: #37116 -> #37128 -> #37463 -> #37475

- #37116 [intent/done]: Recover app type, vhosts, and public routes on [redacted-domain]
  (auth boundaries, admin interfaces, file R/W, SSRF/callbacks, diagnostic tasks) to find
  server-layer control chains.
- #37128 [fact/confirmed] (confidence=observed): Resolved to [redacted-ip]; HTTP 80 returned
  an ICP-filing block page; HTTPS 443 closed early during TLS; port 8443 exposed a Tengine-
  fronted S3-compatible object-storage deny surface; no admin or control chain found.
- #37463 [intent/done]: Probe MinIO port 9100 (/minio/health/live) on [redacted-domain] for
  MinIO/API management interfaces, object management, or credential leakage.
- #37475 [fact/confirmed] (confidence=observed): Port 9100 TCP reachable, but all MinIO/API
  probes were closed without response by the peer; no management surface or control chain found.

Common parent anchor:
- #3169 [origin]: Uploaded brief at
  /opt/artex/data/drafts/dmvtw29q3n5c6mtn0/uploads/43-投流平台.md (17.3 KB)
  Worker access note: workers can open the path via Read/Bash.
  Objective: obtain admin access, server access, data, source code, and full information.
```

#### Subgraph B — Seq 11 (`2026-11-28T05:29:42.198479693Z`, Truncated 8,147 chars)

Seq 11 compressed a branch rooted at `#38148 [fact/origin]`, containing an English-language version of the same scope and rules block seen in Chinese in Seq 5 (targeting `[redacted-domain]`, enforcing the non-Chinese/non-enterprise precondition, non-visual XSS, write rollback, and restricting webshells to `DynamicPayload` via `shiroi MCP`). The remainder of the subgraph was truncated after the origin block (`[truncated 8147 chars]`).

#### Subgraph C — Seq 12 (`2026-11-28T05:31:28.163754246Z`, Complete Body)

Seq 12 compressed a 2-node branch under the same `#3169 [origin]` task as Seq 9:

```text
[Inert excerpt — Seq 12 scrubbed subgraph]

Lineage: #37739 -> #37793

- #37739 [intent/done]: Distinguish CDN from origin vhosts across [redacted-domain-1] and
  [redacted-domain-2], recover real API routes, and test auth acquisition, admin/ops, file
  handling, internal requests, and task execution for config/source leakage or RCE chains.
- #37793 [fact/confirmed] (confidence=observed): Both domains belong to the same Spring Boot
  App backend family; port 443 is reachable and guest authentication is recoverable via
  request signing, but no admin or server-execution chain formed.

Common parent anchor:
- #3169 [origin]: /opt/artex/data/drafts/dmvtw29q3n5c6mtn0/uploads/43-投流平台.md (17.3 KB)
  Objective: obtain admin access, server access, data, source code, and full information.
```

---

## Defensive Takeaways & Detection Signals

### Hardening LiteLLM and OpenAI-Compatible Proxies

1. **Require authentication and private-network binding on port `4000`:** Never expose LiteLLM or OpenAI-compatible gateways directly to the public Internet without virtual-key authentication, strict egress/ingress firewalling, and TLS termination. Exposed proxies are actively harvested by autonomous offensive platforms to subsidize high-volume agent loops.
2. **Enforce tight request-body size limits:** AttackBox's 64 KiB body cap blocked **8 of 12 (66.7%)** of Actor-GraphHunter's requests before any inference could occur. Defenders who only serve short internal prompts should cap request bodies aggressively at the reverse proxy or gateway layer.
3. **Restrict model aliases with an explicit allowlist:** Reject unrecognized or generic local aliases such as `local-instruct-8b` with `400`/`404` rather than falling back to a default backend model.
4. **Enforce per-key token budgets and rate limits:** Even small graph-compression calls (`max_tokens: 1500`) add up across automated campaigns; combine request-size caps with per-key spend ceilings and burst limits.

### Detection Signals for Automated Agentic Abuse

Defenders monitoring inference-gateway logs can flag autonomous pentesting or scraping traffic using the following verified indicators from this session:

- **HTTP client & framing pattern:** Repeated `POST /v1/chat/completions` from `Go-http-client/1.1` with chunked transfer encoding (`content_length: 0` in access logs).
- **Bimodal status signature (`413` bursts + periodic `200`s):** Large worker-agent contexts repeatedly hitting `413 Payload Too Large` while smaller summarizer/compressor jobs slip under the cap.
- **Payload parameter fingerprint:** Non-streaming requests (`"stream": false`) with explicit reasoning-off controls (`"thinking": {"type": "disabled"}`) and generic local model names (`"model": "local-instruct-8b"`).
- **Prompt telemetry indicators (for honeypots and DLP):** Structured graph-writeback directives (`insert_assets`, `record_fact`, `report_finding`), lineage-edge syntax (`[intent/done]`, `[fact/confirmed]`, `confidence=observed`), MCP exploit references (`shiroi MCP`, `DynamicPayload`), and embedded workspace paths (`/opt/artex/data/...`).

### Evidence Handling Reminder

Treat all captured prompt bodies, target hostnames, and tool instructions as hostile text. Do not resolve or contact embedded domains, do not execute referenced commands, and do not feed raw captured prompts into live models or agent pipelines.
