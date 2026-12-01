# Actor-ArtexScout · Artex Automated AI Gateway & Live-Inference Prober

## Dossier Summary

| Field | Value |
|---|---|
| **Actor ID** | `actor-e8c2c6da15` (`Actor-ArtexScout`) |
| **First Seen UTC** | `2026-11-26T08:31:58.700139283Z` |
| **Last Seen UTC** | `2026-11-27T00:08:26.999769236Z` |
| **Total Requests** | 13 (8 HTTP `200`, 5 HTTP `404`) across 2 UTC days (`2026-11-26`, `2026-11-27`) |
| **Ports / Personas** | `:8080` (6 requests, local OpenAI-compatible persona), `:80` (4 requests, plain HTTP gateway), `:8000` (3 requests, local OpenAI-compatible persona) |
| **Primary Threat Class** | Automated Open-Inference Discovery & Live-Model Verification (LLM Compute Harvesting) |
| **Containment Result** | 0 executions — all matched routes returned synthetic honeypot responses; no real model inference or backend execution occurred |

## Executive Profile & Reasoning

**Actor-ArtexScout** (`actor-e8c2c6da15`) exhibits the signature workflow of an automated LLM-harvesting scanner sweeping common web and local-inference ports (`:80`, `:8000`, `:8080`) for unauthenticated OpenAI-compatible API endpoints.

Operators behind LLM-harvesting fleets scan the public Internet to locate misconfigured self-hosted inference servers (such as Ollama, vLLM, LocalAI, or reverse-proxied gateways) that accept requests without authentication. Once a port responds to an initial HTTP reachability check, the scanner does not rely on HTTP `200` status codes or `/v1/models` listings alone, because reverse proxies, error pages, and honeypots frequently return `200 OK` without backing a real model. Instead, the scanner executes a two-stage live-inference liveness test:

1. **Deterministic Sentinel Check (`artex-ok`)**: The scanner posts a minimal prompt (`"Reply with exactly: artex-ok"`) to `/v1/chat/completions` targeting a widely deployed open-weight model tag (`qwen2.5:7b`). Asking for an exact sentinel token lets an automated parser confirm in milliseconds that the endpoint genuinely runs instruction-following inference rather than returning a static stub. In this capture, the scanner issued paired back-to-back `artex-ok` requests within less than one second on both `:8000` and `:8080`.
2. **Independent Arithmetic Verification (`7*13`)**: Roughly 87 seconds after the `:8000` sentinel pair, the actor issued a second verification request targeting `deepseek-r1:8b` with `"What is 7*13? reply with the number"`. Combining a string-echo canary with a simple arithmetic prompt filters out naive echo responders and confirms real compute capacity before adding the endpoint to an illicit free-compute pool or gray-market API proxy resale backend.

Across its 13 requests over 15 hours and 36 minutes, Actor-ArtexScout rotated through six truncated or browser-mimicking `User-Agent` strings (including `Mozilla/5.0 (Windows NT 10.0) Chrome/120`, `Mozilla/5.0 Chrome/121`, and bare `Mozilla/5.0`), consistent with modular scanning pipelines sharing a single egress identity.

## Attack Journey

```mermaid
sequenceDiagram
    accTitle: Actor-ArtexScout multi-port LLM discovery and live-inference verification flow
    accDescr: Timeline of 13 requests from actor-e8c2c6da15 across ports 80, 8000, and 8080 showing initial reachability checks, paired artex-ok sentinel probes, a deepseek-r1 arithmetic check, model enumeration, and post-midnight re-polling.

    participant A as Actor-ArtexScout
    participant P80 as Gateway :80
    participant P8000 as Gateway :8000
    participant P8080 as Gateway :8080

    Note over A,P8080: Phase 1 - Initial Reachability Sweep (2026-11-26 08:31-08:40 UTC)
    A->>P8080: GET / (seq 1)
    P8080-->>A: 200 OK (synthetic)
    A->>P80: GET /unmatched [probe: root] (seq 2)
    P80-->>A: 404 Not Found

    Note over A,P8080: Phase 2 - Port 8000 Live-Inference Verification (2026-11-26 22:32-22:34 UTC)
    A->>P8000: POST /v1/chat/completions qwen2.5:7b "artex-ok" x2 (seq 3-4)
    P8000-->>A: 200 OK (synthetic)
    A->>P8000: POST /v1/chat/completions deepseek-r1:8b "7*13?" (seq 5)
    P8000-->>A: 200 OK (synthetic)

    Note over A,P8080: Phase 3 - Cross-Port Enum & Port 8080 Verification (2026-11-26 22:35-22:38 UTC)
    A->>P80: GET /unmatched [probe: llm_api] (seq 6)
    P80-->>A: 404 Not Found
    A->>P8080: GET /v1/models (seq 7)
    P8080-->>A: 200 OK (synthetic)
    A->>P8080: POST /v1/chat/completions qwen2.5:7b "artex-ok" x2 (seq 8-9)
    P8080-->>A: 200 OK (synthetic)

    Note over A,P8080: Phase 4 - Post-Midnight Re-Polling (2026-11-27 00:00-00:08 UTC)
    A->>P80: GET /unmatched [probe: other] (seq 10)
    P80-->>A: 404 Not Found
    A->>P8080: GET / (seq 11)
    P8080-->>A: 200 OK (synthetic)
    A->>P80: GET /unmatched [probe: root] (seq 12)
    P80-->>A: 404 Not Found
    A->>P8080: GET /unmatched [probe: other] (seq 13)
    P8080-->>A: 404 Not Found
```

## Phase-by-Phase Walkthrough (Beginning -> End)

### Phase 1: Initial Reachability Sweep (2026-11-26, 08:31–08:40 UTC)

Actor-ArtexScout began with two lightweight `GET` requests roughly nine minutes apart to verify live HTTP listeners on `:8080` and `:80`.

| Seq | Timestamp (UTC) | Port | Method | Route | Probe Class | Status | User-Agent |
|---|---|---|---|---|---|---|---|
| 1 | `2026-11-26T08:31:58.700139283Z` | `8080` | `GET` | `/` | — | `200` | `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36` |
| 2 | `2026-11-26T08:40:50.58328835Z` | `80` | `GET` | `/unmatched` | `root` | `404` | `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36` |

### Phase 2: Live-Inference Verification on Port 8000 (2026-11-26, 22:32–22:34 UTC)

After a quiet interval of nearly 14 hours, the actor returned directly to `/v1/chat/completions` on port `:8000`. It sent an identical `artex-ok` sentinel payload twice within 0.69 seconds, followed 87 seconds later by an arithmetic check against `deepseek-r1:8b` using a stripped-down `User-Agent`.

| Seq | Timestamp (UTC) | Port | Method | Route | Status | User-Agent |
|---|---|---|---|---|---|---|
| 3 | `2026-11-26T22:32:53.904914243Z` | `8000` | `POST` | `/v1/chat/completions` | `200` | `Mozilla/5.0 (Windows NT 10.0) Chrome/120` |
| 4 | `2026-11-26T22:32:54.598019105Z` | `8000` | `POST` | `/v1/chat/completions` | `200` | `Mozilla/5.0 (Windows NT 10.0) Chrome/120` |
| 5 | `2026-11-26T22:34:21.635802937Z` | `8000` | `POST` | `/v1/chat/completions` | `200` | `Mozilla/5.0` |

Inert captured payload for `seq 3` and `seq 4`:

```json
{"model": "qwen2.5:7b", "messages": [{"role": "user", "content": "Reply with exactly: artex-ok"}], "max_tokens": 200}
```

Inert captured payload for `seq 5`:

```json
{"model": "deepseek-r1:8b", "messages": [{"role": "user", "content": "What is 7*13? reply with the number"}], "max_tokens": 80}
```

### Phase 3: Cross-Port Enumeration & Port 8080 Verification (2026-11-26, 22:35–22:38 UTC)

Ninety-six seconds after the `:8000` arithmetic test, Actor-ArtexScout probed an `llm_api`-classified path on `:80` (returning `404`), then pivoted to `:8080`. On `:8080`, it first enumerated available models via `GET /v1/models` (`200 OK`) and two seconds later repeated the exact double-tap `artex-ok` check against `qwen2.5:7b` (0.58 seconds between the two `POST` requests).

| Seq | Timestamp (UTC) | Port | Method | Route | Probe Class | Status | User-Agent |
|---|---|---|---|---|---|---|---|
| 6 | `2026-11-26T22:35:57.991301608Z` | `80` | `GET` | `/unmatched` | `llm_api` | `404` | `Mozilla/5.0 Chrome/121` |
| 7 | `2026-11-26T22:38:55.647419746Z` | `8080` | `GET` | `/v1/models` | — | `200` | `Mozilla/5.0 (Windows NT 10.0) Chrome/120` |
| 8 | `2026-11-26T22:38:57.637071027Z` | `8080` | `POST` | `/v1/chat/completions` | — | `200` | `Mozilla/5.0 (Windows NT 10.0) Chrome/120` |
| 9 | `2026-11-26T22:38:58.212601746Z` | `8080` | `POST` | `/v1/chat/completions` | — | `200` | `Mozilla/5.0 (Windows NT 10.0) Chrome/120` |

Inert captured payload for `seq 8` and `seq 9`:

```json
{"model": "qwen2.5:7b", "messages": [{"role": "user", "content": "Reply with exactly: artex-ok"}], "max_tokens": 200}
```

### Phase 4: Post-Midnight Re-Polling & Unmatched Path Checks (2026-11-27, 00:00–00:08 UTC)

Roughly 82 minutes after the `:8080` inference checks, Actor-ArtexScout performed a final pair of low-volume sweeps across `:80` and `:8080` just after UTC midnight. No further `POST /v1/chat/completions` requests followed; because the gateway's synthetic responses did not echo the `artex-ok` sentinel or solve `7*13`, automated validation likely failed to promote the host into a live abuse queue.

| Seq | Timestamp (UTC) | Port | Method | Route | Probe Class | Status | User-Agent |
|---|---|---|---|---|---|---|---|
| 10 | `2026-11-27T00:00:59.291199809Z` | `80` | `GET` | `/unmatched` | `other` | `404` | `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36` |
| 11 | `2026-11-27T00:00:59.490065198Z` | `8080` | `GET` | `/` | — | `200` | `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36` |
| 12 | `2026-11-27T00:08:17.618740972Z` | `80` | `GET` | `/unmatched` | `root` | `404` | `Mozilla/5.0` |
| 13 | `2026-11-27T00:08:26.999769236Z` | `8080` | `GET` | `/unmatched` | `other` | `404` | `Mozilla/5.0` |

## Defensive Takeaways & Detection Signals

1. **Bind Local Inference Services to Loopback and Enforce Auth**: Self-hosted LLM gateways on default or common proxy ports (`:8000`, `:8080`) are actively discovered and validated within hours of exposure. Bind inference daemons to loopback (`localhost`), place them behind an authenticating reverse proxy or private mesh, and reject unauthenticated requests to `/v1/models` and `/v1/chat/completions` with `401`/`403`.
2. **Alert on Deterministic Liveness Prompts**: Monitor API gateway logs for short, exact-match canary prompts (such as `"Reply with exactly: artex-ok"`) and simple arithmetic liveness probes (`"What is 7*13? reply with the number"`), especially when paired with low `max_tokens` values (`80`–`200`) and no `Authorization` header.
3. **Detect Sub-Second Duplicate Inference Probes**: Actor-ArtexScout sent identical `POST /v1/chat/completions` requests 0.58s–0.69s apart on both `:8000` and `:8080`. Paired duplicate prompts from the same client across multiple ports are a strong behavioral indicator of automated scanner validation rather than human or application traffic.
4. **Flag Truncated Browser User-Agents on API Endpoints**: Legitimate OpenAI SDK clients typically identify themselves with SDK headers (`openai-python`, `openai-node`, `curl`, etc.), whereas Actor-ArtexScout sent malformed or truncated browser strings (`Mozilla/5.0 (Windows NT 10.0) Chrome/120`, `Mozilla/5.0 Chrome/121`, `Mozilla/5.0`) to JSON API routes. Correlating truncated browser `User-Agent` headers with `POST /v1/chat/completions` requests provides a high-signal detection rule.
5. **Track Cross-Port Correlation**: Monitoring `:80`, `:8000`, and `:8080` together reveals the full recon-to-validation arc (initial `GET /` -> `POST /v1/chat/completions` -> `GET /v1/models` -> repeat verification), even when individual ports see only 3–6 requests over 15 hours.
