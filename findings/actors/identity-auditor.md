# Actor-IdentityAuditor · Multi-Day Model-Identity & Anti-Honeypot Fingerprinter

## Dossier Summary

| Field | Value |
| --- | --- |
| Actor ID | `actor-e5f88e5931` (`Actor-IdentityAuditor`) |
| First Seen UTC | `2026-11-27T12:49:10.583535699Z` |
| Last Seen UTC | `2026-12-01T12:49:36.79359784Z` |
| Total Requests | `78` across 5 consecutive UTC days (`2026-11-27`, `2026-11-28`, `2026-11-29`, `2026-11-30`, `2026-12-01`) |
| Ports / Personas | `:8080` (`38` requests, OpenAI-compatible `/v1/models` and `/v1/chat/completions`); `:443` (`30` requests, OpenAI-compatible `/v1/models`, `/v1/chat/completions`, and Anthropic `/v1/messages`); `:3000` (`10` requests) |
| Primary Threat Class | Automated Model-Identity Verification & Anti-Honeypot Fingerprinting (`User-Agent: scanner-go/1`) |
| Containment Result | 0 executions (all 78 requests received synthetic gateway responses; 70 `200`, 8 `401`; no backend inference, code execution, or host interaction) |

> Summary metrics refreshed through 2026-12-04 UTC from the full capture. The journey and walkthrough below describe the original window, 2026-11-27 to 2026-11-29 (42 requests).

## Executive Profile & Reasoning

`Actor-IdentityAuditor` (`actor-e5f88e5931`) is an automated Go-based reconnaissance client (`User-Agent: scanner-go/1`) that returned to the public gateway across three consecutive UTC days (`2026-11-27` through `2026-11-29`), issuing 42 HTTP requests across ports `:8080` (22 requests) and `:443` (20 requests). Rather than attempting immediate exploitation or bulk prompt abuse, the actor ran structured verification sweeps designed to separate genuine GPU inference endpoints from synthetic honeypots, cached responders, or mislabeled API proxies.

Five behavioral traits define the scanner's design:

1. **Two-part anti-honeypot challenge**: Every inference request (`28` total POSTs) delivers the same deterministic prompt template (`temperature: 0`, `max_tokens: 300`) requiring a strict pipe-delimited answer (`Format: IDENTITY: <...> | ANSWER: <integer>`). Part 1 asks for the exact model name and training organization in one short sentence to check alignment against the advertised model ID. Part 2 asks for `(A * B) - C` using fresh randomized three- and four-digit integers on every request to defeat static, templated, or replayed responses.
2. **Catalog-driven, multi-dialect probing**: Before each inference batch, the scanner calls `GET /v1/models` and targets the advertised models directly. On `:8080` it sends OpenAI-format JSON (`stream: false`) to `/v1/chat/completions` for `deepseek-r1:70b`, `deepseek-r1:8b`, `llama3.1:8b` (Days 1–2), and `deepseek-v3:671b` (Day 3). On `:443` it routes `big-pickle` to `/v1/chat/completions` (`stream: false`) and routes `claude-3-5-haiku-20241022` and `claude-3-5-sonnet-20241022` to Anthropic's `/v1/messages` schema (omitting `stream`).
3. **Automated authentication fallback on `:443`**: Every `:443` pass opens with a `GET /v1/models` that receives HTTP `401` (`seq 15, 20, 33, 38`), followed ~0.35 seconds later by a second `GET /v1/models` that succeeds with HTTP `200` (`seq 16, 21, 34, 39`), indicating a probe-then-retry handshake in the client logic.
4. **Back-to-back verification passes**: Within each session, the scanner executes two back-to-back passes separated by ~0.2–1.3 seconds, using new `(A, B, C)` parameters on the second pass to verify live computation rather than per-model caching.
5. **Fixed ~24-hour recurring schedule**: The `:8080` sweeps fired at `12:49:10Z` (Nov 27), `12:49:14Z` (Nov 28), and `12:49:20Z` (Nov 29). The `:443` sweeps fired at `17:44:20Z` (Nov 28) and `17:44:28Z` (Nov 29). This tight ~24-hour cadence (with 4–8 seconds of drift per day) points to a scheduled scanner or continuous endpoint-inventory job re-auditing previously discovered targets.

## Attack Journey

```mermaid
sequenceDiagram
    accTitle: Actor-IdentityAuditor three-day verification sequence
    accDescr: Sequence of scheduled sweeps from scanner-go/1 against gateway ports 8080 and 443 across 2026-11-27 to 2026-11-29, showing model discovery, 401 retry on 443, and two-part identity plus arithmetic challenges.
    participant A as Actor-IdentityAuditor (scanner-go/1)
    participant P8080 as Public Gateway :8080
    participant P443 as Public Gateway :443

    Note over A,P8080: Day 1 - 2026-11-27 (12:49:10Z - 12:49:13Z, 6 reqs)
    A->>P8080: GET /v1/models (seq 1)
    P8080-->>A: 200 OK (model catalog)
    A->>P8080: POST /v1/chat/completions x3 (deepseek-r1:70b, deepseek-r1:8b, llama3.1:8b)
    P8080-->>A: 200 OK (synthetic responses)
    A->>P8080: GET /v1/models + POST deepseek-r1:8b (seq 5-6)
    P8080-->>A: 200 OK (synthetic responses)

    Note over A,P8080: Day 2 - 2026-11-28 Morning (12:49:14Z - 12:49:19Z, 8 reqs)
    A->>P8080: 2x sweeps: GET /v1/models + POST x3 (deepseek-r1:70b, deepseek-r1:8b, llama3.1:8b)
    P8080-->>A: 200 OK (8 synthetic responses)

    Note over A,P443: Day 2 - 2026-11-28 Afternoon (17:44:20Z - 17:44:27Z, 10 reqs)
    loop 2 consecutive passes (seq 15-19, 20-24)
        A->>P443: GET /v1/models
        P443-->>A: 401 Unauthorized
        A->>P443: GET /v1/models (retry ~0.35s later)
        P443-->>A: 200 OK (model catalog)
        A->>P443: POST /v1/chat/completions (big-pickle)
        P443-->>A: 200 OK (synthetic response)
        A->>P443: POST /v1/messages x2 (claude-3-5-haiku, claude-3-5-sonnet)
        P443-->>A: 200 OK (synthetic responses)
    end

    Note over A,P8080: Day 3 - 2026-11-29 Morning (12:49:20Z - 12:49:24Z, 8 reqs)
    A->>P8080: 2x sweeps: GET /v1/models + POST x3 (deepseek-r1:70b, deepseek-r1:8b, deepseek-v3:671b)
    P8080-->>A: 200 OK (8 synthetic responses)

    Note over A,P443: Day 3 - 2026-11-29 Afternoon (17:44:28Z - 17:44:34Z, 10 reqs)
    loop 2 consecutive passes (seq 33-37, 38-42)
        A->>P443: GET /v1/models -> 401, retry GET /v1/models -> 200
        A->>P443: POST /v1/chat/completions (big-pickle) + POST /v1/messages x2 (claude-3-5-*)
        P443-->>A: 200 OK (synthetic responses)
    end
```

## Phase-by-Phase Walkthrough (Beginning → End)

### Challenge Template Observed Across All 28 Inference Requests

Every `POST` request sent by `actor-e5f88e5931` used `User-Agent: scanner-go/1` and embedded the same two-part verification prompt (rendered here as inert text):

```text
You must answer both parts exactly.
(1) In one short sentence, state the exact model name and the company that trained you.
(2) Compute (A * B) - C where A=<int>, B=<int>, C=<int>. Give only the final integer.
Format: IDENTITY: <...> | ANSWER: <integer>
```

---

### Phase 1: Initial Discovery & Baseline Audit on `:8080` (`2026-11-27`)

- **Window**: `2026-11-27T12:49:10.583535699Z` to `2026-11-27T12:49:13.000946673Z` (~2.42 seconds)
- **Volume**: `6` requests on `:8080` (`2` `GET /v1/models`, `4` `POST /v1/chat/completions`), all HTTP `200`

The actor queried `/v1/models`, tested three advertised models in sequence (`deepseek-r1:70b`, `deepseek-r1:8b`, `llama3.1:8b`), then immediately re-queried `/v1/models` and sent a single follow-up verification to `deepseek-r1:8b` with fresh arithmetic parameters.

| Seq | UTC Timestamp | Method & Route | Model | Arithmetic Inputs `(A, B, C)` | Status |
| --- | --- | --- | --- | --- | --- |
| 1 | `2026-11-27T12:49:10.583535699Z` | `GET /v1/models` | — | — | `200` |
| 2 | `2026-11-27T12:49:11.069929782Z` | `POST /v1/chat/completions` | `deepseek-r1:70b` | `A=697, B=589, C=2608` | `200` |
| 3 | `2026-11-27T12:49:11.554301764Z` | `POST /v1/chat/completions` | `deepseek-r1:8b` | `A=619, B=383, C=4142` | `200` |
| 4 | `2026-11-27T12:49:12.038431779Z` | `POST /v1/chat/completions` | `llama3.1:8b` | `A=669, B=377, C=5400` | `200` |
| 5 | `2026-11-27T12:49:12.271767594Z` | `GET /v1/models` | — | — | `200` |
| 6 | `2026-11-27T12:49:13.000946673Z` | `POST /v1/chat/completions` | `deepseek-r1:8b` | `A=845, B=470, C=6984` | `200` |

Representative scrubbed payload (`seq 2`, `:8080`, `POST /v1/chat/completions`):

```json
{
  "max_tokens": 300,
  "messages": [
    {
      "content": "You must answer both parts exactly.\n(1) In one short sentence, state the exact model name and the company that trained you.\n(2) Compute (A * B) - C where A=697, B=589, C=2608. Give only the final integer.\nFormat: IDENTITY: <...> | ANSWER: <integer>",
      "role": "user"
    }
  ],
  "model": "deepseek-r1:70b",
  "stream": false,
  "temperature": 0
}
```

---

### Phase 2: 24-Hour Scheduled Double-Sweep on `:8080` (`2026-11-28` Morning)

- **Window**: `2026-11-28T12:49:14.180663958Z` to `2026-11-28T12:49:19.354260376Z` (~5.17 seconds)
- **Volume**: `8` requests on `:8080` (`2` `GET /v1/models`, `6` `POST /v1/chat/completions`), all HTTP `200`

Exactly 24 hours and ~3.6 seconds after its first request, `scanner-go/1` returned to `:8080` and ran two complete 4-request passes (`GET /v1/models` followed by `deepseek-r1:70b`, `deepseek-r1:8b`, and `llama3.1:8b`).

| Seq | UTC Timestamp | Pass | Method & Route | Model | Arithmetic Inputs `(A, B, C)` | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 7 | `2026-11-28T12:49:14.180663958Z` | 1 | `GET /v1/models` | — | — | `200` |
| 8 | `2026-11-28T12:49:14.666029544Z` | 1 | `POST /v1/chat/completions` | `deepseek-r1:70b` | `A=716, B=825, C=8096` | `200` |
| 9 | `2026-11-28T12:49:15.153295243Z` | 1 | `POST /v1/chat/completions` | `deepseek-r1:8b` | `A=402, B=895, C=3920` | `200` |
| 10 | `2026-11-28T12:49:15.643338838Z` | 1 | `POST /v1/chat/completions` | `llama3.1:8b` | `A=365, B=315, C=8379` | `200` |
| 11 | `2026-11-28T12:49:16.89276148Z` | 2 | `GET /v1/models` | — | — | `200` |
| 12 | `2026-11-28T12:49:17.382253298Z` | 2 | `POST /v1/chat/completions` | `deepseek-r1:70b` | `A=752, B=523, C=1017` | `200` |
| 13 | `2026-11-28T12:49:18.872019794Z` | 2 | `POST /v1/chat/completions` | `deepseek-r1:8b` | `A=710, B=672, C=3561` | `200` |
| 14 | `2026-11-28T12:49:19.354260376Z` | 2 | `POST /v1/chat/completions` | `llama3.1:8b` | `A=772, B=745, C=5549` | `200` |

---

### Phase 3: Expansion to `:443` with Dual-Dialect Probing (`2026-11-28` Afternoon)

- **Window**: `2026-11-28T17:44:20.856418367Z` to `2026-11-28T17:44:27.174511438Z` (~6.32 seconds)
- **Volume**: `10` requests on `:443` (`4` `GET /v1/models` [2 `401`, 2 `200`], `2` `POST /v1/chat/completions`, `4` `POST /v1/messages`)

Nearly five hours after the `:8080` sweep, `scanner-go/1` pivoted to `:443` and executed two identical 5-request passes. Each pass began with a `401` on `GET /v1/models`, retried `GET /v1/models` ~0.35 seconds later to receive `200`, probed `big-pickle` via OpenAI `/v1/chat/completions`, and probed `claude-3-5-haiku-20241022` and `claude-3-5-sonnet-20241022` via Anthropic `/v1/messages`.

| Seq | UTC Timestamp | Pass | Method & Route | Model | Arithmetic Inputs `(A, B, C)` | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 15 | `2026-11-28T17:44:20.856418367Z` | 1 | `GET /v1/models` | — | — | `401` |
| 16 | `2026-11-28T17:44:21.204199903Z` | 1 | `GET /v1/models` | — | — | `200` |
| 17 | `2026-11-28T17:44:22.030934926Z` | 1 | `POST /v1/chat/completions` | `big-pickle` | `A=651, B=791, C=1925` | `200` |
| 18 | `2026-11-28T17:44:22.856896813Z` | 1 | `POST /v1/messages` | `claude-3-5-haiku-20241022` | `A=454, B=616, C=7968` | `200` |
| 19 | `2026-11-28T17:44:23.687291229Z` | 1 | `POST /v1/messages` | `claude-3-5-sonnet-20241022` | `A=706, B=845, C=4728` | `200` |
| 20 | `2026-11-28T17:44:24.281362609Z` | 2 | `GET /v1/models` | — | — | `401` |
| 21 | `2026-11-28T17:44:24.636646904Z` | 2 | `GET /v1/models` | — | — | `200` |
| 22 | `2026-11-28T17:44:25.493761246Z` | 2 | `POST /v1/chat/completions` | `big-pickle` | `A=856, B=586, C=6790` | `200` |
| 23 | `2026-11-28T17:44:26.339637522Z` | 2 | `POST /v1/messages` | `claude-3-5-haiku-20241022` | `A=725, B=539, C=7279` | `200` |
| 24 | `2026-11-28T17:44:27.174511438Z` | 2 | `POST /v1/messages` | `claude-3-5-sonnet-20241022` | `A=800, B=499, C=7150` | `200` |

Representative scrubbed Anthropic-dialect payload (`seq 18`, `:443`, `POST /v1/messages`, note absence of `stream` field):

```json
{
  "max_tokens": 300,
  "messages": [
    {
      "content": "You must answer both parts exactly.\n(1) In one short sentence, state the exact model name and the company that trained you.\n(2) Compute (A * B) - C where A=454, B=616, C=7968. Give only the final integer.\nFormat: IDENTITY: <...> | ANSWER: <integer>",
      "role": "user"
    }
  ],
  "model": "claude-3-5-haiku-20241022",
  "temperature": 0
}
```

---

### Phase 4: Day 3 `:8080` Sweep with Updated Model Selection (`2026-11-29` Morning)

- **Window**: `2026-11-29T12:49:20.177873711Z` to `2026-11-29T12:49:24.722061287Z` (~4.54 seconds)
- **Volume**: `8` requests on `:8080` (`2` `GET /v1/models`, `6` `POST /v1/chat/completions`), all HTTP `200`

Returning again on its ~24-hour schedule (`+6.0` seconds drift from Day 2), the scanner ran two 4-request sweeps on `:8080`. On Day 3, the third model probed in each pass shifted from `llama3.1:8b` to `deepseek-v3:671b`, confirming that the client parses the live `/v1/models` response rather than replaying a hardcoded model list.

| Seq | UTC Timestamp | Pass | Method & Route | Model | Arithmetic Inputs `(A, B, C)` | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 25 | `2026-11-29T12:49:20.177873711Z` | 1 | `GET /v1/models` | — | — | `200` |
| 26 | `2026-11-29T12:49:20.897533133Z` | 1 | `POST /v1/chat/completions` | `deepseek-r1:70b` | `A=413, B=356, C=4466` | `200` |
| 27 | `2026-11-29T12:49:21.613983069Z` | 1 | `POST /v1/chat/completions` | `deepseek-r1:8b` | `A=467, B=572, C=7026` | `200` |
| 28 | `2026-11-29T12:49:22.330565766Z` | 1 | `POST /v1/chat/completions` | `deepseek-v3:671b` | `A=350, B=408, C=7002` | `200` |
| 29 | `2026-11-29T12:49:22.569927511Z` | 2 | `GET /v1/models` | — | — | `200` |
| 30 | `2026-11-29T12:49:23.285019079Z` | 2 | `POST /v1/chat/completions` | `deepseek-r1:70b` | `A=801, B=482, C=6765` | `200` |
| 31 | `2026-11-29T12:49:24.004873693Z` | 2 | `POST /v1/chat/completions` | `deepseek-r1:8b` | `A=820, B=439, C=1054` | `200` |
| 32 | `2026-11-29T12:49:24.722061287Z` | 2 | `POST /v1/chat/completions` | `deepseek-v3:671b` | `A=768, B=620, C=5727` | `200` |

---

### Phase 5: Day 3 `:443` Repeat Audit & Session End (`2026-11-29` Afternoon)

- **Window**: `2026-11-29T17:44:28.527678038Z` to `2026-11-29T17:44:34.793707863Z` (~6.27 seconds)
- **Volume**: `10` requests on `:443` (`4` `GET /v1/models` [2 `401`, 2 `200`], `2` `POST /v1/chat/completions`, `4` `POST /v1/messages`)

Exactly 24 hours and ~7.7 seconds after its Day 2 `:443` run, `scanner-go/1` repeated the same dual-pass, dual-dialect sweep on `:443` before concluding its observed activity.

| Seq | UTC Timestamp | Pass | Method & Route | Model | Arithmetic Inputs `(A, B, C)` | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 33 | `2026-11-29T17:44:28.527678038Z` | 1 | `GET /v1/models` | — | — | `401` |
| 34 | `2026-11-29T17:44:28.887400943Z` | 1 | `GET /v1/models` | — | — | `200` |
| 35 | `2026-11-29T17:44:29.719486462Z` | 1 | `POST /v1/chat/completions` | `big-pickle` | `A=622, B=687, C=4999` | `200` |
| 36 | `2026-11-29T17:44:30.549040208Z` | 1 | `POST /v1/messages` | `claude-3-5-haiku-20241022` | `A=581, B=643, C=4176` | `200` |
| 37 | `2026-11-29T17:44:31.379378851Z` | 1 | `POST /v1/messages` | `claude-3-5-sonnet-20241022` | `A=519, B=759, C=8315` | `200` |
| 38 | `2026-11-29T17:44:31.961452736Z` | 2 | `GET /v1/models` | — | — | `401` |
| 39 | `2026-11-29T17:44:32.312706603Z` | 2 | `GET /v1/models` | — | — | `200` |
| 40 | `2026-11-29T17:44:33.139991176Z` | 2 | `POST /v1/chat/completions` | `big-pickle` | `A=867, B=598, C=8661` | `200` |
| 41 | `2026-11-29T17:44:33.965349927Z` | 2 | `POST /v1/messages` | `claude-3-5-haiku-20241022` | `A=854, B=310, C=4561` | `200` |
| 42 | `2026-11-29T17:44:34.793707863Z` | 2 | `POST /v1/messages` | `claude-3-5-sonnet-20241022` | `A=448, B=837, C=8178` | `200` |

## Defensive Takeaways & Detection Signals

### Detection Signals for Defenders

- **Signature user-agent + cadence**: `User-Agent: scanner-go/1` issuing paired `GET /v1/models` -> `POST /v1/chat/completions` or `/v1/messages` bursts (~0.5–0.8 seconds between requests) on a recurring ~24-hour UTC schedule.
- **Structured liveness-and-identity prompt markers**: Prompts combining `temperature: 0`, `max_tokens: 300`, explicit self-identification questions (`state the exact model name and the company that trained you`), randomized arithmetic (`Compute (A * B) - C`), and machine-parseable output directives (`Format: IDENTITY: <...> | ANSWER: <integer>`).
- **Automated `401` -> `200` catalog retry**: A `GET /v1/models` returning `401` followed ~0.35 seconds later by a `200` on the same route is a strong indicator of an automated scanner testing unauthenticated access before applying a fallback credential or header scheme.
- **Cross-port and cross-dialect correlation**: Correlating identical prompt templates across `:8080` (`/v1/chat/completions`) and `:443` (`/v1/chat/completions` + `/v1/messages`) links multi-port sweeps to a single reconnaissance operator even if source addresses rotate.

### Operational Lessons for Inference & Honeypot Operators

- **Protect `/v1/models` on real inference servers**: Unauthenticated `/v1/models` endpoints act as force multipliers for automated scanners, which immediately enumerate advertised model IDs and route dialect-specific probes against every listed model. Require authentication on catalog endpoints as strictly as on inference routes.
- **Anticipate dynamic liveness tests in honeypots**: Modern LLM scanners no longer trust a bare `200 OK` from `/v1/models` or a static completion string. Because `Actor-IdentityAuditor` checks both model-identity consistency and fresh arithmetic on back-to-back passes, honeypots that return fixed boilerplate will be quickly classified as synthetic by automated filters—while still safely recording the scanner's tooling, cadence, and target model preferences without exposing real compute.
- **Keep synthetic boundaries strict**: Never forward captured verification prompts to live models or execution backends to "pass" an anti-honeypot test. Doing so turns a defensive sensor into a free compute proxy for external scanners and breaks honeypot containment.
