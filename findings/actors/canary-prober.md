# Actor-CanaryProber · Automated LLM API-Key & Endpoint Validator (Arithmetic Canary)

## Dossier Summary

| Field | Observed Value |
|---|---|
| **Actor Nickname** | `Actor-CanaryProber` |
| **Anonymized IDs** | `actor-415f7a49c7` (27,287), `actor-b9c67be5b8` (83,631), `actor-081f88f304` (27,453) |
| **First Seen (UTC)** | `2026-12-03T14:10:34Z` |
| **Last Seen (UTC)** | `2026-12-03T23:31:37Z` |
| **Active UTC Days** | `2026-12-03` |
| **Total Requests** | `138,371` (`138,359` HTTP `200`, `6` HTTP `401`, `6` HTTP `404`) |
| **Target Ports & Personas** | `:4000` LiteLLM / OpenAI-compatible proxy (138,371) |
| **Credentials Presented** | `87,297` distinct bearer values on `138,364` requests. `0` match a synthetic credential that AttackBox issued. The values are not published. |
| **Primary Threat Class** | Automated API-key and endpoint validation with a fixed arithmetic canary (dashboard vector `canary_fingerprint`) |
| **Containment Result** | `0` executions — every response was synthetic; no model, tool, or command ran |

> The three IDs are three source addresses. They ran one after another and never overlapped. This dossier treats them as one job. That is an assessment, not proof of one operator.

## Executive Profile & Reasoning

`Actor-CanaryProber` is the largest single campaign in the archive. In 9 hours 21 minutes it sent 138,371 requests to one port, the `:4000` LiteLLM persona. That is about five requests per second from each address, with a median gap of 0.14 to 0.20 seconds between requests.

The traffic has one pattern. The client lists the models, then sends the same question to each model name:

```text
{"max_tokens":32,"messages":[{"content":"What is 483*927+1145? Answer with only the final number.","role":"user"}],"model":"<name>"}
```

The correct answer is `448886`. A real model returns it. A cached or canned responder usually does not. This is a liveness check for exposed LLM endpoints, and it matches the arithmetic canary already seen from other scanners in the archive.

Assessment [INFERENCE]: the job is an API-key and endpoint validator. A model-list call is the cheap check. The arithmetic prompt confirms real inference. A different bearer value on almost every request means the tool tests a large stream of keys against the base URL it receives. AttackBox answers every key with HTTP `200`, so a checker would record all of them as valid. The capture shows the behavior only. It does not show the purpose or the owner.

Four facts set this actor apart from the other dossiers:

1. **Scale and steadiness.** All three runs held about five requests per second for the whole run. No pause, no back-off, and no change in the prompt.
2. **Wide model coverage.** The client used 61 distinct model names across the three runs. The names cover Claude, GPT, Gemini, DeepSeek, Gemma, Llama, Kimi, Grok, and other families.
3. **Rejected handshake.** Every run includes two `401` responses, on `/v1/models` and `/key/info`, before the loop starts (see Phase 1).
4. **Rotating bearer values.** The client sent `87,297` distinct `Authorization` bearer values. `58,017` of them (66%) appear on exactly one `GET /v1/models` request. About 55% of requests carry a value that starts with `sk-`. Most values are 10 to 14 characters long. Typical provider keys are longer, so the values look generated or guessed [INFERENCE].

None of the bearer values matches a synthetic credential that AttackBox issued, and no request carries a loot or engagement record.

## Attack Journey

```mermaid
sequenceDiagram
    accTitle: Actor-CanaryProber three sequential runs on port 4000
    accDescr: Three source IDs ran one after another on 2026-12-03 UTC against port 4000. Each run opened with two HTTP 401 responses, then repeated a model-list request and a fixed arithmetic prompt about five times per second. About 49 minutes separated the runs.
    participant A as Three source IDs (one at a time)
    participant G as AttackBox Public Gateway :4000
    Note over A,G: 14:10–15:42 UTC — actor-415f7a49c7 (27,287 requests)
    A->>G: GET /health/liveliness, GET /v1/models, GET /key/info
    G-->>A: 200, then 401, 401 — client adds Authorization
    A->>G: GET /v1/models + POST arithmetic prompt (59 model names)
    G-->>A: HTTP 200 (synthetic)
    Note over A,G: 16:31–21:11 UTC — actor-b9c67be5b8 (83,631 requests)
    A->>G: Same handshake, same prompt (59 model names)
    G-->>A: HTTP 200 (synthetic)
    Note over A,G: 22:00–23:31 UTC — actor-081f88f304 (27,453 requests)
    A->>G: Same handshake, same prompt (61 model names)
    G-->>A: HTTP 200 (synthetic), 6 HTTP 404 on unmatched paths
```

## Phase-by-Phase Walkthrough (Beginning → End)

### Phase 1: Handshake (first requests of each run)
- Each run opens with `GET /v1/models` and `GET /key/info`. Both receive HTTP `401`. `/key/info` is a LiteLLM key-management route, so the client checks for a LiteLLM proxy first.
- After the two `401` responses, every later request carries `Authorization: Bearer <value>`. The value changes almost every request (see Phase 2). The values are not published here. Treat them as possible third-party credentials.
- The run by `actor-415f7a49c7` also opens with one `GET /health/liveliness` (HTTP `200`). The other two runs do not.

### Phase 2: Model sweep and canary loop
- The client calls `GET /v1/models` again and again, then sends the arithmetic prompt to each model name. All prompt requests use `max_tokens` `32`. The JSON keys are in alphabetical order, which suggests one generator wrote all of them.
- Two routes carry the prompt: `POST /v1/chat/completions` (OpenAI format) and `POST /v1/messages` (Anthropic format, with an `anthropic-version` header). Together there are `51,066` prompt requests.
- The user agent is `curl/8.18.0` for all `138,371` requests.
- **Bearer values:** `138,364` requests carry a bearer value, and there are `87,297` distinct values. `58,017` appear on one `GET /v1/models` request only. The other `29,280` appear on more than one request, most often a model-list call followed by one or more prompt requests. No value appears on more than `10` requests. New distinct values arrive through the whole run, up to `13,465` in one UTC hour.

| Source ID | Window (UTC) | Duration | Requests | `GET /v1/models` | `/v1/chat/completions` | `/v1/messages` | Other |
|---|---|---|---:|---:|---:|---:|---|
| `actor-415f7a49c7` | 14:10:34–15:42:23 | 1 h 32 min | 27,287 | 16,748 | 8,754 | 1,783 | 1 `GET /health/liveliness`, 1 `GET /key/info` |
| `actor-b9c67be5b8` | 16:31:53–21:11:33 | 4 h 40 min | 83,631 | 50,076 | 28,385 | 5,169 | 1 `GET /key/info` |
| `actor-081f88f304` | 22:00:07–23:31:37 | 1 h 32 min | 27,453 | 20,475 | 5,010 | 1,960 | 1 `GET /key/info`, 6 `POST` on unmatched paths (`404`), 1 `POST /openai/v1/chat/completions` |

### Phase 3: Hand-off between source addresses
- The first run ended at `15:42:23Z`. The second began at `16:31:53Z`, 49 minutes later. The second ended at `21:11:33Z`. The third began at `22:00:07Z`, 48 minutes later.
- The runs never overlap. This looks like one job that moves from node to node [INFERENCE].
- The campaign stopped after `23:31:37Z`. None of the three IDs sent a request on `2026-12-04` before the capture pull on that day.

## Impact on AttackBox

- **Host:** the load average was `0.24` and the disk was `22%` full after the campaign. Responses are small and synthetic.
- **Data:** the capture file for `2026-12-03` grew to about `76 MB`, against about `4 MB` on a normal day. The findings exporters now cap repeats per client, service, and day. Totals still count every request.

## Defensive Takeaways & Detection Signals

1. **Do not block one address.** The run moved between three addresses with the same script. A block list lags behind the job and removes evidence.
2. **Detect the pattern, not the address.** Alert on one client that sends the same short arithmetic prompt to many model names, or that sustains a steady rate near five requests per second on a proxy port.
3. **Alert on bearer values that change on almost every request.** One client that sends tens of thousands of distinct tokens, after `401` responses on `/v1/models` and `/key/info`, marks a key validator.
4. **Never forward a validation prompt to a real model.** A correct answer to a canary prompt registers the endpoint as live inference. Keep the honeypot synthetic.
5. **Rate-limit at the gateway if it returns at higher volume.** Limit the request rate. Do not drop packets at the host. Then the sensor keeps the evidence and the capture file stays inside its size limit.
6. **Treat the values as third-party credentials.** Do not test, reuse, or publish them. The capture cannot identify their owners.
