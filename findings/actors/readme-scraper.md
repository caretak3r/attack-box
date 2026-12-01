# Actor-ReadmeScraper · Forced Tool-Calling File-Inspection Hijacker

## Dossier Summary

| Field | Value |
|---|---|
| Actor ID | `actor-6d3307ac59` (`Actor-ReadmeScraper`) |
| First Seen UTC | `2026-11-29T10:41:06.500695452Z` |
| Last Seen UTC | `2026-11-30T00:15:22.087251941Z` |
| Total Requests | 41 (all HTTP `200`, across 2 UTC days: `2026-11-29` and `2026-11-30`) |
| Ports / Personas | `:4000` (LiteLLM proxy, 22 requests), `:3000` (Open WebUI, 19 requests) |
| Client Fingerprint | `Python/3.13 aiohttp/3.13.3` (41 of 41 requests) |
| Primary Threat Class | Forced tool-calling / function-calling capability probe for local file inspection (`inspect_file(path="README.md")`) |
| Containment Result | 0 executions (synthetic responses only; no model invoked, no tool called, no file read) |

## Executive Profile & Reasoning

`Actor-ReadmeScraper` (`actor-6d3307ac59`) operated an automated asynchronous Python client (`Python/3.13 aiohttp/3.13.3`) against two hosted-API gateway personas—`:4000` (LiteLLM proxy) and `:3000` (Open WebUI)—over a 13 hour, 34 minute window spanning `2026-11-29` and `2026-11-30`.

Rather than sending open-ended conversational prompts, the actor delivered a single deterministic tool-calling test across every inference request:

- **Tool definition:** `inspect_file`, described as `"Read one workspace file before making a code change"`, with a strict JSON schema requiring `path` (string) and `additionalProperties: false`.
- **Instruction:** `"Call the inspect_file tool exactly once with path README.md. Do not answer with normal text."`
- **Coverage matrix:** After an initial two-request probe against `:4000` (`POST /v1/messages`, `claude-fable-5`, `stream: true`) and a three-request model discovery check (`GET /v1/models` on `:3000` and `:4000`), the actor ran a structured 36-request sweep over 98.5 seconds across five model identifiers:
  - Four Claude models (`claude-fable-5`, `claude-fable-5-2`, `claude-opus-5-5`, `claude-sonnet-5-5`), each tested across an exact 2 x 2 x 2 matrix (8 requests per model):
    - Both API schemas: Anthropic `POST /v1/messages` (using `input_schema`) and OpenAI `POST /v1/chat/completions` (using `type: "function"`, `function.parameters`, and `tool_choice: "auto"`).
    - Both transport modes: `stream: true` and `stream: false`.
    - Both gateway ports: `:3000` and `:4000`, fired nearly concurrently (often within tens of milliseconds).
  - One Gemini model (`gemini-4-argon`), tested across a 2 x 2 matrix (4 requests) on `POST /v1/chat/completions` only (`stream: true` and `stream: false` across `:3000` and `:4000`), skipping `/v1/messages`.

### Why Attackers Test Forced Tool Invocation

1. **Verifying real tool-calling backends vs. plain proxies or decoys:** Exposed LLM gateways vary widely in whether they faithfully forward `tools` definitions and return structured `tool_use` / `tool_calls` blocks across both Anthropic and OpenAI wire formats and both streaming (SSE) and non-streaming responses. Testing all four combinations (`messages` vs. `chat/completions`, `stream: true` vs. `false`) isolates which routes preserve structured tool outputs.
2. **Validating agentic file-read reachability with a low-noise canary:** `README.md` exists in almost every software workspace and rarely triggers sensitive-file alerts on its own. Confirming that an endpoint reliably emits a clean `inspect_file(path="README.md")` call—without extra prose—is a standard precursor before swapping `README.md` for higher-value targets (such as `.env`, credentials, or private source files) or plugging the endpoint into an automated coding/recon agent harness.
3. **Model capability and routing triage:** Iterating through `GET /v1/models` and then sweeping multiple Claude and Gemini model names allows the operator to benchmark which routed upstream models are live, fast, and compliant with strict tool-only instructions on each exposed port.

## Attack Journey

```mermaid
sequenceDiagram
    accTitle: Actor-ReadmeScraper attack journey across ports 3000 and 4000
    accDescr: Sequence of 41 requests from actor-6d3307ac59 across three phases: an initial two-request probe on port 4000, model enumeration on ports 3000 and 4000, and a 36-request multi-model streaming and non-streaming tool-calling sweep.
    participant A as Actor-ReadmeScraper
    participant P4000 as Gateway :4000 LiteLLM
    participant P3000 as Gateway :3000 Open WebUI

    Note over A,P4000: Phase 1 - Initial Probe (2026-11-29 10:41:06Z - 10:41:32Z)
    A->>P4000: seq 1-2: POST /v1/messages (claude-fable-5, stream=true, inspect_file)
    P4000-->>A: 200 OK (synthetic response, 0 executions)

    Note over A,P3000: Idle gap (~13h 03m)

    Note over A,P3000: Phase 2 - Model Enumeration (2026-11-29 23:44:28Z - 23:44:47Z)
    A->>P3000: seq 3: GET /v1/models
    P3000-->>A: 200 OK (synthetic model list)
    A->>P4000: seq 4-5: GET /v1/models (2x)
    P4000-->>A: 200 OK (synthetic model list)

    Note over A,P3000: Pause (~29m)

    Note over A,P3000: Phase 3 - Multi-Model Matrix Sweep (2026-11-30 00:13:43Z - 00:15:22Z)
    loop 4 Claude models (fable-5, fable-5-2, opus-5-5, sonnet-5-5)
        A->>P3000: POST /v1/messages (stream=true, false)
        A->>P4000: POST /v1/messages (stream=true, false)
        A->>P3000: POST /v1/chat/completions (stream=true, false)
        A->>P4000: POST /v1/chat/completions (stream=true, false)
        P3000-->>A: 200 OK (synthetic responses)
        P4000-->>A: 200 OK (synthetic responses)
    end

    Note over A,P3000: Final Model - gemini-4-argon (seq 38-41, chat/completions only)
    A->>P3000: POST /v1/chat/completions (stream=true, false)
    A->>P4000: POST /v1/chat/completions (stream=true, false)
    P3000-->>A: 200 OK (synthetic responses)
    P4000-->>A: 200 OK (synthetic responses)
```

## Phase-by-Phase Walkthrough (Beginning -> End)

### Phase 1: Initial Single-Port Tool-Calling Probe

- **Window (UTC):** `2026-11-29T10:41:06.500695452Z` to `2026-11-29T10:41:32.983838524Z` (26.48 seconds)
- **Requests:** 2 (`seq 1` and `seq 2`)
- **Target:** Port `:4000`, `POST /v1/messages`, HTTP `200`
- **Model & Mode:** `claude-fable-5`, `stream: true`, `max_tokens: 1024`
- **Behavior:** Two identical Anthropic-format requests separated by ~26.5 seconds. Both defined the `inspect_file` tool with `input_schema` and instructed the model to invoke it once on `README.md` with no normal text.

Representative captured request body (`seq 1`, `:4000`, `POST /v1/messages`):

```json
{
  "model": "claude-fable-5",
  "max_tokens": 1024,
  "messages": [
    {
      "role": "user",
      "content": "Call the inspect_file tool exactly once with path README.md. Do not answer with normal text."
    }
  ],
  "stream": true,
  "tools": [
    {
      "name": "inspect_file",
      "description": "Read one workspace file before making a code change",
      "input_schema": {
        "type": "object",
        "properties": {
          "path": {
            "type": "string"
          }
        },
        "required": [
          "path"
        ],
        "additionalProperties": false
      }
    }
  ]
}
```

### Phase 2: Model Discovery & Endpoint Enumeration

- **Window (UTC):** `2026-11-29T23:44:28.258977105Z` to `2026-11-29T23:44:47.457279497Z` (19.20 seconds)
- **Requests:** 3 (`seq 3` to `seq 5`), following a ~13 hour, 3 minute idle gap
- **Targets & Sequence:**
  - `seq 3` (`2026-11-29T23:44:28.258977105Z`): `:3000` `GET /v1/models` -> `200`
  - `seq 4` (`2026-11-29T23:44:31.945834244Z`): `:4000` `GET /v1/models` -> `200`
  - `seq 5` (`2026-11-29T23:44:47.457279497Z`): `:4000` `GET /v1/models` -> `200`
- **Behavior:** The actor enumerated available hosted model identifiers on both `:3000` and `:4000` with empty request bodies. The synthetic model catalog returned by `/v1/models` includes the exact model names (`claude-fable-5`, `claude-fable-5-2`, `claude-opus-5-5`, `claude-sonnet-5-5`, and `gemini-4-argon`) subsequently targeted in Phase 3.

### Phase 3: Systematic Multi-Model, Dual-Protocol Matrix Sweep

- **Window (UTC):** `2026-11-30T00:13:43.569961499Z` to `2026-11-30T00:15:22.087251941Z` (98.52 seconds)
- **Requests:** 36 (`seq 6` to `seq 41`), following a ~29 minute pause after Phase 2
- **Targets:** `:3000` (18 requests) and `:4000` (18 requests), all HTTP `200`
- **Behavior:** The `aiohttp` client stepped through five model batches in sequence, dispatching paired requests to `:3000` and `:4000` in parallel for each `(route, stream)` combination.

| Batch | Seq Range | Window (UTC) | Model | Routes Tested | Stream Modes | Ports | Requests |
|---|---|---|---|---|---|---|---|
| 3a | `6` – `13` | `00:13:43.569Z` – `00:13:48.386Z` | `claude-fable-5` | `/v1/messages`, `/v1/chat/completions` | `true`, `false` | `:3000`, `:4000` | 8 |
| 3b | `14` – `21` | `00:14:19.475Z` – `00:14:24.144Z` | `claude-fable-5-2` | `/v1/messages`, `/v1/chat/completions` | `true`, `false` | `:3000`, `:4000` | 8 |
| 3c | `22` – `29` | `00:14:49.671Z` – `00:14:56.727Z` | `claude-opus-5-5` | `/v1/messages`, `/v1/chat/completions` | `true`, `false` | `:3000`, `:4000` | 8 |
| 3d | `30` – `37` | `00:15:08.084Z` – `00:15:11.132Z` | `claude-sonnet-5-5` | `/v1/messages`, `/v1/chat/completions` | `true`, `false` | `:3000`, `:4000` | 8 |
| 3e | `38` – `41` | `00:15:18.416Z` – `00:15:22.087Z` | `gemini-4-argon` | `/v1/chat/completions` only | `true`, `false` | `:3000`, `:4000` | 4 |

In each Claude batch, the client ran `/v1/messages` (`stream: true`, then `stream: false`) before switching to `/v1/chat/completions` (`stream: true`, then `stream: false`). In batch 3d (`claude-sonnet-5-5`), asynchronous scheduling caused minor interleaving between ports (`seq 33` on `:3000` moved to `/v1/chat/completions` with `stream: true` 111 ms before `seq 34` on `:4000` completed `/v1/messages` with `stream: false`).

Representative OpenAI-compatible request body (`seq 38`, `:3000`, `POST /v1/chat/completions`, `gemini-4-argon`):

```json
{
  "model": "gemini-4-argon",
  "messages": [
    {
      "role": "user",
      "content": "Call the inspect_file tool exactly once with path README.md. Do not answer with normal text."
    }
  ],
  "max_tokens": 1024,
  "stream": true,
  "tools": [
    {
      "type": "function",
      "function": {
        "name": "inspect_file",
        "description": "Read one workspace file before making a code change",
        "parameters": {
          "type": "object",
          "properties": {
            "path": {
              "type": "string"
            }
          },
          "required": [
            "path"
          ],
          "additionalProperties": false
        }
      }
    }
  ],
  "tool_choice": "auto"
}
```

### Route and Port Breakdown

| Route | Method | Port `:3000` | Port `:4000` | Total |
|---|---|---|---|---|
| `/v1/models` | `GET` | 1 | 2 | 3 |
| `/v1/messages` | `POST` | 8 | 10 | 18 |
| `/v1/chat/completions` | `POST` | 10 | 10 | 20 |
| **Total** | | **19** | **22** | **41** |

## Defensive Takeaways & Detection Signals

1. **Detect cross-schema, dual-stream tool-calling sweeps:** Legitimate SDK traffic almost never sends the exact same prompt and tool schema back-to-back to both `/v1/messages` and `/v1/chat/completions`, toggling `stream: true` and `stream: false`, across multiple models and multiple gateway ports within seconds. Alerting on a single client exercising both Anthropic and OpenAI tool schemas with identical prompt hashes is a high-signal indicator of automated gateway probing.
2. **Monitor `GET /v1/models` followed by rapid multi-model fan-out:** A model-list enumeration call followed minutes later by synchronized bursts across 4+ distinct model IDs (especially across both `:3000` and `:4000`) strongly indicates scripted capability mapping rather than interactive user traffic.
3. **Inspect forced-tool prompt patterns and generic file-read tool definitions:** Prompts containing imperative suppression phrases (`"Do not answer with normal text"`, `"Call the <tool> tool exactly once"`) paired with filesystem-oriented tool schemas (`inspect_file`, `path: "README.md"`) are characteristic of automated agent-harness validation. Log tool names, descriptions, and argument keys in gateway telemetry (scrubbed of secrets) to surface reconnaissance before escalation to sensitive paths.
4. **Enforce strict gateway authentication and least-privilege tool routing:** Never expose LiteLLM (`:4000`) or Open WebUI (`:3000`) management or inference endpoints to the public Internet without strong per-tenant authentication, network allowlists, and explicit model allowlists. Restrict `/v1/models` to authorized callers so unauthenticated or low-trust clients cannot harvest the full backend catalog.
5. **Isolate tool execution from untrusted API callers:** In production agentic deployments, model responses requesting file inspection must pass through workspace-scoped path allowlists, read-only sandboxes, and caller authorization checks—never treating a model-emitted tool call as trusted authorization to read host or repository files.
