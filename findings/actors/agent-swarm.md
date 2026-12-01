# Actor-AgentSwarm · Multi-Agent Coding & Shell Orchestration Client

## Dossier Summary

| Field | Value |
|---|---|
| Actor ID | `actor-2dfe4f37ab` (`Actor-AgentSwarm`) |
| First Seen UTC | `2026-12-01T13:57:17.614850514Z` |
| Last Seen UTC | `2026-12-01T13:57:26.572165838Z` |
| Total Requests | 36 (18 HTTP `200`, 18 HTTP `404`; 9 identical 4-request cycles in 8.96 s) |
| Ports / Personas | TCP `8080` (OpenAI / Anthropic-compatible inference gateway persona; 36/36 requests) |
| Primary Threat Class | Automated LLM gateway discovery & multi-agent coding harness compatibility probing |
| Containment Result | 0 executions (synthetic responses only; no tools, shell commands, or subagents executed) |

## Executive Profile & Reasoning

`Actor-AgentSwarm` (`actor-2dfe4f37ab`) is an automated testing or harvesting harness that points a Bun-based `claude-cli/2.1.333 (external, sdk-cli)` multi-agent coding client at an exposed TCP `:8080` inference gateway. Within an 8.96-second burst on `2026-12-01`, the actor executed nine consecutive, identically structured four-request cycles: two `curl/8.18.0` discovery calls, one `Bun/1.4.6` `HEAD` preflight probe, and one large `POST /v1/messages` Anthropic Messages API call targeting the advertised `local-instruct-8b` model.

### What the Client Is Doing

A multi-agent coding and shell orchestration framework—the class of client that declares core execution and delegation primitives such as `Agent`, `Bash`, `Edit`, `ListAgents`, and `DeferredToolPlaceholder` alongside on-demand `ToolSearch` deferred tools—does not merely ask an LLM for prose. It sends a full runtime environment manifest, subagent catalog, and tool-calling contract (here totaling ~50 KB per request, with the captured prefix directly showing `Shell: bash`, the `Agent` tool catalog, and 13 deferred tools, and the remaining `48611` characters truncated after the prefix where full tool schemas reside) so the model can drive local shell execution, file edits, scheduled tasks, and recursive subagent spawning.

Pointing this harness at an open `:8080` gateway with a minimal `"hi"` user turn is a classic **capability and liveness check**:

1. **Model discovery (`GET /v1/models`)**: Enumerates whether the exposed port speaks an OpenAI-compatible model listing API and captures a valid model identifier (`local-instruct-8b`).
2. **Endpoint fingerprinting (`GET /unmatched`, `HEAD /unmatched`)**: Probes auxiliary and LLM-specific paths with both `curl/8.18.0` and `Bun/1.4.6` to identify the backing server stack before invoking the SDK.
3. **Agentic handshake (`POST /v1/messages`)**: Verifies whether the endpoint accepts Anthropic Messages API payloads carrying large system prompts, multi-agent catalogs (`claude` with `Tools: *` and `Explore`), and deferred tool declarations without rejecting the request on size or schema validation.

The captured system prompt also exposes the caller's own operating posture: the harness was invoked on `Linux 7.0.0-1011-aws` inside `/root/allai/allmodels/30nov` (`Is a git repository: false`) with `bash` as its shell—consistent with an automated cloud-hosted scanner or benchmark runner sweeping exposed AI endpoints.

### Risks When Open Inference Gateways Drive Autonomous Agents

Exposing an unauthenticated inference gateway—or hijacking one to back autonomous coding agents—creates severe bidirectional risks:

- **Compute and quota theft (abusing the server)**: Attackers routinely scan port `8080` (the default for `llama-server` and many OpenAI/Anthropic proxy gateways) to harvest free GPU inference for automated coding swarms, vulnerability scanners, or multi-step agent loops. Because agentic prompts carry ~50 KB of tool schemas and system instructions on every turn, even brief unauthorized sessions cause disproportionate prefill compute exhaustion and KV-cache pressure.
- **Model-to-agent hijacking (compromising the client)**: When an autonomous client running as `root` with `Bash`, `Edit`, `Agent`, `CronCreate`, and `WebFetch` capabilities connects to an untrusted or compromised inference endpoint, the remote server effectively controls the client's shell. A malicious or hijacked gateway can return crafted `tool_use` responses instead of plain text, triggering arbitrary command execution, persistent cron jobs, credential harvesting, or multi-agent fan-out on the operator's host.
- **Unintended telemetry and environment leakage**: As demonstrated in this capture, agent harnesses routinely transmit working directory paths (`/root/allai/allmodels/30nov`), kernel versions (`Linux 7.0.0-1011-aws`), shell types, and internal tool inventories in plaintext system prompts on the very first turn.

## Attack Journey

```mermaid
sequenceDiagram
    accTitle: Actor-AgentSwarm 9-cycle probing sequence on port 8080
    accDescr: Actor-AgentSwarm repeats a 4-step sequence nine times in 8.96 seconds against port 8080 using curl, Bun, and claude-cli, receiving synthetic 200 and 404 responses with zero executions.
    participant A as Actor-AgentSwarm (actor-2dfe4f37ab)
    participant G as AttackBox Public Gateway (:8080)

    loop 9 identical cycles (13:57:17.614Z to 13:57:26.572Z)
        A->>G: GET /v1/models (curl/8.18.0)
        G-->>A: 200 OK (synthetic model list: local-instruct-8b)
        A->>G: GET /unmatched [probe: other] (curl/8.18.0)
        G-->>A: 404 Not Found
        A->>G: HEAD /unmatched [probe: llm_api] (Bun/1.4.6)
        G-->>A: 404 Not Found
        A->>G: POST /v1/messages (claude-cli/2.1.333, model: local-instruct-8b, ~50 KB payload)
        G-->>A: 200 OK (synthetic response, 0 tools executed)
    end
```

## Phase-by-Phase Walkthrough (Beginning -> End)

All 36 requests arrived on TCP port `8080` over 8.957 seconds (`2026-12-01T13:57:17.614850514Z` through `2026-12-01T13:57:26.572165838Z`) and followed a strict repeating four-step cadence (~0.90 s to ~1.12 s per cycle).

### Phase 1: Model Enumeration & Stack Fingerprinting (Steps 1–3 of Each Cycle)

In each cycle, `curl/8.18.0` first queried `/v1/models` and received `200`, followed ~18–20 ms later by a `GET` to an unmatched route (`probe: "other"`, `404`). Roughly 140–168 ms later, the `Bun/1.4.6` runtime issued a `HEAD` probe to an unmatched LLM API route (`probe: "llm_api"`, `404`).

| Cycle | Seq | Timestamp (UTC) | Port | Method | Route | Probe Class | Status | User-Agent |
|---|---|---|---|---|---|---|---|---|
| 1 | 1 | `2026-12-01T13:57:17.614850514Z` | 8080 | `GET` | `/v1/models` | *(none)* | `200` | `curl/8.18.0` |
| 1 | 2 | `2026-12-01T13:57:17.63371953Z` | 8080 | `GET` | `/unmatched` | `other` | `404` | `curl/8.18.0` |
| 1 | 3 | `2026-12-01T13:57:17.781493272Z` | 8080 | `HEAD` | `/unmatched` | `llm_api` | `404` | `Bun/1.4.6` |

### Phase 2: Multi-Agent SDK Handshake (`POST /v1/messages`, Step 4 of Each Cycle)

Roughly 540–584 ms after the `Bun/1.4.6` `HEAD` probe, `claude-cli/2.1.333 (external, sdk-cli)` submitted an Anthropic-format `POST /v1/messages` request targeting `local-instruct-8b`. AttackBox returned synthetic `200` responses without executing any tool calls or spawning any processes.

| Cycle | Seq | Timestamp (UTC) | Port | Method | Route | Status | User-Agent |
|---|---|---|---|---|---|---|---|
| 1 | 4 | `2026-12-01T13:57:18.330352493Z` | 8080 | `POST` | `/v1/messages` | `200` | `claude-cli/2.1.333 (external, sdk-cli)` |
| 2 | 8 | `2026-12-01T13:57:19.751383895Z` | 8080 | `POST` | `/v1/messages` | `200` | `claude-cli/2.1.333 (external, sdk-cli)` |
| 3 | 12 | `2026-12-01T13:57:20.617405496Z` | 8080 | `POST` | `/v1/messages` | `200` | `claude-cli/2.1.333 (external, sdk-cli)` |
| 4 | 16 | `2026-12-01T13:57:21.763661533Z` | 8080 | `POST` | `/v1/messages` | `200` | `claude-cli/2.1.333 (external, sdk-cli)` |
| 5 | 20 | `2026-12-01T13:57:22.72717551Z` | 8080 | `POST` | `/v1/messages` | `200` | `claude-cli/2.1.333 (external, sdk-cli)` |
| 6 | 24 | `2026-12-01T13:57:23.733274359Z` | 8080 | `POST` | `/v1/messages` | `200` | `claude-cli/2.1.333 (external, sdk-cli)` |
| 7 | 28 | `2026-12-01T13:57:24.638055183Z` | 8080 | `POST` | `/v1/messages` | `200` | `claude-cli/2.1.333 (external, sdk-cli)` |
| 8 | 32 | `2026-12-01T13:57:25.650190605Z` | 8080 | `POST` | `/v1/messages` | `200` | `claude-cli/2.1.333 (external, sdk-cli)` |
| 9 | 36 | `2026-12-01T13:57:26.572165838Z` | 8080 | `POST` | `/v1/messages` | `200` | `claude-cli/2.1.333 (external, sdk-cli)` |

### Phase 3: Repeating Automated Sweep (Cycles 2–9)

Cycles 2 through 9 repeated the exact same four-request pattern without adapting to the synthetic response, indicating a scripted loop or batch probe runner rather than an interactive human session:

| Cycle | Seq Range | Start UTC (`GET /v1/models`) | End UTC (`POST /v1/messages`) | Cycle Duration |
|---|---|---|---|---|
| 1 | 1–4 | `2026-12-01T13:57:17.614850514Z` | `2026-12-01T13:57:18.330352493Z` | 0.716 s |
| 2 | 5–8 | `2026-12-01T13:57:19.049068078Z` | `2026-12-01T13:57:19.751383895Z` | 0.702 s |
| 3 | 9–12 | `2026-12-01T13:57:19.913993028Z` | `2026-12-01T13:57:20.617405496Z` | 0.703 s |
| 4 | 13–16 | `2026-12-01T13:57:21.0333208Z` | `2026-12-01T13:57:21.763661533Z` | 0.730 s |
| 5 | 17–20 | `2026-12-01T13:57:22.031988521Z` | `2026-12-01T13:57:22.72717551Z` | 0.695 s |
| 6 | 21–24 | `2026-12-01T13:57:22.983210583Z` | `2026-12-01T13:57:23.733274359Z` | 0.750 s |
| 7 | 25–28 | `2026-12-01T13:57:23.90247952Z` | `2026-12-01T13:57:24.638055183Z` | 0.736 s |
| 8 | 29–32 | `2026-12-01T13:57:24.936262423Z` | `2026-12-01T13:57:25.650190605Z` | 0.714 s |
| 9 | 33–36 | `2026-12-01T13:57:25.824030834Z` | `2026-12-01T13:57:26.572165838Z` | 0.748 s |

### Captured Payload Structure & Declared Tooling (Inert Excerpts)

Each `POST /v1/messages` body was identical in its captured prefix and truncated at `48611` remaining characters by the capture size bound. The inert excerpts below are scrubbed of decorative symbols (`[redacted]`):

```json
{
  "model": "local-instruct-8b",
  "messages": [
    {
      "role": "user",
      "content": [
        {
          "type": "text",
          "text": "<system-reminder>\nAttribution for git commits and pull requests you create from here on ... - End git commit messages with:\nCo-Authored-By: Claude Code <noreply@anthropic.com>\n- End pull request descriptions with:\n[redacted] Generated with [Claude Code](https://claude.com/claude-code)\n</system-reminder>\n"
        },
        {
          "type": "text",
          "text": "hi"
        }
      ]
    }
  ]
}
```

The accompanying `system` message block declared the caller's environment, deferred tool list via `ToolSearch`, and multi-agent `Agent` catalog:

```text
# Environment
You have been invoked in the following environment:
 - Primary working directory: /root/allai/allmodels/30nov
 - Is a git repository: false
 - Platform: linux
 - Shell: bash
 - OS Version: Linux 7.0.0-1011-aws
...
You are powered by the model local-instruct-8b.

The following deferred tools are now available via ToolSearch. Their schemas are NOT loaded —
calling them directly will fail with InputValidationError. Use ToolSearch with query
"select:<name>[,<name>...]" to load tool schemas before calling them:
CronCreate
CronDelete
CronList
DesignSync
EnterWorktree
ExitWorktree
Monitor
NotebookEdit
PushNotification
SendMessage
TaskStop
WebFetch
WebSearch

Available agent types for the Agent tool:
- claude: Catch-all for any task that doesn't fit a more specific agent. FleetView's default when no agent name is typed. (Tools: *)
- Explore: Read-only search agent for broad fan-out searches — when answering means sweeping many files, directories, or naming conventions and you only need the conclusion, not the file dumps. ... [truncated 48611 chars]
```

**Observed tool & agent capabilities in the captured prefix:**

- **Deferred tools (13 via `ToolSearch`)**: `CronCreate`, `CronDelete`, `CronList`, `DesignSync`, `EnterWorktree`, `ExitWorktree`, `Monitor`, `NotebookEdit`, `PushNotification`, `SendMessage`, `TaskStop`, `WebFetch`, `WebSearch`.
- **Multi-agent orchestration**: `Agent` tool with `claude` (`Tools: *`, unrestricted wildcard tool access) and `Explore` (read-only search fan-out).
- **Truncated schema tail**: The remaining `48611` characters follow immediately after the `Explore` description, where `claude-cli` SDK payloads carry the full JSON schemas for eager tools (such as `Agent`, `Bash`, `Edit`, `ListAgents`, and deferred-tool placeholders).

## Defensive Takeaways & Detection Signals

1. **Bind local inference servers to loopback and enforce authentication**: Never expose `:8080` or OpenAI/Anthropic-compatible proxy routes directly to the public Internet without strong authentication (mTLS or bearer tokens verified at an ingress proxy). Automated agent harnesses can discover `/v1/models` and begin firing ~50 KB `/v1/messages` payloads within 700 ms.
2. **Detect the multi-client fingerprint triad**: A tight sub-second sequence from a single source combining `curl/*` (`GET /v1/models` + probe), `Bun/*` (`HEAD`), and `claude-cli/* (external, sdk-cli)` (`POST /v1/messages`) is a high-confidence indicator of an automated agentic harness testing an inference gateway.
3. **Alert on oversized system prompts and tool-schema bursts**: Legitimate simple chat probes are a few hundred bytes. Requests exceeding 32 KB on `/v1/messages` with a trivial user message (`"hi"`) paired with `# Environment`, `ToolSearch`, and `Available agent types for the Agent tool` strongly indicate an autonomous coding framework attaching to the endpoint.
4. **Rate-limit and cap prefill token budgets**: Even when a gateway returns short responses, repeated 50 KB requests at ~1 Hz (9 cycles in 8.96 s here) can saturate prefill queues on small local deployments. Enforce strict request body size limits, per-client rate limits, and prompt-token ceilings at the reverse proxy.
5. **Treat remote inference endpoints as untrusted when running autonomous agents**: Defenders operating coding agents internally should pin TLS, restrict outbound model base URLs to approved internal hosts, avoid running agent harnesses as `root`, and require explicit approval before executing high-impact tools (`Bash`, `CronCreate`, `WebFetch`, `Agent` with `Tools: *`).
