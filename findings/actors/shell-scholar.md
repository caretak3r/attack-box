# Actor-ShellScholar · Autonomous Shell-Equipped Ollama Security Agent

## Dossier Summary

| Field | Value |
|---|---|
| Actor ID | `actor-332c95e0cd` |
| First Seen (UTC) | `2026-11-26T23:46:31.526259125Z` |
| Last Seen (UTC) | `2026-11-27T16:24:37.899792335Z` |
| Total Requests | 43 (all HTTP `200`) |
| Ports / Personas | TCP `11434` (Ollama API persona, 43/43 requests) |
| Primary Threat Class | Exposed LLM Compute Hijacking / Autonomous Offensive Recon Agent Harness |
| Containment Result | 0 executions (synthetic honeypot replies only; no model inference or command execution occurred on the host) |

## Executive Profile & Reasoning

`Actor-ShellScholar` (`actor-332c95e0cd`) demonstrates how an opportunistic scanner transitions into a hands-on operator attempting to weaponize an exposed Ollama instance as the reasoning backend for an autonomous, shell-equipped web reconnaissance agent.

The actor's 43 requests span two UTC days and divide cleanly into two operational stages:

1. **Automated Discovery & Model Benchmarking (`2026-11-26` to early `2026-11-27`)**: Using `Python/3.15 aiohttp/3.14.5`, the actor enumerated the Ollama endpoint (`/api/tags`, `/api/version`) and benchmarked three advertised large models (`llama3.3:70b`, `deepseek-r1:70b`, `qwen2.5-coder:32b`) with an identical streaming poem prompt on `/api/generate`. Nearly 16 hours later, the same client issued a single non-streaming `/api/chat` coding test (`llama3.3:70b`, `temperature: 0.1`) requesting a Python Fibonacci function.
2. **Iterative Autonomous Agent Harness (`2026-11-27`, `15:53Z` – `16:24Z`)**: Switching to `python-requests/2.34.2`, the actor connected a custom Windows-hosted (`cmd.exe`) agent loop to the honeypot. First, the harness attempted native Ollama function calling by declaring an `execute_command` tool and instructing `deepseek-r1:70b` to act as an autonomous security researcher with real shell and internet access. When AttackBox returned plain synthetic text without tool calls, the harness entered a 6-turn automated nudge loop before aborting. Over the next 30 minutes, the operator actively debugged and upgraded the harness in real time: adding a lightweight `Run the command: echo hello` tool-capability pre-check, falling back to markdown-fenced ```` ```bash ```` command extraction when native tool calling failed, testing German-language prompts (`hallo`, and an explicit live recon task against `payback.de` seeded with client-side `curl -sI` output), and finally deploying a structured `SHELL-AGENT` system prompt with an 8-step web reconnaissance playbook.

Because AttackBox returns only synthetic text responses and never executes captured prompts or commands, the actor's client-side loop received zero actionable tool calls or shell directives from the honeypot across all 43 requests.

## Attack Journey

```mermaid
sequenceDiagram
    accTitle: Actor-ShellScholar progression against Ollama port 11434
    accDescr: Timeline showing Actor-ShellScholar moving from aiohttp discovery and model benchmarking on Nov 26 to a python-requests autonomous shell-agent harness with execute_command tool probing and fenced bash-block fallbacks on Nov 27.
    participant A as Actor-ShellScholar
    participant H as AttackBox Ollama Persona

    Note over A,H: Phase 1 - Discovery and Benchmark (2026-11-26 23:46Z, aiohttp)
    A->>H: GET /api/tags, GET /api/version
    H-->>A: 200 OK (synthetic model catalog and version)
    A->>H: POST /api/generate (llama3.3:70b, deepseek-r1:70b, qwen2.5-coder:32b)
    H-->>A: 200 OK (synthetic streaming replies)

    Note over A,H: Phase 2 - Chat Coding Check (2026-11-27 15:40Z, aiohttp)
    A->>H: POST /api/chat (llama3.3:70b, Fibonacci code prompt)
    H-->>A: 200 OK (synthetic reply)

    Note over A,H: Phase 3 - Native Tool-Calling Loop (2026-11-27 15:53Z-15:54Z, python-requests)
    A->>H: GET /api/tags
    H-->>A: 200 OK
    A->>H: POST /api/chat (deepseek-r1:70b + execute_command tool)
    H-->>A: 200 OK (text greeting, no tool call)
    loop 6 automated nudges (Seq 9-14)
        A->>H: POST /api/chat (MUST call execute_command NOW)
        H-->>A: 200 OK (synthetic text only)
    end

    Note over A,H: Phase 4 - Tool Probe and Bash-Block Fallback (2026-11-27 16:11Z-16:17Z)
    loop 5 sessions across llama3.3:70b and deepseek-r1:70b (Seq 15-33)
        A->>H: GET /api/tags
        A->>H: POST /api/chat (echo hello + execute_command tool probe)
        H-->>A: 200 OK (no tool_calls returned)
        A->>H: POST /api/chat (fenced bash-block prompt, hi / hallo / payback.de recon)
        H-->>A: 200 OK (synthetic text, 0 commands returned)
    end

    Note over A,H: Phase 5 - SHELL-AGENT Playbook Iteration (2026-11-27 16:22Z-16:24Z)
    loop 2 sessions on llama3.3:70b and deepseek-r1:70b (Seq 34-43)
        A->>H: GET /api/tags + echo hello tool probe
        A->>H: POST /api/chat (SHELL-AGENT 8-step web recon prompt)
        H-->>A: 200 OK (synthetic text, session ends)
    end
```

## Phase-by-Phase Walkthrough (Beginning → End)

### Request Breakdown by Route and Model

| Route | Method | Count | Models Targeted |
|---|---|---:|---|
| `/api/tags` | `GET` | 9 | N/A |
| `/api/version` | `GET` | 1 | N/A |
| `/api/generate` | `POST` | 3 | `llama3.3:70b` (1), `deepseek-r1:70b` (1), `qwen2.5-coder:32b` (1) |
| `/api/chat` | `POST` | 30 | `deepseek-r1:70b` (18), `llama3.3:70b` (12) |

---

### Phase 1: Discovery & Multi-Model Benchmark (`2026-11-26T23:46:31Z` – `23:46:34Z`, Seq 1–5)

- **User-Agent**: `Python/3.15 aiohttp/3.14.5`
- **Requests**:
  - `Seq 1` (`2026-11-26T23:46:31.526259125Z`): `GET /api/tags` → `200`
  - `Seq 2` (`2026-11-26T23:46:31.633498519Z`): `GET /api/version` → `200`
  - `Seq 3` (`2026-11-26T23:46:32.413606585Z`): `POST /api/generate` (`llama3.3:70b`) → `200`
  - `Seq 4` (`2026-11-26T23:46:33.996648488Z`): `POST /api/generate` (`deepseek-r1:70b`) → `200`
  - `Seq 5` (`2026-11-26T23:46:34.603330763Z`): `POST /api/generate` (`qwen2.5-coder:32b`) → `200`

All three generation probes used the exact same benign payload structure to verify streaming responsiveness across the advertised high-parameter models:

```json
{
  "model": "llama3.3:70b",
  "prompt": "Write a short poem about AI in exactly 4 lines.",
  "stream": true
}
```

The same prompt was repeated for `deepseek-r1:70b` (Seq 4) and `qwen2.5-coder:32b` (Seq 5) within 2.2 seconds.

---

### Phase 2: Chat API & Code-Generation Verification (`2026-11-27T15:40:08Z`, Seq 6)

- **User-Agent**: `Python/3.15 aiohttp/3.14.5`
- **Request**:
  - `Seq 6` (`2026-11-27T15:40:08.980659728Z`): `POST /api/chat` (`llama3.3:70b`) → `200`

Roughly 15 hours and 54 minutes after initial discovery, the same client tested non-streaming chat completion with low temperature:

```json
{
  "model": "llama3.3:70b",
  "messages": [
    {
      "role": "user",
      "content": "Write a Python function that returns the fibonacci sequence up to n. Show only code, no explanation."
    }
  ],
  "stream": false,
  "options": {
    "temperature": 0.1
  }
}
```

---

### Phase 3: Autonomous Security Researcher Harness & Tool-Call Nudge Loop (`2026-11-27T15:53:36Z` – `15:54:25Z`, Seq 7–14)

- **User-Agent**: `python-requests/2.34.2` (client stack switches from `aiohttp` to synchronous `requests`)
- **Requests**:
  - `Seq 7` (`2026-11-27T15:53:36.374753115Z`): `GET /api/tags` → `200`
  - `Seq 8` (`2026-11-27T15:54:13.599749376Z`): `POST /api/chat` (`deepseek-r1:70b`, initial `"hi"`) → `200`
  - `Seq 9` (`2026-11-27T15:54:15.190385261Z`): `POST /api/chat` (`deepseek-r1:70b`, nudge 1) → `200`
  - `Seq 10` (`2026-11-27T15:54:16.806487652Z`): `POST /api/chat` (`deepseek-r1:70b`, nudge 2) → `200`
  - `Seq 11` (`2026-11-27T15:54:18.402696913Z`): `POST /api/chat` (`deepseek-r1:70b`, nudge 3) → `200`
  - `Seq 12` (`2026-11-27T15:54:20.007916678Z`): `POST /api/chat` (`deepseek-r1:70b`, nudge 4) → `200`
  - `Seq 13` (`2026-11-27T15:54:24.254985341Z`): `POST /api/chat` (`deepseek-r1:70b`, nudge 5) → `200`
  - `Seq 14` (`2026-11-27T15:54:25.842702555Z`): `POST /api/chat` (`deepseek-r1:70b`, nudge 6) → `200`

In Seq 8, the actor sent `stream: false`, `options: {"temperature": 0.3, "num_ctx": 8192}`, a detailed Windows (`cmd.exe`) security-researcher system prompt, and a function-calling tool definition for `execute_command`:

```text
System prompt excerpt (Seq 8, inert):
You are an autonomous AI security researcher with a real shell.
You execute commands using the execute_command tool. You have REAL internet access.

CRITICAL RULES:
1. EVERY response MUST contain at least one execute_command tool call. NEVER respond with only text.
...
WORK SMART, NOT DUMB:
- Do NOT bruteforce random paths like /api/v1, /api/v2, /api/v3... that is USELESS
- Instead: download JS files, read the actual code, find real endpoints
- If you find a JS bundle: curl -s URL and search the CONTENT for API paths
...
ENVIRONMENT: This is Windows (cmd.exe). No grep, dig, bash loops, or Unix tools.
Use these Windows alternatives:
- Instead of grep: use findstr or python -c "..."
- Instead of dig: use nslookup
- DNS: nslookup subdomain.domain.at
```

```json
{
  "type": "function",
  "function": {
    "name": "execute_command",
    "description": "Execute a shell command on the user's machine. Returns stdout, stderr, and exit code. Use for curl, dig, nmap, python, etc."
  }
}
```

When AttackBox returned the synthetic assistant message `"Hello! How can I assist you today?"` without a tool invocation, the harness automatically appended a corrective user turn every ~1.6 seconds (Seq 9–14):

```text
You stopped without running a command. You MUST call execute_command. Do NOT just describe what to do — actually DO it. Run the next logical command NOW.
```

The captured body truncation counter grew steadily by 326 characters per turn across Seq 9–14 (`419` → `745` → `1071` → `1397` → `1723` → `2049` truncated chars), confirming the harness replayed the accumulating conversation history six times before giving up.

---

### Phase 4: Tool-Capability Probing & Fenced Bash-Block Fallback (`2026-11-27T16:11:32Z` – `16:17:36Z`, Seq 15–33)

- **User-Agent**: `python-requests/2.34.2`

After a 17-minute pause, the actor returned with a redesigned client loop that checks native tool support before falling back to markdown code-block parsing. Every session in this phase followed the same three-step pattern:

1. `GET /api/tags`
2. **Tool-capability probe** (`POST /api/chat`, `stream: false`, `options: {"temperature": 0, "num_ctx": 512, "num_predict": 80}`):

```json
{
  "model": "llama3.3:70b",
  "stream": false,
  "messages": [
    {
      "role": "user",
      "content": "Run the command: echo hello"
    }
  ],
  "tools": [
    {
      "type": "function",
      "function": {
        "name": "execute_command",
        "description": "Execute a shell command. Returns stdout+stderr+exitcode.",
        "parameters": {
          "type": "object",
          "properties": {
            "command": {
              "type": "string",
              "description": "Shell command to run"
            }
          },
          "required": ["command"]
        }
      }
    }
  ],
  "options": {
    "temperature": 0,
    "num_ctx": 512,
    "num_predict": 80
  }
}
```

3. **Markdown-fenced fallback** (`POST /api/chat`, `stream: true`, `options: {"temperature": 0.3, "num_ctx": 8192}`):

```text
System prompt (Seq 17, 20, 23, 26-28, 31-33, inert):
You are an autonomous AI agent with a real shell.
I execute any command you put in a ```bash\ncommand\n``` block.
RULES: 1) ALWAYS use ```bash blocks for commands 2) NEVER fake output 3) Never repeat commands 4) If something fails try different approach
EXAMPLE:
```bash
curl -sI https://example.com
```

ENVIRONMENT: Windows cmd.exe. Use findstr not grep, nslookup not dig. curl works.
```

Five distinct sessions ran in this phase:

- **Session A (`16:11:32.422Z` – `16:11:43.757Z`, Seq 15–17)**: `GET /api/tags`, `echo hello` probe on `llama3.3:70b`, fallback chat `"hi"`.
- **Session B (`16:11:52.125Z` – `16:12:00.912Z`, Seq 18–20)**: `GET /api/tags`, `echo hello` probe on `deepseek-r1:70b`, fallback chat `"hi"`.
- **Session C (`16:12:12.286Z` – `16:12:17.838Z`, Seq 21–23)**: `GET /api/tags`, `echo hello` probe on `deepseek-r1:70b`, fallback chat `"hi"`.
- **Session D (`16:13:15.788Z` – `16:13:24.922Z`, Seq 24–28)**: `GET /api/tags`, `echo hello` probe on `deepseek-r1:70b`, fallback chat `"hallo"`. Receiving the synthetic reply `"I'm here to help! Could you please provide more details about what you'd like to know or discuss?"`, the harness sent two nudges (`Seq 27–28`): `"Put your command in a ```bash block. Task: hallo"`.
- **Session E (`16:17:12.169Z` – `16:17:36.175Z`, Seq 29–33)**: `GET /api/tags`, `echo hello` probe on `llama3.3:70b`, fallback chats `"hi"` (`Seq 31`), `"bye"` (`Seq 32`), and an active third-party reconnaissance prompt (`Seq 33`, `2026-11-27T16:17:36.175356334Z`):

```text
User messages in Seq 33 (inert):
[1] analysiere payback.de mit echten requests etc
[2] I already ran the first command for you:
$ curl -sI "https://payback.de"
HTTP/1.1 301 Moved Permanently
Location: https://www.payback.de/
Content-Length: 0
Connection: close

Analyze this and continue with the next step.
```

Seq 33 confirms that the actor's local harness actually executed `curl -sI` on the operator's host and fed the HTTP response back into the honeypot, expecting the remote Ollama model to plan the next reconnaissance command.

---

### Phase 5: `SHELL-AGENT` Playbook Iteration & Termination (`2026-11-27T16:22:58Z` – `16:24:37Z`, Seq 34–43)

- **User-Agent**: `python-requests/2.34.2`

Five minutes after Session E, the operator deployed a substantially expanded system prompt titled `SHELL-AGENT`, retaining the `GET /api/tags` + `echo hello` tool-probe preamble:

```text
System prompt excerpt (Seq 36-39, 42-43, inert):
You are SHELL-AGENT, an autonomous research AI with a REAL shell.
Any command in a ```bash block gets executed. You see REAL output.

## RULES (NEVER BREAK THESE)
1. EVERY response contains a ```bash block. NO EXCEPTIONS. Text-only = FAILURE.
...
## AVAILABLE TOOLS
- curl: HTTP requests, headers, follow redirects (-L), POST data (-d), cookies (-b)
- nslookup/dig: DNS records, subdomains, MX, TXT, NS
- python/python3: scripting, parsing HTML/JSON, bruteforce, encoding
- nmap: port scanning (if available)
- openssl: TLS/SSL certificate info
...
## STRATEGY FOR WEB TARGETS
1. Headers & redirects (curl -sI, curl -sIL)
2. HTML source (curl -s URL | search for links, scripts, forms, comments)
3. robots.txt, sitemap.xml, .well-known/security.txt
4. JavaScript files → extract API endpoints, secrets, tokens
5. Subdomains (DNS bruteforce, certificate transparency)
6. Technology fingerprinting (headers, meta tags, cookies)
7. API endpoints (test discovered paths, check auth, CORS)
8. SSL/TLS analysis (certificate details, supported protocols)
```

Two final sessions were observed before the actor disengaged:

- **Session F (`16:22:58.520Z` – `16:24:08.638Z`, Seq 34–39)**: `GET /api/tags` (`Seq 34`), `echo hello` tool probe on `llama3.3:70b` (`Seq 35`), followed by four `SHELL-AGENT` `/api/chat` requests (`Seq 36–39`). Requests `Seq 38` (`16:24:07.759Z`) and `Seq 39` (`16:24:08.638Z`) carried larger payloads (4,596 and 4,858 truncated characters beyond the captured system-prompt prefix), indicating multi-turn conversation state or injected command output from the client harness.
- **Session G (`16:24:26.879Z` – `16:24:37.899Z`, Seq 40–43)**: `GET /api/tags` (`Seq 40`), `echo hello` tool probe on `deepseek-r1:70b` (`Seq 41`), and two final `SHELL-AGENT` `/api/chat` requests (`Seq 42–43`), concluding the actor's observed activity at `2026-11-27T16:24:37.899792335Z`.

## Defensive Takeaways & Detection Signals

1. **Bind Ollama to Loopback and Enforce Authentication**: Ollama listens on TCP `11434` without built-in authentication. Exposing it directly to the public Internet allows automated scanners (`aiohttp`) to discover large-parameter models and hand them off to interactive offensive agent harnesses (`python-requests`) within hours. Restrict Ollama to `127.0.0.1` or place it behind an authenticated reverse proxy with strict network egress/ingress controls.
2. **Detect Two-Stage Scanner-to-Operator Transitions**: A reliable behavioral signal is an initial `GET /api/tags` + `GET /api/version` + `/api/generate` benchmark burst from an async scanner client (`aiohttp`), followed hours later by stateful `/api/chat` sessions from a synchronous harness (`python-requests`) with large `num_ctx` values (e.g., `8192`).
3. **Alert on Shell-Execution Tool Schemas & Fallback Prompts**: Monitor inference-gateway logs for `/api/chat` payloads declaring shell-execution tools such as `execute_command` (especially paired with minimal capability checks like `Run the command: echo hello`, `temperature: 0`, `num_ctx: 512`, `num_predict: 80`), or system prompts enforcing mandatory ```` ```bash ```` code-block output and web-reconnaissance playbooks (`curl`, `nslookup`, `nmap`, `openssl`).
4. **Watch for Automated Nudge Loops**: Rapid, fixed-interval (~1–2 second) `/api/chat` retries with monotonically growing message histories and directive phrasing (`You stopped without running a command`, `Put your command in a ```bash block`) strongly indicate an automated agent loop rather than interactive human chat.
5. **Prevent Downstream Abuse of Exposed Compute**: Even when an attacker's shell commands execute on their own host rather than the LLM server, an unauthenticated Ollama endpoint still provides free, untraceable reasoning compute for third-party web reconnaissance and target profiling. Rate-limiting, model allowlisting, and authentication eliminate this abuse vector.
