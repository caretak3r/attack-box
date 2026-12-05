# AttackBox Findings Archive

Consolidated defensive research telemetry captured from the public AttackBox honeypot across ten simulated AI API ports (`80`, `443`, `1234`, `3000`, `4000`, `8000`, `8080`, `8188`, `8888`, `11434`). Every response returned by the gateway is synthetic; zero models, tools, workflows, or commands were executed.

[Explore the interactive 3D Findings Dashboard](https://silent.engineer/attack-box/findings/) · [Organized Service Logs (`findings/logs/`)](logs/README.md) · [Sanitized telemetry JSON](telemetry.json)

<!-- generated:totals -->
## Snapshot Totals (Nov 25 – Dec 4, 2026 UTC)

Counts come from [`telemetry.json`](telemetry.json), generated 2026-12-04 15:01 UTC. Dec 4 is a partial day.

| Metric | Observed Count |
|---|---:|
| Outside HTTP requests | 189,634 |
| AI-targeted requests (across 7 AI attack vectors) | 149,383 |
| Distinct anonymized outside actors | 3,567 |
| Distinct AI-probing actors | 943 |
| Tool-calling & agentic hijack requests | 139 |
| MCP (Model Context Protocol) JSON-RPC probes | 168 |
| Open WebUI arbitrary tool RCE probes | 863 |
| ComfyUI workflow & engine probes | 1,431 |
| Canary & deterministic fingerprinting probes | 52,157 |
| Host container egress blocks (`CONTAINER-EGRESS-BLOCK`) | 30,431 |
| Retained Falco runtime events (none after Dec 2) | 3,941 |
<!-- /generated:totals -->

One scripted client accounts for most of the growth. On Dec 3, three source IDs sent about 138,000 requests to port 4000 (`145,083` outside requests that day). See the [canary prober dossier](actors/canary-prober.md).

## Observed AI Attack Vectors

<!-- generated:vectors -->
| Attack Vector | Requests | Primary Targets & Observed Behavior |
|---|---:|---|
| **Tool-Calling & Agentic Hijack** | 139 | Requests supplying executable tool schemas (`inspect_file`, `execute_command`, `get_weather`, plus autonomous coding/red-team toolchains `Bash`, `Read`, `Write`, `Edit`, `Skill`, `report_finding`, `record_intelligence`). Top routes: `POST /v1/chat/completions` (84), `POST /v1/messages` (41), `POST /api/chat` (14). |
| **MCP Protocol Probe** | 168 | JSON-RPC handshakes against `/mcp`: `initialize`, `tools/list`, `notifications/initialized`, and `tools/call`. Top routes: `GET /mcp` (98), `POST /mcp` (70). |
| **Open WebUI Tool RCE** | 863 | Automated cycles of account signup, tool creation, tool listing, and tool deletion. Top routes: `DELETE /api/v1/tools/id/{id}/delete` (294), `POST /api/v1/auths/signup` (204), `GET /api/v1/tools/` (166), `POST /api/v1/tools/create` (148). |
| **ComfyUI Workflow Probe** | 1,431 | Enumeration of `/system_stats`, `/history`, and `/queue`, and workflow injection POSTs to `/prompt`. Top routes: `GET /system_stats` (846), `POST /prompt` (186), `GET /history` (141), `GET /queue` (121). |
| **Canary & Fingerprinting** | 52,157 | Anti-honeypot canary models (`nonexistent-canary-998877`), deterministic math/token traps, CJK liveness checks, and model-identity prompts. Includes the Dec 3 arithmetic-canary prober ([dossier](actors/canary-prober.md)). Top routes: `POST /v1/chat/completions` (43,180), `POST /v1/messages` (8,944), `POST /api/chat` (20), `POST /api/chat/completions` (4). |
| **LLM Inference & Chat** | 1,543 | Direct chat completions, multi-turn conversation histories, and 64 KiB body-limit probing across OpenAI, Anthropic, and Ollama routes. Top routes: `POST /v1/chat/completions` (971), `POST /api/chat/completions` (357), `POST /api/chat` (45), `POST /api/generate` (41). |
| **AI Model & API Discovery** | 93,082 | Automated sweeps of `/v1/models`, `/api/tags`, `/api/version`, and unmatched LLM API paths. Top routes: `GET /v1/models` (89,299), `GET /unmatched` (2,367), `POST /unmatched` (495), `GET /api/config` (363). |
| **Credential & Config Harvest** | 13,047 | Background scanning for `/.env`, config files, and `.git` repositories. Top routes: `GET /.env` (8,565), `GET /unmatched` (4,464), `POST /unmatched` (18). |
| **Web & Infra Recon** | 27,204 | Internet background scanning for WordPress, PHP, admin panels, Spring actuators, and open proxies. Top routes: `GET /unmatched` (19,804), `GET /` (3,025), `POST /unmatched` (1,254), `GET /login` (571). |
<!-- /generated:vectors -->

## Daily Archive

<!-- generated:daily -->
| UTC Date | Outside Requests | AI-Targeted | Distinct Peers | Report & Snapshot |
|---|---:|---:|---:|---|
| 2026-12-04 (partial UTC, to 15:00) | 3,690 | 1,036 | 450 | Not yet published |
| 2026-12-03 | 145,083 | 139,886 | 520 | [Daily report](2026-12-03/README.md) · [map.json](2026-12-03/map.json) |
| 2026-12-02 | 5,805 | 1,490 | 570 | [Daily report](2026-12-02/README.md) · [map.json](2026-12-02/map.json) |
| 2026-12-01 | 6,095 | 2,222 | 595 | [Daily report](2026-12-01/README.md) · [map.json](2026-12-01/map.json) |
| 2026-11-30 | 8,541 | 1,660 | 525 | [Daily report](2026-11-30/README.md) · [map.json](2026-11-30/map.json) |
| 2026-11-29 | 7,281 | 1,311 | 609 | [Daily report](2026-11-29/README.md) · [map.json](2026-11-29/map.json) |
| 2026-11-28 | 7,278 | 1,065 | 509 | [Daily report](2026-11-28/README.md) · [map.json](2026-11-28/map.json) |
| 2026-11-27 | 4,317 | 590 | 606 | [Daily report](2026-11-27/README.md) · [map.json](2026-11-27/map.json) |
| 2026-11-26 | 1,426 | 117 | 466 | [Daily report](2026-11-26/README.md) · [map.json](2026-11-26/map.json) |
| 2026-11-25 | 118 | 6 | 60 | [Daily report](2026-11-25/README.md) · [map.json](2026-11-25/map.json) |
| 2026-11-24 | — | — | — | [Initial host report](2026-11-24/README.md) |
<!-- /generated:daily -->

## Deep-Dive Threat Actor Dossiers

Beginning-to-end educational dossiers for thirteen public threat actors (internal, loopback, and operator-test traffic excluded):

| Actor Nickname | Anonymized ID | Threat Class | Dossier |
|---|---|---|---|
| **Actor-AgentSwarm** | `actor-2dfe4f37ab` | Multi-Agent Coding & Shell Swarm | [agent-swarm.md](actors/agent-swarm.md) |
| **Actor-PipeFuzzer** | `actor-5a74d22a8f` | 7-Day ComfyUI + Open WebUI Pipe Fuzzer | [pipe-fuzzer.md](actors/pipe-fuzzer.md) |
| **Actor-GraphHunter** | `actor-a2221c8d1b` | Autonomous Pentest Agent / 413 | [graph-hunter.md](actors/graph-hunter.md) |
| **Actor-ShellScholar** | `actor-332c95e0cd` | Autonomous Shell Agent (Ollama) | [shell-scholar.md](actors/shell-scholar.md) |
| **Actor-PwnFunc** | `actor-0071131cf1` | ComfyUI + Open WebUI RCE | [pwn-func.md](actors/pwn-func.md) |
| **Actor-ShellNode** | `actor-1ae6294727` | ComfyUI ShellCodeNode RCE | [shell-node.md](actors/shell-node.md) |
| **Actor-ProtoSmuggler** | `actor-30a73cc272` | React RSC Prototype Pollution | [proto-smuggler.md](actors/proto-smuggler.md) |
| **Actor-ReadmeScraper** | `actor-6d3307ac59` | Forced Tool-Call File Inspection | [readme-scraper.md](actors/readme-scraper.md) |
| **Actor-ArtexScout** | `actor-e8c2c6da15` | Artex AI Gateway Harvester | [artex-scout.md](actors/artex-scout.md) |
| **Actor-PromptBreaker** | `actor-1a9840b72d` | Prompt Injection & Fingerprint | [prompt-breaker.md](actors/prompt-breaker.md) |
| **Actor-MCPCrawler** | `actor-c69310b5e7` | MCP JSON-RPC Tool Enumeration | [mcp-crawler.md](actors/mcp-crawler.md) |
| **Actor-IdentityAuditor** | `actor-e5f88e5931` | Multi-Day Anti-Honeypot Probe | [identity-auditor.md](actors/identity-auditor.md) |
| **Actor-CanaryProber** | `actor-415f7a49c7`, `actor-b9c67be5b8`, `actor-081f88f304` | API-Key & Endpoint Validator, Arithmetic Canary (138,371 requests, Dec 3) | [canary-prober.md](actors/canary-prober.md) |

## Deep-Dive Peer Journeys

These case reports follow one anonymized TCP peer at a time with a chronological request-by-request ledger:

| Case | Listener and observation | Report |
|---|---|---|
| A · November 26–27, 2026 | Ollama, TCP 11434. Ten discovery requests, three generations, and 30 chat requests including 14 tool definitions. | [43-request journey](2026-11-27/ollama-prompt-journey.md) · [cleared prompt text](2026-11-27/cleared-prompts.json) |
| B · November 28, 2026 | OpenAI-compatible chat, TCP 4000. Eight 64 KiB body-limit rejections and four synthetic successes. | [12-request journey](2026-11-28/chat-body-limit.md) |

## Publication Hygiene

Public findings exclude raw source and destination IP addresses, raw capture files, credentials, cookies, full user-agent strings, and unreviewed prompt free text. Actors are identified only by salted opaque IDs (`Actor-01`, `Actor-02`, ...). Prompt behavior is reported through exact cleared benign phrases or explicit structural signatures. Client-supplied headers, model names, and tool definitions are treated as untrusted claims, not proof of identity or execution.

### Engagement linkage

Each request log event that issued or presented synthetic loot has an optional `engagement` object: `id`, `event` (`loot_issued` or `credential_presented`), `state_limited`, and, when captured, `request_id`, `response_write`, `response_sha256`, `issued_request_id`, `prerequisite`, and `peer_change`. A request with more than one observation keeps the first. The export keeps the newest 1,000 such requests in the request log, even when they have no body. `engagement_summary` gives the observed engagement, observation, and state-limited totals.

The request log search takes words and `field:value` filters. Use `-` to exclude and quotes for a phrase. A repeated field means OR. Different fields mean AND. Fields: `client` (`actor` also works), `day`, `status`, `method`, `port`, `vector`, `threat`, `has`, `path`, `model`, `tool`, `engagement`, `engagement.event`, `engagement.write`, `engagement.prerequisite`, and `engagement.limited`. `has` takes `query`, `body`, `prompt`, `tools`, `engagement`, or `threat`. The search text is the URL parameter `q`, and the open request is `event`. Old links with `day`, `vector`, `port`, `actor`, or `threat` parameters open as the same search. Click a field value, a client, or a saved search to add it to the search. Open a request and select the Engagement tab to see its fields and its thread of related requests.

Each request has `hasQuery`, which is true when the request had a query string. The export never includes the query string text.

The exporter redacts every loot value the gateway issued when a request echoes it back. The structure excludes peers and IP addresses, targets and query strings, user agents, raw loot, and credentials from the `engagement` object. `complete_local_write` means the local writer accepted all offered bytes and started hashing before the first write call. It does not prove client receipt, reading, or SDK execution. `state_limited` identifies incomplete local evidence; it never identifies abandonment. Telemetry without engagement fields still works.
