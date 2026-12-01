# AttackBox Findings Archive

Consolidated defensive research telemetry captured from the public AttackBox honeypot across ten simulated AI API ports (`80`, `443`, `1234`, `3000`, `4000`, `8000`, `8080`, `8188`, `8888`, `11434`). Every response returned by the gateway is synthetic; zero models, tools, workflows, or commands were executed.

[Explore the interactive 3D Findings Dashboard](https://silent.engineer/attack-box/findings/) · [Organized Service Logs (`findings/logs/`)](logs/README.md) · [Sanitized telemetry JSON](telemetry.json)

## Snapshot Totals (Nov 25 – Nov 29, 2026 UTC)

| Metric | Observed Count |
|---|---:|
| Outside HTTP requests | 20,468 |
| AI-targeted requests (across 7 AI attack vectors) | 3,185 |
| Distinct anonymized outside actors | 1,841 |
| Distinct AI-probing actors | 404 |
| Tool-calling & agentic hijack requests | 61 |
| MCP (Model Context Protocol) JSON-RPC probes | 61 |
| Open WebUI arbitrary tool RCE probes | 174 |
| ComfyUI workflow & engine probes | 656 |
| Canary & deterministic fingerprinting probes | 467 |
| Host container egress blocks (`CONTAINER-EGRESS-BLOCK`) | 14,605 |
| Retained Falco runtime events | 3,868 |

## Observed AI Attack Vectors

| Attack Vector | Requests | Primary Targets & Observed Behavior |
|---|---:|---|
| **Tool-Calling & Agentic Hijack** | 61 | Requests supplying executable tool schemas (`inspect_file`, `execute_command`, `get_weather`, plus autonomous coding/red-team toolchains `Bash`, `Read`, `Write`, `Edit`, `Skill`, `report_finding`, `record_intelligence`). |
| **MCP Protocol Probe** | 61 | JSON-RPC handshakes against `/mcp`: `initialize`, `tools/list`, `notifications/initialized`, and `tools/call`. |
| **Open WebUI Tool RCE** | 174 | Automated cycles of `POST /api/v1/auths/signup` (54), `POST /api/v1/tools/create` (30), `GET /api/v1/tools/` (31), and `DELETE /api/v1/tools/id/{id}/delete` (57). |
| **ComfyUI Workflow Probe** | 656 | Enumeration of `/system_stats` (449), `/history` (79), `/queue` (64), and workflow injection POSTs to `/prompt` (64). |
| **Canary & Fingerprinting** | 467 | Anti-honeypot canary models (`nonexistent-canary-998877`), deterministic math/token traps, CJK liveness checks, and model-identity prompts. |
| **LLM Inference & Chat** | 292 | Direct chat completions, multi-turn conversation histories, and 64 KiB body-limit probing across OpenAI, Anthropic, and Ollama routes. |
| **AI Model & API Discovery** | 1,474 | Automated sweeps of `/v1/models`, `/api/tags`, `/api/version`, and unmatched LLM API paths. |
| **Credential & Config Harvest** | 7,742 | Background scanning for `/.env` (5,317), config files, and `.git` repositories. |
| **Web & Infra Recon** | 9,541 | Internet background scanning for WordPress, PHP, admin panels, Spring actuators, and open proxies. |

## Daily Archive

| UTC Date | Outside Requests | AI-Targeted | Distinct Peers | Report & Snapshot |
|---|---:|---:|---:|---|
| 2026-11-29 | 7,189 | 1,288 | 600 | [Daily report](2026-11-29/README.md) · [map.json](2026-11-29/map.json) |
| 2026-11-28 | 7,278 | 1,065 | 509 | [Daily report](2026-11-28/README.md) · [map.json](2026-11-28/map.json) |
| 2026-11-27 | 4,317 | 590 | 606 | [Daily report](2026-11-27/README.md) · [map.json](2026-11-27/map.json) |
| 2026-11-26 | 1,528 | 198 | 467 | [Daily report](2026-11-26/README.md) · [map.json](2026-11-26/map.json) |
| 2026-11-25 | 156 | 44 | 61 | [Daily report](2026-11-25/README.md) · [map.json](2026-11-25/map.json) |
| 2026-11-24 | — | — | — | [Initial host report](2026-11-24/README.md) |

## Deep-Dive Threat Actor Dossiers

Beginning-to-end educational dossiers for ten distinct public threat actors (internal, loopback, and operator-test traffic excluded):

| Actor Nickname | Anonymized ID | Threat Class | Dossier |
|---|---|---|---|
| **Actor-AgentSwarm** | `actor-2dfe4f37ab` | Multi-Agent Coding & Shell Swarm | [agent-swarm.md](actors/agent-swarm.md) |
| **Actor-PipeFuzzer** | `actor-5a74d22a8f` | 4-Day ComfyUI + Open WebUI Pipe Fuzzer | [pipe-fuzzer.md](actors/pipe-fuzzer.md) |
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

## Deep-Dive Peer Journeys

These case reports follow one anonymized TCP peer at a time with a chronological request-by-request ledger:

| Case | Listener and observation | Report |
|---|---|---|
| A · November 26–27, 2026 | Ollama, TCP 11434. Ten discovery requests, three generations, and 30 chat requests including 14 tool definitions. | [43-request journey](2026-11-27/ollama-prompt-journey.md) · [cleared prompt text](2026-11-27/cleared-prompts.json) |
| B · November 28, 2026 | OpenAI-compatible chat, TCP 4000. Eight 64 KiB body-limit rejections and four synthetic successes. | [12-request journey](2026-11-28/chat-body-limit.md) |

## Publication Hygiene

Public findings exclude raw source and destination IP addresses, raw capture files, credentials, cookies, full user-agent strings, and unreviewed prompt free text. Actors are identified only by salted opaque IDs (`Actor-01`, `Actor-02`, ...). Prompt behavior is reported through exact cleared benign phrases or explicit structural signatures. Client-supplied headers, model names, and tool definitions are treated as untrusted claims, not proof of identity or execution.
