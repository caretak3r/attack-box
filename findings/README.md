# AttackBox Findings Archive

Consolidated defensive research telemetry captured from the public AttackBox honeypot across ten simulated AI API ports (`80`, `443`, `1234`, `3000`, `4000`, `8000`, `8080`, `8188`, `8888`, `11434`). Every response returned by the gateway is synthetic; zero models, tools, workflows, or commands were executed.

[Explore the interactive 3D Findings Dashboard](https://silent.engineer/attack-box/findings/) · [Organized Service Logs (`findings/logs/`)](logs/README.md) · [Sanitized telemetry JSON](telemetry.json)

<!-- generated:totals -->
## Snapshot Totals (Nov 25 – Jan 2, 2027 UTC)

Counts come from [`telemetry.json`](telemetry.json), generated 2027-01-02 06:04 UTC. Jan 2 is a partial day.

| Metric | Observed Count |
|---|---:|
| Outside HTTP requests | 788,654 |
| AI-targeted requests (across 7 AI attack vectors) | 473,496 |
| Distinct anonymized outside actors | 15,824 |
| Distinct AI-probing actors | 5,115 |
| Tool-calling & agentic hijack requests | 3,587 |
| MCP (Model Context Protocol) JSON-RPC probes | 148,614 |
| Open WebUI arbitrary tool RCE probes | 3,378 |
| ComfyUI workflow & engine probes | 11,772 |
| Canary & deterministic fingerprinting probes | 70,753 |
| Host container egress blocks (`CONTAINER-EGRESS-BLOCK`) | 373,011 |
| Retained Falco runtime events (none after Jan 1) | 6,001 |
<!-- /generated:totals -->

One scripted client accounts for most of the growth. On Dec 3, three source IDs sent about 138,000 requests to port 4000 (`145,083` outside requests that day). See the [canary prober dossier](actors/canary-prober.md).

## Observed AI Attack Vectors

<!-- generated:vectors -->
| Attack Vector | Requests | Primary Targets & Observed Behavior |
|---|---:|---|
| **Tool-Calling & Agentic Hijack** | 3,587 | Requests supplying executable tool schemas (`inspect_file`, `execute_command`, `get_weather`, plus autonomous coding/red-team toolchains `Bash`, `Read`, `Write`, `Edit`, `Skill`, `report_finding`, `record_intelligence`). Top routes: `POST /v1/chat/completions` (2,392), `POST /unmatched` (857), `POST /api/chat/completions` (210), `POST /v1/messages` (88). |
| **MCP Protocol Probe** | 148,614 | JSON-RPC handshakes against `/mcp`: `initialize`, `tools/list`, `notifications/initialized`, and `tools/call`. Top routes: `POST /mcp` (147,905), `GET /mcp` (702), `OPTIONS /mcp` (4), `HEAD /mcp` (2). |
| **Open WebUI Tool RCE** | 3,378 | Automated cycles of account signup, tool creation, tool listing, and tool deletion. Top routes: `POST /api/v1/auths/signup` (966), `POST /api/v1/auths/signin` (704), `DELETE /api/v1/tools/id/{id}/delete` (661), `GET /api/v1/tools/` (601). |
| **ComfyUI Workflow Probe** | 11,772 | Enumeration of `/system_stats`, `/history`, and `/queue`, and workflow injection POSTs to `/prompt`. Top routes: `GET /system_stats` (4,892), `GET /object_info` (3,095), `POST /prompt` (2,036), `GET /queue` (1,205). |
| **Canary & Fingerprinting** | 70,753 | Anti-honeypot canary models (`nonexistent-canary-998877`), deterministic math/token traps, CJK liveness checks, and model-identity prompts. Includes the Dec 3 arithmetic-canary prober ([dossier](actors/canary-prober.md)). Top routes: `POST /v1/chat/completions` (56,817), `POST /v1/messages` (9,562), `POST /api/chat` (2,135), `POST /api/generate` (2,078). |
| **LLM Inference & Chat** | 70,398 | Direct chat completions, multi-turn conversation histories, and 64 KiB body-limit probing across OpenAI, Anthropic, and Ollama routes. Top routes: `POST /v1/chat/completions` (64,307), `POST /api/chat/completions` (1,600), `POST /v1/embeddings` (1,505), `POST /api/chat` (958). |
| **AI Model & API Discovery** | 164,994 | Automated sweeps of `/v1/models`, `/api/tags`, `/api/version`, and unmatched LLM API paths. Top routes: `GET /v1/models` (118,201), `GET /unmatched` (26,279), `GET /api/tags` (4,970), `POST /unmatched` (3,751). |
| **Credential & Config Harvest** | 76,497 | Background scanning for `/.env`, config files, and `.git` repositories. Top routes: `GET /.env` (38,572), `GET /unmatched` (37,811), `POST /unmatched` (55), `HEAD /unmatched` (47). |
| **Web & Infra Recon** | 238,661 | Internet background scanning for WordPress, PHP, admin panels, Spring actuators, and open proxies. Top routes: `GET /unmatched` (113,828), `POST /login` (43,475), `GET /` (25,066), `GET /login` (12,292). |
<!-- /generated:vectors -->

## Daily Archive

<!-- generated:daily -->
| UTC Date | Outside Requests | AI-Targeted | Distinct Peers | Report & Snapshot |
|---|---:|---:|---:|---|
| 2027-01-02 (partial UTC, to 06:02) | 6,663 | 4,308 | 289 | Not yet published |
| 2027-01-01 | 25,599 | 15,605 | 673 | [Daily report](2027-01-01/README.md) · [map.json](2027-01-01/map.json) |
| 2026-12-31 | 23,460 | 15,515 | 1,853 | [Daily report](2026-12-31/README.md) · [map.json](2026-12-31/map.json) |
| 2026-12-30 | 18,591 | 11,033 | 901 | [Daily report](2026-12-30/README.md) · [map.json](2026-12-30/map.json) |
| 2026-12-29 | 20,171 | 10,917 | 824 | [Daily report](2026-12-29/README.md) · [map.json](2026-12-29/map.json) |
| 2026-12-28 | 18,486 | 10,677 | 758 | [Daily report](2026-12-28/README.md) · [map.json](2026-12-28/map.json) |
| 2026-12-27 | 56,702 | 10,175 | 761 | [Daily report](2026-12-27/README.md) · [map.json](2026-12-27/map.json) |
| 2026-12-26 | 18,691 | 11,081 | 668 | [Daily report](2026-12-26/README.md) · [map.json](2026-12-26/map.json) |
| 2026-12-25 | 20,848 | 10,771 | 658 | [Daily report](2026-12-25/README.md) · [map.json](2026-12-25/map.json) |
| 2026-12-24 | 24,583 | 11,933 | 683 | [Daily report](2026-12-24/README.md) · [map.json](2026-12-24/map.json) |
| 2026-12-23 | 17,860 | 10,727 | 604 | [Daily report](2026-12-23/README.md) · [map.json](2026-12-23/map.json) |
| 2026-12-22 | 20,285 | 11,441 | 581 | [Daily report](2026-12-22/README.md) · [map.json](2026-12-22/map.json) |
| 2026-12-21 | 13,731 | 6,808 | 619 | [Daily report](2026-12-21/README.md) · [map.json](2026-12-21/map.json) |
| 2026-12-20 | 10,251 | 3,489 | 604 | [Daily report](2026-12-20/README.md) · [map.json](2026-12-20/map.json) |
| 2026-12-19 | 16,010 | 9,233 | 684 | [Daily report](2026-12-19/README.md) · [map.json](2026-12-19/map.json) |
| 2026-12-18 | 16,735 | 10,880 | 630 | [Daily report](2026-12-18/README.md) · [map.json](2026-12-18/map.json) |
| 2026-12-17 | 24,182 | 8,850 | 572 | [Daily report](2026-12-17/README.md) · [map.json](2026-12-17/map.json) |
| 2026-12-16 | 16,273 | 9,516 | 662 | [Daily report](2026-12-16/README.md) · [map.json](2026-12-16/map.json) |
| 2026-12-15 | 20,390 | 7,888 | 734 | [Daily report](2026-12-15/README.md) · [map.json](2026-12-15/map.json) |
| 2026-12-14 | 20,451 | 12,727 | 824 | [Daily report](2026-12-14/README.md) · [map.json](2026-12-14/map.json) |
| 2026-12-13 | 19,466 | 13,325 | 695 | [Daily report](2026-12-13/README.md) · [map.json](2026-12-13/map.json) |
| 2026-12-12 | 15,440 | 9,333 | 638 | [Daily report](2026-12-12/README.md) · [map.json](2026-12-12/map.json) |
| 2026-12-11 | 13,534 | 6,495 | 602 | [Daily report](2026-12-11/README.md) · [map.json](2026-12-11/map.json) |
| 2026-12-10 | 27,433 | 11,168 | 679 | [Daily report](2026-12-10/README.md) · [map.json](2026-12-10/map.json) |
| 2026-12-09 | 36,435 | 30,218 | 622 | [Daily report](2026-12-09/README.md) · [map.json](2026-12-09/map.json) |
| 2026-12-08 | 20,263 | 12,557 | 615 | [Daily report](2026-12-08/README.md) · [map.json](2026-12-08/map.json) |
| 2026-12-07 | 19,499 | 12,570 | 597 | [Daily report](2026-12-07/README.md) · [map.json](2026-12-07/map.json) |
| 2026-12-06 | 21,019 | 15,750 | 1,027 | [Daily report](2026-12-06/README.md) · [map.json](2026-12-06/map.json) |
| 2026-12-05 | 13,487 | 8,612 | 485 | [Daily report](2026-12-05/README.md) · [map.json](2026-12-05/map.json) |
| 2026-12-04 | 6,172 | 1,547 | 635 | [Daily report](2026-12-04/README.md) · [map.json](2026-12-04/map.json) |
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

An address that sends 100 or more inference requests (chat, completion, embedding, message, or response routes) with keys that the gateway issued to other addresses is a relay: it uses harvested keys for its own users. The exporters publish the metadata of each request from a relay address, but not its body, prompt, or tool names, because that text belongs to the relay's users. Such a request has `relay: true`. The request log keeps the newest 100 relay requests that issued or presented loot. Toolkits that try a borrowed key a few times are not relays, and their text stays published.

The exporter redacts every loot value the gateway issued when a request echoes it back. The structure excludes peers and IP addresses, targets and query strings, user agents, raw loot, and credentials from the `engagement` object. `complete_local_write` means the local writer accepted all offered bytes and started hashing before the first write call. It does not prove client receipt, reading, or SDK execution. `state_limited` identifies incomplete local evidence; it never identifies abandonment. Telemetry without engagement fields still works.
