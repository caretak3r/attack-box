# Live dashboard

`attackbox-live` shows the traffic of the public gateway in near-real time. It runs on the operator workstation and listens on loopback only. It does not change the host.

## Start the dashboard

1. Make sure that the SSH alias `attackbox` connects to the host without a prompt.
2. Run this command from the repository root:

   ```bash
   go run ./cmd/attackbox-live
   ```

   The dashboard auto-detects your egress address and the host address through SSH. To set them explicitly:

   ```bash
   go run ./cmd/attackbox-live -own <your egress address>,<host address>
   ```

3. Open `http://127.0.0.1:8765/`.

Stop the dashboard with Ctrl-C.

## Read from a local archive

The `-dir` option reads from a local archive directory instead of connecting over SSH:

```bash
go run ./cmd/attackbox-live -dir ~/.local/share/attackbox-evidence
```

The directory must hold the evidence paths under their absolute host paths, for example `<dir>/var/lib/attackbox-public-capture/requests/capture-20241128.jsonl`. The dashboard follows these files. `scripts/evidence-pull.sh` updates them in place every 15 minutes, so the data in this mode can be 15 minutes old.

### Read audit history

Select **Archive history**. This page reads the dated public request files in the Mac archive. The live feed's seven-day and 300-row limits do not apply.

1. Select a UTC date and a traffic type. **All** includes operator and test requests.
2. Select a peer address to filter to that peer. Use the date links to keep the filter across days.
3. Select a timestamp for the request record. Use its previous and next links to move through the filtered requests.

A record shows the capture filename and line number, the observed peer and User-Agent, and the body state. The file can contain data that this view withholds. The view does not add a raw export, change retention, or recover missing bodies. A peer address and a User-Agent do not identify a person.

Keep the dashboard on loopback. A process on the same Mac can access it. Filter values can remain in browser history. Do not share history URLs with private filter values.

The [public request library](https://silent.engineer/attack-box/findings/prompt-library/) is separate. It has sanitized records and individual Markdown files. It cannot connect to the Mac archive.

## Data sources

| Source | Content | Delay |
|---|---|---|
| Public capture files | One record for each HTTP request: source address, method, full target with query string, `Host`, user-agent, route, status, probe class, headers, and bounded body. | About two seconds. |
| OTLP traces | Pre-HTTP connections with outcome and TLS SNI class. Request spans with model, canary key, MCP method, credential type, and stream flag. | About two seconds. |
| Shipper events | Host security events from Falco and audit-filter, egress blocks, and private bait traffic. | About two seconds. |

The dashboard reads the capture and evidence files with `tail -F`, with one SSH session for each source. It reads files only. At the start of each UTC day it changes to the new capture and shipper files. If a session stops, the source shows `waiting` with the last error text, and the dashboard tries again after five seconds.

The source address is the TCP peer of the connection. The gateway ignores forwarded-address headers, because a client can set them to any value.

The LiteLLM chat view uses only the local capture records. It does not use OTLP data or add a data transport.

## Security views

The dashboard shows views built for the project's purpose:

| View | Fields |
|---|---|
| AI agent activity | One row per source address: chat and generation request counts, models, declared tool names (at most 10), system-message flag, stream flag, and user-agents. |
| LiteLLM chat chains | One row per TCP peer with chat requests on port 4000. The row shows the total request count, at most 10 models, and the newest 12 requests. The page shows at most 50 peer rows. |
| Exploit chains | One row per source address and chain kind, newest activity first: the steps reached in time order, with a time for each step, and complete or partial status. Open WebUI steps: signup, tool or function create, function toggle, chat on port 3000 after a create (Open WebUI serves a stored pipe function as a model), delete. MCP steps: initialize, tools/list, tools/call. |
| Engagement timelines | A searchable event table. Each row links an engagement ID, request ID, route, port, response write state and digest, issuance request ID, prerequisite, and peer change. Field filters show value counts. A bar chart shows the matching events over time. |
| Host security | Falco rule names and priority counts, egress blocks split into reply-direction noise from published ports and container-initiated connections. |
| Test environment | Counts of own or test traffic and private-bait events, kept separate from internet data. |

Chains that the data cannot support are not shown. The MCP method comes from the OTLP `attackbox.mcp.method` attribute.

The LiteLLM labels show only captured request facts. `client claims Cherry Studio` requires an exact `X-Title: Cherry Studio` value. `forwarding header present` means the request included `Forwarded`, `X-Forwarded-For`, or `X-Real-IP`. Its value is not the peer address. `declares tools` means the request listed at least one nonempty tool object. It does not mean a tool ran.

## Data origin

A record is `test` when its source address is loopback, the host's own address, or an operator address. Operator addresses are the admin SSH egress and any address in `-own`. The host address comes from `ssh -G attackbox | awk '/^hostname /{print $2}'`. The SSH egress is `ssh attackbox 'echo ${SSH_CLIENT%% *}'`. When `-own` is not given, the dashboard auto-detects these addresses through SSH at startup.

A record is also `test` when its user-agent starts with `attackbox-deploy-test/`. This separation is for dashboard accounting; a user-agent is not proof of source ownership.

Private bait stack records and host security events are always `test`. Every other record is `internet`.

The page shows internet data by default. Select **Test** or **Both** to see your own traffic or everything.

## Read the page

| Area | Use |
|---|---|
| Source status | Shows if each data source is connected and when it last gave data. |
| Time window and filter | Select the period. Enter text to match a source address, path, query string, user-agent, route, probe class, status, or request body. |
| Internet and test | Counts request and pre-HTTP connection events and sources for each origin. Host security and shipper-only events do not enter these totals. The page shows internet traffic only, until you select **Test** or **Both**. Rows from your own addresses carry the label `test`. |
| Listener ports | Shows traffic on each configured listener port with request count, pre-HTTP connection count, source count, and last seen time. Select a port to see only its traffic. |
| Sources to endpoints | Shows which source addresses reached which port and endpoint. Line width shows the event count. Select a source or an endpoint to see only its traffic. |
| Live request trail | Shows a scrolling trail of notable incoming requests (tools, MCP, exploit chains, ComfyUI, prompts, canaries, 413s, chat, and bodies) under the graph. Select a line to open it in the right-hand panel. |
| Sources and Endpoints tables | Show the same data as text, with counts, the last time seen, and the most used user-agent. |
| LiteLLM chat chains | Groups captured chat requests on port 4000 by the TCP peer. Select a request time to open its captured event. |
| Engagement timelines | Search the events of the engagements that match the page filters. Type `field:value` filters, use `-` to exclude, or select a field value. The fields are `engagement`, `event`, `write`, `prerequisite`, `port`, `route`, `request`, `issued`, `sha`, `peer_change`, and `limited`. A repeated field means OR. Different fields mean AND. `last:1h` and `last:1d` count back from the newest event. Other words match any field. Select an engagement ID to show only that engagement. The search text is in the page URL as `eq`. The time window, traffic type, source, endpoint, port, and text filters apply first. Select **Test** or **Both** for test-only engagements. The panel contains no raw loot, credentials, bodies, targets, query strings, headers, peer addresses, or user-agents. |
| Requests and connections | Shows the newest 300 events in the selection. **Prompt in body** highlights timestamps with captured user input. Select a marked time for the user prompt preview and full request. A POST, a generic body preview, or a route label alone does not earn a marker. |

Select **Pause** to stop the refresh while you read.

## Options

| Flag | Default | Purpose |
|---|---|---|
| `-listen` | `127.0.0.1:8765` | Loopback address of the dashboard. Other addresses are refused. |
| `-ssh` | `attackbox` | SSH alias of the host. |
| `-dir` | none | Read evidence from a local directory. SSH is not used. The directory must hold the evidence paths under their absolute host paths. |
| `-days` | `2` | UTC days of evidence to load, from 1 to 7. |
| `-own` | none | Addresses of your own machines, separated by commas: your egress address and the host. The page counts their traffic apart from internet traffic and shows internet traffic by default. Without this option and without SSH, your tests count as internet traffic. With SSH, the dashboard auto-detects these addresses at startup. |
| `-ports` | `80,443,1234,3000,4000,8000,8080,8188,8888,11434` | Comma-separated listener ports always listed in the ports table, from 1 to 16 ports, each 1 to 65535. |
| `-keep` | `200000` | Events kept in memory. |

## Safety

- Captured text is data. The dashboard does not execute it, open it, or send it to a tool or a model.
- The page puts captured text into the document as text only. A content security policy blocks inline scripts.
- The server accepts only `GET` requests that name the loopback address. This prevents access from a web page on a different origin.
- The dashboard keeps events in memory only. It writes no captured data to disk.
- Request bodies can contain harmful text or personal data. Do not copy them into public documents.

## Limits

- The text filter does not search headers.
- Three SSH sessions stay open while the dashboard runs, one for each source.
- The dashboard has no geographic lookup. It does not send source addresses to a lookup service.
- The LiteLLM chat view keeps the newest 12 request summaries for each peer and shows at most 50 peers. Counts include all matching events in the selection.
- Engagement timelines show at most 50 engagements. The most recently seen engagement comes first. Equal times use the engagement ID as a tie-break. Each engagement keeps the newest 32 events. `event_count`, `first_seen`, and `last_seen` cover all matching observations before this display limit.
- `state_limited` means that at least one matching observation reported bounded or lost gateway state. Missing evidence does not mean that the engagement ended or was abandoned.
- `complete_local_write` means that the local writer accepted every offered byte and started hashing before the first write call. `partial_local_write` means that it accepted only some bytes. `unknown` means that the capture cannot establish the write state. These states do not prove client receipt, reading, or SDK execution. The response digest covers only bytes that the local writer accepted.
