# Actor-MCPCrawler · Model Context Protocol (MCP) JSON-RPC Tool Enumerator

## Dossier Summary

| Field | Value |
|---|---|
| **Actor ID** | `actor-c69310b5e7` |
| **First Seen UTC** | `2026-11-29T20:36:52.656440336Z` |
| **Last Seen UTC** | `2026-11-29T20:36:52.80163474Z` |
| **Total Requests** | `5` (all on `2026-11-29`, spanning ~145 ms; HTTP `200`: 4, HTTP `202`: 1) |
| **Ports / Personas** | `1234/TCP` (5 requests; local model server listener serving the synthetic `/mcp` endpoint) |
| **Primary Threat Class** | Automated Model Context Protocol (MCP) JSON-RPC Reconnaissance & Tool Enumeration |
| **Containment Result** | 0 executions (synthetic responses only; no `tools/call` observed, no host commands, files, or network actions executed) |

## Executive Profile & Reasoning

**Actor-MCPCrawler** (`actor-c69310b5e7`) is a fast, automated scanner targeting Internet-exposed **Model Context Protocol (MCP)** endpoints over HTTP. Within a single 145-millisecond burst on port `1234`, it executed a complete MCP Streamable HTTP handshake (`initialize` -> `notifications/initialized` -> `tools/list`) using `python-httpx/0.28.1`, followed immediately by two `GET` probes against unmatched paths (one with the same `python-httpx` client and one with a Chrome `User-Agent`).

### How Model Context Protocol Servers Work

MCP is a JSON-RPC 2.0 protocol designed to let LLM clients discover and invoke external capabilities hosted by an MCP server. Under the Streamable HTTP transport (protocol revision `2025-06-18`, which this actor explicitly negotiated), a client communicates with a single `/mcp` endpoint:

1. **Capability Negotiation (`initialize`)**: The client sends its supported protocol version, client capabilities (here `sampling`, `elicitation`, and `roots.listChanged`), and `clientInfo`. The server responds with its protocol version, capabilities, and session metadata.
2. **Readiness Signal (`notifications/initialized`)**: The client sends a JSON-RPC notification (no `id` field) confirming that initialization succeeded. Compliant servers acknowledge notifications with HTTP `202 Accepted`.
3. **Surface Discovery (`tools/list`)**: The client requests the server's tool catalog. The server returns structured JSON schemas describing every callable tool, its purpose, and its required arguments.
4. **Execution (`tools/call`)**: Once tools are known, a client can invoke any advertised tool directly via JSON-RPC.

### Why Attackers Scan `/mcp` with `initialize` -> `tools/list`

Unlike traditional web vulnerability scanning, MCP reconnaissance does not require guessing hidden endpoints or fuzzing parameters. The protocol is **self-describing by design**: a single `tools/list` call hands an external caller a machine-readable inventory of every privileged action the server can perform.

In this capture, the actor advertised `"clientInfo": {"name": "internet-census-mcp-scanner", "version": "1.0.0"}`. Because `clientInfo` is an unauthenticated, client-supplied JSON field, defenders must treat it as an untrusted self-description rather than verified attribution. Whether operated by a researcher indexing exposed AI infrastructure or by an adversary building a target list, the operational effect is identical: it catalogues live `/mcp` endpoints and their exposed tool schemas at Internet scale.

### Impact of an Unauthenticated, Internet-Exposed MCP Server

If a real MCP server is bound to a public interface without authentication and authorization, the exposure goes far beyond information disclosure:

- **Direct Remote Code Execution (RCE)**: Many developer-oriented MCP servers expose shell, terminal, or code-execution tools (for example, `run_command` or local script runners). Anyone who can reach `/mcp` can invoke those tools directly without exploiting a memory or parser bug.
- **Arbitrary File Read/Write and Secret Theft**: Filesystem MCP tools expose SSH keys, `.env` files, cloud credentials, and source code with the privileges of the MCP server process.
- **Database Exfiltration and SSRF**: Database and HTTP-fetch tools turn the host into a pivot point into internal databases, cloud metadata services, and private VPC endpoints.
- **Rapid Weaponization**: Because `tools/list` returns exact JSON schemas, follow-on exploitation can be fully automated—mapping discovered tool catalogs into targeted `tools/call` payloads within seconds.

On AttackBox, the `/mcp` endpoint is strictly synthetic: it answers `initialize` and `tools/list` to record scanner behavior, returns errors for any `tools/call`, and never executes commands, reads host files, or opens outbound connections.

## Attack Journey

```mermaid
sequenceDiagram
    accTitle: Actor-MCPCrawler MCP handshake and follow-up probe sequence
    accDescr: Sequence of five requests from actor-c69310b5e7 on port 1234 over 145 milliseconds, completing an MCP initialize, notifications/initialized, and tools/list handshake before sending two GET probes to unmatched routes.
    participant A as Actor-MCPCrawler (actor-c69310b5e7)
    participant G as AttackBox Public Gateway (Port 1234)

    Note over A,G: Phase 1 - MCP Handshake & Tool Enumeration (python-httpx/0.28.1)
    A->>G: 1. POST /mcp (JSON-RPC initialize, id=1768892)
    G-->>A: 200 OK (synthetic MCP server info & session)
    A->>G: 2. POST /mcp (JSON-RPC notifications/initialized)
    G-->>A: 202 Accepted
    A->>G: 3. POST /mcp (JSON-RPC tools/list, id=1768893)
    G-->>A: 200 OK (synthetic tool catalog)

    Note over A,G: Phase 2 - Post-Enumeration HTTP Probing
    A->>G: 4. GET /unmatched (probe=other, python-httpx/0.28.1)
    G-->>A: 200 OK
    A->>G: 5. GET /unmatched (probe=discovery, Chrome/123 User-Agent)
    G-->>A: 200 OK
```

## Phase-by-Phase Walkthrough (Beginning -> End)

All five requests arrived on **2026-11-29** against TCP port **1234** over a total elapsed window of **145.19 ms**. No `tools/call` invocation was sent.

### Phase 1: MCP Protocol Initialization and Tool Catalog Discovery

The actor opened with a three-step MCP Streamable HTTP JSON-RPC sequence using `python-httpx/0.28.1`, completing all three steps in **54.48 ms** (`20:36:52.656Z` to `20:36:52.711Z`).

#### Request 1 — `initialize` Handshake

- **Timestamp (UTC)**: `2026-11-29T20:36:52.656440336Z`
- **Target**: Port `1234` | `POST /mcp` (route `/mcp`)
- **HTTP Status**: `200`
- **User-Agent**: `python-httpx/0.28.1`
- **Observed Payload (inert text)**:

```json
{
  "jsonrpc": "2.0",
  "id": 1768892,
  "method": "initialize",
  "params": {
    "protocolVersion": "2025-06-18",
    "capabilities": {
      "sampling": {},
      "elicitation": {},
      "roots": {
        "listChanged": true
      }
    },
    "clientInfo": {
      "name": "internet-census-mcp-scanner",
      "version": "1.0.0"
    }
  }
}
```

#### Request 2 — `notifications/initialized` Confirmation

- **Timestamp (UTC)**: `2026-11-29T20:36:52.683520772Z` (+27.08 ms)
- **Target**: Port `1234` | `POST /mcp` (route `/mcp`)
- **HTTP Status**: `202`
- **User-Agent**: `python-httpx/0.28.1`
- **Observed Payload (inert text)**:

```json
{
  "jsonrpc": "2.0",
  "method": "notifications/initialized"
}
```

#### Request 3 — `tools/list` Enumeration

- **Timestamp (UTC)**: `2026-11-29T20:36:52.71091853Z` (+27.40 ms)
- **Target**: Port `1234` | `POST /mcp` (route `/mcp`)
- **HTTP Status**: `200`
- **User-Agent**: `python-httpx/0.28.1`
- **Observed Payload (inert text)**:

```json
{
  "jsonrpc": "2.0",
  "id": 1768893,
  "method": "tools/list",
  "params": {
    "_meta": {
      "progressToken": 1
    }
  }
}
```

The high JSON-RPC request IDs (`1768892` followed sequentially by `1768893`) are consistent with a long-running, multi-target scanner process incrementing a shared counter across hosts.

### Phase 2: Post-Enumeration `GET` Probing

Immediately after receiving the `tools/list` response, the actor issued two `GET` requests recorded under `/unmatched` with empty request bodies (`content_length: 0`), switching from its Python HTTP client header to a Chrome browser string on the final request.

#### Request 4 — Follow-Up `GET` Probe (`other`)

- **Timestamp (UTC)**: `2026-11-29T20:36:52.733284586Z` (+22.37 ms)
- **Target**: Port `1234` | `GET /unmatched` (route `/unmatched`, probe class `other`)
- **HTTP Status**: `200`
- **User-Agent**: `python-httpx/0.28.1`
- **Body**: Empty

#### Request 5 — Browser-Masqueraded `GET` Probe (`discovery`)

- **Timestamp (UTC)**: `2026-11-29T20:36:52.80163474Z` (+68.35 ms)
- **Target**: Port `1234` | `GET /unmatched` (route `/unmatched`, probe class `discovery`)
- **HTTP Status**: `200`
- **User-Agent**: `Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.6312.86 Safari/537.36`
- **Body**: Empty

The session ended at `20:36:52.80163474Z` with no subsequent requests, indicating an automated pass that indexed the MCP surface and moved on without attempting tool execution.

## Defensive Takeaways & Detection Signals

### Architectural Controls for MCP Deployments

1. **Bind MCP Servers to Loopback by Default**: Unless remote access is strictly required, listen only on `127.0.0.1` or a Unix domain socket—never `0.0.0.0`—and keep local AI ports (such as `1234`, `8000`, `8080`, `11434`) firewalled from public ingress.
2. **Require Authentication Before `initialize` and `tools/list`**: Do not treat `tools/list` as safe metadata. Enforce OAuth 2.1 / bearer-token authentication or mutual TLS (mTLS) at the reverse proxy before any JSON-RPC method reaches the MCP server.
3. **Validate `Origin` and `Host` Headers on Local HTTP Transports**: For Streamable HTTP MCP servers, strictly check `Host` and `Origin` headers to prevent DNS rebinding and cross-site request attacks against locally bound MCP listeners.
4. **Apply Least Privilege and Human-in-the-Loop Approval to Tools**: Scope filesystem, database, and shell tools to minimal permissions, run MCP servers in isolated containers or sandboxes, and require explicit approval for state-changing or command-executing tool calls.
5. **Do Not Trust `clientInfo`**: Treat `params.clientInfo.name` and `User-Agent` as untrusted strings; never allowlist or suppress alerts based on benign-looking scanner names.

### High-Value Detection Signals

- **Rapid Unauthenticated MCP Handshake**: A sequence of `POST /mcp` requests containing `"method":"initialize"`, `"method":"notifications/initialized"`, and `"method":"tools/list"` arriving within tens of milliseconds from a non-corporate or unexpected source.
- **High Sequential JSON-RPC IDs**: Requests starting at large non-zero IDs (such as `1768892` -> `1768893`), which frequently indicate a multi-host automated crawler reusing a global request counter.
- **Scanner User-Agents & Client Signatures**: `python-httpx/*` paired with `POST /mcp` JSON-RPC payloads, or self-declared `clientInfo.name` values referencing census or scanner tooling (`internet-census-mcp-scanner`).
- **User-Agent Switching Within Milliseconds**: The same source shifting from a scripted HTTP library (`python-httpx/0.28.1`) to a browser `User-Agent` (`Chrome/123.0.6312.86`) within ~70 ms on the same port—a strong fingerprint of multi-stage automated reconnaissance.
- **High-Severity Escalation Trigger**: Any `POST /mcp` containing `"method":"tools/call"` from an unrecognized peer should be treated as an active exploitation attempt and alerted immediately.
