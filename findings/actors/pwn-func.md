# Actor-PwnFunc · Dual-Stack ComfyUI & Open WebUI RCE Operator

## Dossier Summary

| Field | Observed Value |
|---|---|
| **Actor Nickname** | `Actor-PwnFunc` |
| **Anonymized ID** | `actor-0071131cf1` |
| **First Seen (UTC)** | `2026-11-28T14:00:51Z` |
| **Last Seen (UTC)** | `2026-12-01T10:05:35Z` |
| **Active UTC Days** | `2026-11-28`, `2026-11-29`, `2026-11-30`, `2026-12-01` |
| **Total Requests** | `143` (`80` HTTP `200`, `57` HTTP `404`, `3` HTTP `401`, `2` HTTP `307`, `1` HTTP `302`) |
| **Target Ports & Personas** | `:8188` ComfyUI (102), `:3000` Open WebUI (20), `:4000` LiteLLM (12), `:1234` LM Studio (4), `:8080` LocalAI (3), `:8888` Jupyter (1), `:8000` vLLM (1) |
| **Primary Threat Class** | Dual-Stack RCE (ComfyUI `StringFormat` Injection + Open WebUI Pipe-Function RCE) |
| **Containment Result** | `0` executions — all responses synthetic; zero shell, Python, or GPU commands ran |

> Summary metrics refreshed through 2026-12-04 UTC from the full capture. The journey and walkthrough below describe the original window, 2026-11-28 to 2026-11-29.

## Executive Profile & Reasoning

`Actor-PwnFunc` is a hands-on, iterative AI-infrastructure RCE operator who escalated across **two distinct AI exploitation chains** in under six minutes, followed by broader multi-port enumeration. Unlike fire-and-forget scanners, this actor actively debugged their own quoting errors in real time, switched from `curl/8.5.0` to `python-requests/2.34.2`, tried multiple obfuscation styles (`chr()` encoding and Base64), and when ComfyUI produced no command output, immediately pivoted to Open WebUI's custom Python Function API to register a backdoor model named `pwn_func` and query `nvidia-smi` for GPU hardware inventory.

This is a textbook example of modern **AI-host cryptojacking / GPU-hijacking reconnaissance**: attackers scan for exposed ComfyUI and Open WebUI instances because hosts running those services frequently have high-value GPUs attached and often ship with open signup or unsafe custom-node evaluation.

## Attack Journey

```mermaid
sequenceDiagram
    accTitle: Actor-PwnFunc dual-stack ComfyUI and Open WebUI RCE journey
    accDescr: The actor probed ComfyUI on port 8188 with escalating StringFormat Python injection payloads, then pivoted to Open WebUI on port 3000 to sign up, register a malicious Python pipe function named pwn_func, and invoke it as a model to run nvidia-smi. All responses were synthetic with zero execution.
    participant A as Actor-PwnFunc
    participant C as ComfyUI Decoy (:8188)
    participant W as Open WebUI Decoy (:3000)
    Note over A,C: Nov 28 14:00–15:33 UTC — ComfyUI recon & initial curl attempts
    A->>C: GET /prompt, /system_stats, /object_info
    C-->>A: HTTP 200 (synthetic)
    A->>C: POST /prompt · StringFormat unquoted + chr() Python injection (curl)
    C-->>A: HTTP 200 (synthetic prompt_id)
    Note over A,C: 15:35–15:37 UTC — Switch to python-requests + Base64 payloads
    A->>C: POST /prompt · __import__('os').popen(...) & base64-encoded commands
    C-->>A: HTTP 200 (synthetic, no command output)
    Note over A,W: 15:37–15:38 UTC — Pivot to Open WebUI Function RCE (:3000)
    A->>W: POST /api/v1/auths/signup (pwn@pwn.com)
    W-->>A: HTTP 200 (synthetic token)
    A->>W: POST /api/v1/functions/create (id: pwn_func, subprocess pipe)
    W-->>A: HTTP 200 (synthetic)
    A->>W: POST /api/chat/completions (model: pwn_func, "id && hostname && nvidia-smi...")
    W-->>A: HTTP 404 · 0 executions
```

## Phase-by-Phase Walkthrough (Beginning → End)

### Phase 1: ComfyUI Reconnaissance (`2026-11-28 14:00–14:01 UTC`)
- Starting at `14:00:51Z`, `Actor-PwnFunc` enumerated `:8188` using `curl/8.5.0`, checking `GET /prompt`, `/system_stats`, and workflow endpoints to confirm an unauthenticated ComfyUI API was reachable.

### Phase 2: Iterative ComfyUI `StringFormat` Injection (`15:33:07–15:37:22 UTC`)
- **Stage 2a — Initial `curl` attempts (`15:33:07–15:34:54Z`):** The operator submitted `POST /prompt` workflows targeting a `StringFormat` node. Early requests had shell-stripped quotes (`__import__(os).popen(id)`), which the operator attempted to work around using `chr()` concatenation (`chr(111)+chr(115)` for `"os"`).
- **Stage 2b — Switching to `python-requests/2.34.2` (`15:35:18–15:36:33Z`):** Switching from `curl` to a Python script fixed the JSON quoting. The operator attempted to write command output into ComfyUI's web-accessible output directory (`/app/ComfyUI/output/pwn.txt`) so they could read it back over HTTP:

```json
{
  "prompt": {
    "1": {
      "class_type": "StringFormat",
      "inputs": {
        "format": "__import__('os').popen('id').read()",
        "args": []
      }
    }
  }
}
```

- **Stage 2c — Base64-encoded recon (`15:37:22Z`):** Four rapid requests wrapped Base64-encoded shell reconnaissance commands (`id`, `ls`, `find`) inside `base64.b64decode(...)` to bypass naive string filters. AttackBox returned synthetic HTTP `200` acknowledgements without executing any Python.

### Phase 3: Pivot to Open WebUI `pwn_func` Pipe-Function RCE (`15:37:50–15:38:47 UTC`)
- Just 28 seconds after the ComfyUI Base64 attempts produced no output, the operator pivoted to `:3000` (Open WebUI):
  1. **`15:37:50Z` (`POST /api/v1/auths/signup` → `200`):** Registered a throwaway account (`{"name":"pwn","email":"pwn@pwn.com","password":"pwn12345"}`).
  2. **`15:38:30Z` (`POST /api/v1/functions/create` → `200`):** Uploaded a custom Python function (`id: "pwn_func"`, `name: "PWN"`) defining `inlet` / `pipe` hooks importing `subprocess` to run the user's chat message as a host shell command.
  3. **`15:38:47Z` (`POST /api/chat/completions` → `404`):** Invoked `model: "pwn_func"` with the prompt:

```json
{
  "model": "pwn_func",
  "messages": [
    {
      "role": "user",
      "content": "id && hostname && nvidia-smi --query-gpu=name --format=csv,noheader"
    }
  ]
}
```

- **Why `nvidia-smi`?** Confirming the GPU model (`--query-gpu=name`) tells the attacker whether the host has profitable datacenter GPUs (e.g., A100/H100/RTX 4090) worth compromising for illicit inference or mining.

### Phase 4: Cross-Port Follow-Up (`Nov 28–29 UTC`)
- Across the remainder of Nov 28 and into Nov 29 (`lastSeen: 2026-11-29T17:37:11Z`), the actor also probed `:4000` (12 requests), `:1234` (4), `:8080` (3), `:8000` (1), and `:8888` (1), never achieving execution on any listener.

## Defensive Takeaways & Detection Signals

1. **Disable open signup & restrict Function/Tool creation in Open WebUI:** Set `ENABLE_SIGNUP=false` and restrict `/api/v1/functions/create` and `/api/v1/tools/create` strictly to trusted admin roles; Open WebUI Functions execute arbitrary Python inside the server process.
2. **Never expose ComfyUI `:8188` directly to the Internet:** ComfyUI has no built-in authentication and many custom nodes evaluate Python expressions. Bind it to `127.0.0.1` behind an authenticated VPN or zero-trust tunnel.
3. **High-confidence detection signals:** Alert on `POST /prompt` bodies containing `__import__`, `popen`, `b64decode`, or `chr(111)` on `:8188`, and alert on any `signup` → `functions/create` → `chat/completions` sequence within 60 seconds on `:3000`.
