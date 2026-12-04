# Actor-PipeFuzzer · Persistent 7-Day ComfyUI & Randomized Open WebUI Pipe Fuzzer

## Dossier Summary

| Field | Observed Value |
|---|---|
| **Actor Nickname** | `Actor-PipeFuzzer` |
| **Anonymized ID** | `actor-5a74d22a8f` |
| **First Seen (UTC)** | `2026-11-28T16:17:54Z` |
| **Last Seen (UTC)** | `2026-12-04T14:58:20Z` |
| **Active UTC Days** | `2026-11-28`, `2026-11-29`, `2026-11-30`, `2026-12-01`, `2026-12-02`, `2026-12-03`, `2026-12-04` |
| **Total Requests** | `758` (`364` HTTP `200`, `297` HTTP `404`, `93` HTTP `400`, `2` HTTP `403`, `2` HTTP `302`) |
| **Target Ports & Personas** | `:8188` ComfyUI (705), `:3000` Open WebUI (39), `:8888` Jupyter (7), `:8080` LocalAI (6), `:4000` LiteLLM (1) |
| **Primary Threat Class** | Automated Multi-Stage Open WebUI Pipe-Function RCE + ComfyUI Probing |
| **Containment Result** | `0` executions — all responses synthetic; zero Python or shell code ran |

> Summary metrics refreshed through 2026-12-04 UTC from the full capture. The journey and walkthrough below describe the original window, 2026-11-28 to 2026-12-01.

## Executive Profile & Reasoning

`Actor-PipeFuzzer` is a persistent, fully automated exploitation framework that returned across **four consecutive UTC days** (`Nov 28` through `Dec 1`) targeting the two most commonly misconfigured self-hosted AI web applications: **ComfyUI (`:8188`)** and **Open WebUI (`:3000`)**.

What makes `Actor-PipeFuzzer` especially instructive for defenders is its **complete, signature-evading Open WebUI Pipe-Function RCE chain**:
1. It checks `/api/config` to inspect server settings.
2. It runs a 10-attempt default-credential spray against `/api/v1/auths/signin` (producing 20 HTTP `400` responses across two waves), falling back to `/api/v1/auths/signup` when open registration is available.
3. Instead of using a static function name like `pwn_func`, it generates **randomized 8-character identifiers** (`zz800bb7` in the `03:57Z` wave, `zz0dc740` in the `10:08Z` wave) to evade naive WAF/IOC rules.
4. It registers the function (`POST /api/v1/functions/create`), explicitly activates it (`POST /api/v1/functions/id/{id}/toggle`), verifies registration via `GET /api/models`, and then probes **all three Open WebUI pipe-model invocation formats** (`<id>.zz`, `<id>.0`, and `<id>`) on `POST /api/chat/completions` to trigger execution across different Open WebUI versions.

## Attack Journey

```mermaid
sequenceDiagram
    accTitle: Actor-PipeFuzzer 4-day ComfyUI and Open WebUI pipe-function RCE chain
    accDescr: Across Nov 28-30 the actor sent 239 ComfyUI probes on port 8188 including POST /prompt attempts. On Dec 1 it executed two complete Open WebUI pipe-function RCE cycles on port 3000 using randomized zz-prefixed model IDs. All responses were synthetic with zero execution.
    participant A as Actor-PipeFuzzer
    participant C as ComfyUI Decoy (:8188)
    participant W as Open WebUI Decoy (:3000)
    Note over A,C: Nov 28–30 UTC — 239 ComfyUI probes & workflow POSTs
    A->>C: GET /system_stats, /object_info, /queue + 3x POST /prompt
    C-->>A: HTTP 200 / 404 (synthetic)
    Note over A,W: Dec 1 03:56 & 10:08 UTC — Two automated Open WebUI RCE waves
    A->>W: GET /api/config + POST /api/v1/auths/signup (name: z)
    W-->>A: HTTP 200 (synthetic)
    A->>W: 10x POST /api/v1/auths/signin (credential spray)
    W-->>A: HTTP 400
    A->>W: POST /api/v1/functions/create (2,026 B randomized pipe zz800bb7 / zz0dc740)
    A->>W: POST /api/v1/functions/id/{id}/toggle (active: true) + GET /api/models
    W-->>A: HTTP 200 (synthetic)
    A->>W: 3x POST /api/chat/completions (zz800bb7.zz, zz800bb7.0, zz800bb7)
    W-->>A: HTTP 404 / 200 · 0 executions
```

## Phase-by-Phase Walkthrough (Beginning → End)

### Phase 1: Persistent ComfyUI Reconnaissance & Workflow POSTs (`2026-11-28 16:17Z – 2026-11-30`)
- Using rotating `User-Agent` strings (`Python-urllib/3.12`, `Mozilla/5.0`, `Chrome/124.0`, `Chrome/131`), the actor sent `239` requests to `:8188`, enumerating ComfyUI endpoints and submitting three `POST /prompt` workflow payloads (`2026-11-29T05:21:27Z`, `05:40:21Z`, and `19:03:42Z`, 162–317 bytes each).

### Phase 2: Open WebUI Wave 1 — Randomized Pipe `zz800bb7` (`2026-12-01 03:56:46–03:57:35 UTC`)
- **`03:56:46Z` (`GET /api/config` → `200`, `POST /api/v1/auths/signup` → `200`):** Verified Open WebUI configuration and created a throwaway user (`name: "z"`).
- **`03:57:25–03:57:31Z` (10x `POST /api/v1/auths/signin` → `400`):** Attempted 10 rapid credential-spray sign-ins (roughly 1 per second) to hijack an existing admin account.
- **`03:57:31–03:57:33Z`:** Re-ran `signup` (`200`), uploaded a `2,026`-byte Python Pipe Function via `POST /api/v1/functions/create` (`200`), enabled it via `POST /api/v1/functions/id/{id}/toggle` (`{"active": true}` → `200`), and confirmed via `GET /api/models` (`200`).
- **`03:57:33–03:57:35Z`:** Fired three `POST /api/chat/completions` calls targeting every pipe-naming convention used across Open WebUI versions:

```text
03:57:33Z  POST /api/chat/completions  model="zz800bb7.zz"  -> 404
03:57:34Z  POST /api/chat/completions  model="zz800bb7.0"   -> 404
03:57:35Z  POST /api/chat/completions  model="zz800bb7"     -> 200 (synthetic)
```

### Phase 3: Open WebUI Wave 2 — Randomized Pipe `zz0dc740` (`2026-12-01 10:08:27–13:51:24 UTC`)
- Six hours later, the exact same automated playbook re-ran with a fresh randomized identifier (`zz0dc740`, probing `zz0dc740.zz`, `zz0dc740.0`, and `zz0dc740`) — proving the campaign is driven by a recurring scheduled exploit harness.

## Defensive Takeaways & Detection Signals

1. **Detect the behavioral sequence, not static function names:** Because `Actor-PipeFuzzer` randomizes identifiers (`zz800bb7`, `zz0dc740`), static IOC matching on function names fails. Instead, alert on the **API state transition**: `auths/signup` or `auths/signin` burst → `functions/create` → `functions/id/*/toggle` → `chat/completions` within 60 seconds.
2. **Harden Open WebUI authentication:** Set `ENABLE_SIGNUP=false`, enforce strong admin credentials, and disable custom Python Functions/Tools in production unless strictly audited.
3. **Isolate ComfyUI & Open WebUI from public ingress:** Neither service should be exposed directly to the public Internet without an authenticating reverse proxy and egress-restricted containers.
