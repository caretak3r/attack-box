# Organized Service Logs (AttackBox Honeypot)

All outside-traffic and host-security logs collected from the AttackBox VPS, organized by service in newline-delimited JSON (`.jsonl`). Source/host IPs are replaced with consistent salted actor IDs (`actor-xxxxxxxxxx`) and `<honeypot-ip>`, and authorization headers / private keys are scrubbed to `[redacted]` / `[redacted-secret]`.

## 1. Public HTTP Gateway Logs (`http-gateway/`)

Every outside HTTP request across all ten simulated AI API decoys, including headers and request bodies. Repeats beyond 500 records per client, service and UTC day are omitted (185,294 in this export); `telemetry.json` counts every request.

| Service Log File | Decoy Service | Records | Size |
|---|---|---:|---:|
| [http-gateway/ollama-11434.jsonl](http-gateway/ollama-11434.jsonl) | Ollama Local LLM Runtime | 4,519 | 1.97 MB |
| [http-gateway/litellm-openai-4000.jsonl](http-gateway/litellm-openai-4000.jsonl) | LiteLLM / OpenAI-Compatible Proxy | 13,944 | 4.78 MB |
| [http-gateway/open-webui-3000.jsonl](http-gateway/open-webui-3000.jsonl) | Open WebUI Self-Hosted Chat | 13,619 | 4.44 MB |
| [http-gateway/vllm-8000.jsonl](http-gateway/vllm-8000.jsonl) | vLLM / FastAPI Inference Server | 4,135 | 1.26 MB |
| [http-gateway/localai-gateway-8080.jsonl](http-gateway/localai-gateway-8080.jsonl) | LocalAI / MCP Gateway | 11,814 | 4.08 MB |
| [http-gateway/comfyui-8188.jsonl](http-gateway/comfyui-8188.jsonl) | ComfyUI Diffusion Workflow Engine | 12,156 | 4.11 MB |
| [http-gateway/lm-studio-1234.jsonl](http-gateway/lm-studio-1234.jsonl) | LM Studio Desktop Server | 654 | 185.1 KB |
| [http-gateway/jupyter-8888.jsonl](http-gateway/jupyter-8888.jsonl) | AI Lab / Jupyter Edge | 10,102 | 2.97 MB |
| [http-gateway/https-edge-443.jsonl](http-gateway/https-edge-443.jsonl) | HTTPS Reverse Proxy Edge | 12,322 | 4.13 MB |
| [http-gateway/http-edge-80.jsonl](http-gateway/http-edge-80.jsonl) | HTTP Plaintext Edge | 8,191 | 2.54 MB |

## 2. Pre-HTTP TCP & TLS Connection Spans (`otel-connections/`)

OpenTelemetry `public.connection` spans recording TCP/TLS handshakes, SNI, and connections that closed before sending HTTP.

| Log File | Coverage | Records | Size |
|---|---|---:|---:|
| [otel-connections/connections-2026-11-28.jsonl](otel-connections/connections-2026-11-28.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-11-28 UTC) | 425 | 49.2 KB |
| [otel-connections/connections-2026-11-29.jsonl](otel-connections/connections-2026-11-29.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-11-29 UTC) | 1,533 | 177.6 KB |
| [otel-connections/connections-2026-11-30.jsonl](otel-connections/connections-2026-11-30.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-11-30 UTC) | 1,160 | 134.1 KB |
| [otel-connections/connections-2026-12-01.jsonl](otel-connections/connections-2026-12-01.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-01 UTC) | 1,072 | 124.1 KB |
| [otel-connections/connections-2026-12-02.jsonl](otel-connections/connections-2026-12-02.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-02 UTC) | 1,122 | 129.7 KB |
| [otel-connections/connections-2026-12-03.jsonl](otel-connections/connections-2026-12-03.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-03 UTC) | 13,286 | 1.49 MB |
| [otel-connections/connections-2026-12-04.jsonl](otel-connections/connections-2026-12-04.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-04 UTC) | 1,221 | 142.0 KB |
| [otel-connections/connections-2026-12-05.jsonl](otel-connections/connections-2026-12-05.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-05 UTC) | 1,189 | 138.0 KB |
| [otel-connections/connections-2026-12-06.jsonl](otel-connections/connections-2026-12-06.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-06 UTC) | 1,567 | 181.7 KB |
| [otel-connections/connections-2026-12-07.jsonl](otel-connections/connections-2026-12-07.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-07 UTC) | 1,559 | 181.3 KB |
| [otel-connections/connections-2026-12-08.jsonl](otel-connections/connections-2026-12-08.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-08 UTC) | 1,441 | 167.9 KB |
| [otel-connections/connections-2026-12-09.jsonl](otel-connections/connections-2026-12-09.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-09 UTC) | 336 | 38.9 KB |

## 3. Host Runtime Security Logs (`falco/`)

Falco host syscall and container runtime security alerts (2026-11-25 to 2026-12-08 UTC).

| Log File | Coverage | Records | Size |
|---|---|---:|---:|
| [falco/falco-2026-11-25.jsonl](falco/falco-2026-11-25.jsonl) | Falco host runtime security alerts (2026-11-25 UTC) | 730 | 1.03 MB |
| [falco/falco-2026-11-26.jsonl](falco/falco-2026-11-26.jsonl) | Falco host runtime security alerts (2026-11-26 UTC) | 219 | 317.0 KB |
| [falco/falco-2026-11-27.jsonl](falco/falco-2026-11-27.jsonl) | Falco host runtime security alerts (2026-11-27 UTC) | 1,232 | 1.72 MB |
| [falco/falco-2026-11-28.jsonl](falco/falco-2026-11-28.jsonl) | Falco host runtime security alerts (2026-11-28 UTC) | 1,468 | 2.04 MB |
| [falco/falco-2026-11-29.jsonl](falco/falco-2026-11-29.jsonl) | Falco host runtime security alerts (2026-11-29 UTC) | 219 | 317.0 KB |
| [falco/falco-2026-12-02.jsonl](falco/falco-2026-12-02.jsonl) | Falco host runtime security alerts (2026-12-02 UTC) | 73 | 105.7 KB |
| [falco/falco-2026-12-08.jsonl](falco/falco-2026-12-08.jsonl) | Falco host runtime security alerts (2026-12-08 UTC) | 1 | 0.6 KB |
