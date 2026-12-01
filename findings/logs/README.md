# Organized Service Logs (AttackBox Honeypot)

All outside-traffic and host-security logs collected from the AttackBox VPS, organized by service in newline-delimited JSON (`.jsonl`). Source/host IPs are replaced with consistent salted actor IDs (`actor-xxxxxxxxxx`) and `<honeypot-ip>`, and authorization headers / private keys are scrubbed to `[redacted]` / `[redacted-secret]`.

## 1. Public HTTP Gateway Logs (`http-gateway/`)

Every outside HTTP request across all ten simulated AI API decoys, including headers and request bodies.

| Service Log File | Decoy Service | Records | Size |
|---|---|---:|---:|
| [http-gateway/ollama-11434.jsonl](http-gateway/ollama-11434.jsonl) | Ollama Local LLM Runtime | 434 | 184.5 KB |
| [http-gateway/litellm-openai-4000.jsonl](http-gateway/litellm-openai-4000.jsonl) | LiteLLM / OpenAI-Compatible Proxy | 2,621 | 1.11 MB |
| [http-gateway/open-webui-3000.jsonl](http-gateway/open-webui-3000.jsonl) | Open WebUI Self-Hosted Chat | 7,449 | 2.35 MB |
| [http-gateway/vllm-8000.jsonl](http-gateway/vllm-8000.jsonl) | vLLM / FastAPI Inference Server | 1,841 | 573.4 KB |
| [http-gateway/localai-gateway-8080.jsonl](http-gateway/localai-gateway-8080.jsonl) | LocalAI / MCP Gateway | 3,478 | 1.50 MB |
| [http-gateway/comfyui-8188.jsonl](http-gateway/comfyui-8188.jsonl) | ComfyUI Diffusion Workflow Engine | 3,079 | 1.07 MB |
| [http-gateway/lm-studio-1234.jsonl](http-gateway/lm-studio-1234.jsonl) | LM Studio Desktop Server | 241 | 72.9 KB |
| [http-gateway/jupyter-8888.jsonl](http-gateway/jupyter-8888.jsonl) | AI Lab / Jupyter Edge | 5,513 | 1.69 MB |
| [http-gateway/https-edge-443.jsonl](http-gateway/https-edge-443.jsonl) | HTTPS Reverse Proxy Edge | 6,560 | 2.47 MB |
| [http-gateway/http-edge-80.jsonl](http-gateway/http-edge-80.jsonl) | HTTP Plaintext Edge | 3,054 | 963.1 KB |

## 2. Pre-HTTP TCP & TLS Connection Spans (`otel-connections/`)

OpenTelemetry `public.connection` spans recording TCP/TLS handshakes, SNI, and connections that closed before sending HTTP.

| Log File | Coverage | Records | Size |
|---|---|---:|---:|
| [otel-connections/connections-2026-11-28.jsonl](otel-connections/connections-2026-11-28.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-11-28 UTC) | 419 | 48.5 KB |
| [otel-connections/connections-2026-11-29.jsonl](otel-connections/connections-2026-11-29.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-11-29 UTC) | 1,526 | 176.8 KB |
| [otel-connections/connections-2026-11-30.jsonl](otel-connections/connections-2026-11-30.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-11-30 UTC) | 1,159 | 134.0 KB |
| [otel-connections/connections-2026-12-01.jsonl](otel-connections/connections-2026-12-01.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-01 UTC) | 900 | 104.2 KB |

## 3. Host Runtime Security Logs (`falco/`)

Falco host syscall and container runtime security alerts (2026-11-25 to 2026-11-29 UTC).

| Log File | Coverage | Records | Size |
|---|---|---:|---:|
| [falco/falco-2026-11-25.jsonl](falco/falco-2026-11-25.jsonl) | Falco host runtime security alerts (2026-11-25 UTC) | 730 | 1.17 MB |
| [falco/falco-2026-11-26.jsonl](falco/falco-2026-11-26.jsonl) | Falco host runtime security alerts (2026-11-26 UTC) | 219 | 362.3 KB |
| [falco/falco-2026-11-27.jsonl](falco/falco-2026-11-27.jsonl) | Falco host runtime security alerts (2026-11-27 UTC) | 1,232 | 1.97 MB |
| [falco/falco-2026-11-28.jsonl](falco/falco-2026-11-28.jsonl) | Falco host runtime security alerts (2026-11-28 UTC) | 1,468 | 2.34 MB |
| [falco/falco-2026-11-29.jsonl](falco/falco-2026-11-29.jsonl) | Falco host runtime security alerts (2026-11-29 UTC) | 219 | 362.3 KB |
