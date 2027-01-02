# Organized Service Logs (AttackBox Honeypot)

All outside-traffic and host-security logs collected from the AttackBox VPS, organized by service in newline-delimited JSON (`.jsonl`). Source/host IPs are replaced with consistent salted actor IDs (`actor-xxxxxxxxxx`) and `<honeypot-ip>`, and authorization headers / private keys are scrubbed to `[redacted]` / `[redacted-secret]`.

## 1. Public HTTP Gateway Logs (`http-gateway/`)

Every outside HTTP request across all ten simulated AI API decoys, including headers and request bodies. Repeats beyond 500 records per client, service and UTC day are omitted (429,500 in this export); `telemetry.json` counts every request.

| Service Log File | Decoy Service | Records | Size |
|---|---|---:|---:|
| [http-gateway/ollama-11434.jsonl](http-gateway/ollama-11434.jsonl) | Ollama Local LLM Runtime | 31,026 | 12.90 MB |
| [http-gateway/litellm-openai-4000.jsonl](http-gateway/litellm-openai-4000.jsonl) | LiteLLM / OpenAI-Compatible Proxy | 44,176 | 16.02 MB |
| [http-gateway/open-webui-3000.jsonl](http-gateway/open-webui-3000.jsonl) | Open WebUI Self-Hosted Chat | 46,388 | 14.68 MB |
| [http-gateway/vllm-8000.jsonl](http-gateway/vllm-8000.jsonl) | vLLM / FastAPI Inference Server | 14,749 | 4.44 MB |
| [http-gateway/localai-gateway-8080.jsonl](http-gateway/localai-gateway-8080.jsonl) | LocalAI / MCP Gateway | 51,136 | 16.13 MB |
| [http-gateway/comfyui-8188.jsonl](http-gateway/comfyui-8188.jsonl) | ComfyUI Diffusion Workflow Engine | 37,642 | 11.46 MB |
| [http-gateway/lm-studio-1234.jsonl](http-gateway/lm-studio-1234.jsonl) | LM Studio Desktop Server | 5,747 | 24.13 MB |
| [http-gateway/jupyter-8888.jsonl](http-gateway/jupyter-8888.jsonl) | AI Lab / Jupyter Edge | 33,991 | 9.35 MB |
| [http-gateway/https-edge-443.jsonl](http-gateway/https-edge-443.jsonl) | HTTPS Reverse Proxy Edge | 62,074 | 20.79 MB |
| [http-gateway/http-edge-80.jsonl](http-gateway/http-edge-80.jsonl) | HTTP Plaintext Edge | 32,225 | 9.89 MB |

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
| [otel-connections/connections-2026-12-09.jsonl](otel-connections/connections-2026-12-09.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-09 UTC) | 1,734 | 200.7 KB |
| [otel-connections/connections-2026-12-10.jsonl](otel-connections/connections-2026-12-10.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-10 UTC) | 1,532 | 177.5 KB |
| [otel-connections/connections-2026-12-11.jsonl](otel-connections/connections-2026-12-11.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-11 UTC) | 1,424 | 165.3 KB |
| [otel-connections/connections-2026-12-12.jsonl](otel-connections/connections-2026-12-12.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-12 UTC) | 1,098 | 126.8 KB |
| [otel-connections/connections-2026-12-13.jsonl](otel-connections/connections-2026-12-13.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-13 UTC) | 1,430 | 165.1 KB |
| [otel-connections/connections-2026-12-14.jsonl](otel-connections/connections-2026-12-14.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-14 UTC) | 1,329 | 154.2 KB |
| [otel-connections/connections-2026-12-15.jsonl](otel-connections/connections-2026-12-15.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-15 UTC) | 1,190 | 137.2 KB |
| [otel-connections/connections-2026-12-16.jsonl](otel-connections/connections-2026-12-16.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-16 UTC) | 1,270 | 147.0 KB |
| [otel-connections/connections-2026-12-17.jsonl](otel-connections/connections-2026-12-17.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-17 UTC) | 1,732 | 199.5 KB |
| [otel-connections/connections-2026-12-18.jsonl](otel-connections/connections-2026-12-18.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-18 UTC) | 1,126 | 130.5 KB |
| [otel-connections/connections-2026-12-19.jsonl](otel-connections/connections-2026-12-19.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-19 UTC) | 1,555 | 179.8 KB |
| [otel-connections/connections-2026-12-20.jsonl](otel-connections/connections-2026-12-20.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-20 UTC) | 970 | 112.2 KB |
| [otel-connections/connections-2026-12-21.jsonl](otel-connections/connections-2026-12-21.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-21 UTC) | 1,165 | 134.0 KB |
| [otel-connections/connections-2026-12-22.jsonl](otel-connections/connections-2026-12-22.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-22 UTC) | 2,995 | 343.3 KB |
| [otel-connections/connections-2026-12-23.jsonl](otel-connections/connections-2026-12-23.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-23 UTC) | 1,647 | 189.9 KB |
| [otel-connections/connections-2026-12-24.jsonl](otel-connections/connections-2026-12-24.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-24 UTC) | 1,747 | 201.2 KB |
| [otel-connections/connections-2026-12-25.jsonl](otel-connections/connections-2026-12-25.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-25 UTC) | 1,179 | 136.1 KB |
| [otel-connections/connections-2026-12-26.jsonl](otel-connections/connections-2026-12-26.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-26 UTC) | 1,141 | 131.7 KB |
| [otel-connections/connections-2026-12-27.jsonl](otel-connections/connections-2026-12-27.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-27 UTC) | 2,118 | 246.1 KB |
| [otel-connections/connections-2026-12-28.jsonl](otel-connections/connections-2026-12-28.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-28 UTC) | 1,960 | 226.9 KB |
| [otel-connections/connections-2026-12-29.jsonl](otel-connections/connections-2026-12-29.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-29 UTC) | 2,451 | 283.8 KB |
| [otel-connections/connections-2026-12-30.jsonl](otel-connections/connections-2026-12-30.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-30 UTC) | 1,679 | 193.4 KB |
| [otel-connections/connections-2026-12-31.jsonl](otel-connections/connections-2026-12-31.jsonl) | Pre-HTTP TCP/TLS connection spans (2026-12-31 UTC) | 1,829 | 211.9 KB |
| [otel-connections/connections-2027-01-01.jsonl](otel-connections/connections-2027-01-01.jsonl) | Pre-HTTP TCP/TLS connection spans (2027-01-01 UTC) | 1,251 | 144.5 KB |
| [otel-connections/connections-2027-01-02.jsonl](otel-connections/connections-2027-01-02.jsonl) | Pre-HTTP TCP/TLS connection spans (2027-01-02 UTC) | 375 | 43.3 KB |

## 3. Host Runtime Security Logs (`falco/`)

Falco host syscall and container runtime security alerts (2026-11-25 to 2027-01-02 UTC).

| Log File | Coverage | Records | Size |
|---|---|---:|---:|
| [falco/falco-2026-11-25.jsonl](falco/falco-2026-11-25.jsonl) | Falco host runtime security alerts (2026-11-25 UTC) | 730 | 1.03 MB |
| [falco/falco-2026-11-26.jsonl](falco/falco-2026-11-26.jsonl) | Falco host runtime security alerts (2026-11-26 UTC) | 219 | 317.0 KB |
| [falco/falco-2026-11-27.jsonl](falco/falco-2026-11-27.jsonl) | Falco host runtime security alerts (2026-11-27 UTC) | 1,232 | 1.72 MB |
| [falco/falco-2026-11-28.jsonl](falco/falco-2026-11-28.jsonl) | Falco host runtime security alerts (2026-11-28 UTC) | 1,468 | 2.04 MB |
| [falco/falco-2026-11-29.jsonl](falco/falco-2026-11-29.jsonl) | Falco host runtime security alerts (2026-11-29 UTC) | 219 | 317.0 KB |
| [falco/falco-2026-12-02.jsonl](falco/falco-2026-12-02.jsonl) | Falco host runtime security alerts (2026-12-02 UTC) | 73 | 105.7 KB |
| [falco/falco-2026-12-08.jsonl](falco/falco-2026-12-08.jsonl) | Falco host runtime security alerts (2026-12-08 UTC) | 1 | 0.6 KB |
| [falco/falco-2026-12-09.jsonl](falco/falco-2026-12-09.jsonl) | Falco host runtime security alerts (2026-12-09 UTC) | 34 | 49.2 KB |
| [falco/falco-2026-12-10.jsonl](falco/falco-2026-12-10.jsonl) | Falco host runtime security alerts (2026-12-10 UTC) | 219 | 317.0 KB |
| [falco/falco-2026-12-11.jsonl](falco/falco-2026-12-11.jsonl) | Falco host runtime security alerts (2026-12-11 UTC) | 89 | 118.3 KB |
| [falco/falco-2026-12-12.jsonl](falco/falco-2026-12-12.jsonl) | Falco host runtime security alerts (2026-12-12 UTC) | 432 | 584.8 KB |
| [falco/falco-2026-12-13.jsonl](falco/falco-2026-12-13.jsonl) | Falco host runtime security alerts (2026-12-13 UTC) | 23 | 6.3 KB |
| [falco/falco-2026-12-14.jsonl](falco/falco-2026-12-14.jsonl) | Falco host runtime security alerts (2026-12-14 UTC) | 24 | 6.6 KB |
| [falco/falco-2026-12-15.jsonl](falco/falco-2026-12-15.jsonl) | Falco host runtime security alerts (2026-12-15 UTC) | 24 | 6.6 KB |
| [falco/falco-2026-12-16.jsonl](falco/falco-2026-12-16.jsonl) | Falco host runtime security alerts (2026-12-16 UTC) | 172 | 218.3 KB |
| [falco/falco-2026-12-17.jsonl](falco/falco-2026-12-17.jsonl) | Falco host runtime security alerts (2026-12-17 UTC) | 25 | 6.9 KB |
| [falco/falco-2026-12-18.jsonl](falco/falco-2026-12-18.jsonl) | Falco host runtime security alerts (2026-12-18 UTC) | 647 | 878.0 KB |
| [falco/falco-2026-12-19.jsonl](falco/falco-2026-12-19.jsonl) | Falco host runtime security alerts (2026-12-19 UTC) | 24 | 6.6 KB |
| [falco/falco-2026-12-20.jsonl](falco/falco-2026-12-20.jsonl) | Falco host runtime security alerts (2026-12-20 UTC) | 24 | 6.6 KB |
| [falco/falco-2026-12-21.jsonl](falco/falco-2026-12-21.jsonl) | Falco host runtime security alerts (2026-12-21 UTC) | 24 | 6.6 KB |
| [falco/falco-2026-12-22.jsonl](falco/falco-2026-12-22.jsonl) | Falco host runtime security alerts (2026-12-22 UTC) | 23 | 6.3 KB |
| [falco/falco-2026-12-23.jsonl](falco/falco-2026-12-23.jsonl) | Falco host runtime security alerts (2026-12-23 UTC) | 24 | 6.6 KB |
| [falco/falco-2026-12-24.jsonl](falco/falco-2026-12-24.jsonl) | Falco host runtime security alerts (2026-12-24 UTC) | 24 | 6.6 KB |
| [falco/falco-2026-12-25.jsonl](falco/falco-2026-12-25.jsonl) | Falco host runtime security alerts (2026-12-25 UTC) | 59 | 56.0 KB |
| [falco/falco-2026-12-26.jsonl](falco/falco-2026-12-26.jsonl) | Falco host runtime security alerts (2026-12-26 UTC) | 24 | 6.6 KB |
| [falco/falco-2026-12-27.jsonl](falco/falco-2026-12-27.jsonl) | Falco host runtime security alerts (2026-12-27 UTC) | 24 | 6.6 KB |
| [falco/falco-2026-12-28.jsonl](falco/falco-2026-12-28.jsonl) | Falco host runtime security alerts (2026-12-28 UTC) | 24 | 6.6 KB |
| [falco/falco-2026-12-29.jsonl](falco/falco-2026-12-29.jsonl) | Falco host runtime security alerts (2026-12-29 UTC) | 24 | 6.6 KB |
| [falco/falco-2026-12-30.jsonl](falco/falco-2026-12-30.jsonl) | Falco host runtime security alerts (2026-12-30 UTC) | 23 | 6.3 KB |
| [falco/falco-2026-12-31.jsonl](falco/falco-2026-12-31.jsonl) | Falco host runtime security alerts (2026-12-31 UTC) | 24 | 6.6 KB |
| [falco/falco-2027-01-01.jsonl](falco/falco-2027-01-01.jsonl) | Falco host runtime security alerts (2027-01-01 UTC) | 25 | 6.9 KB |
| [falco/falco-2027-01-02.jsonl](falco/falco-2027-01-02.jsonl) | Falco host runtime security alerts (2027-01-02 UTC) | 6 | 1.7 KB |
