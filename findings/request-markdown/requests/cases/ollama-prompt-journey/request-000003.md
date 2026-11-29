# Reviewed case request 000003

Reviewed projection from case `ollama-prompt-journey`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-26T23:46:32.413Z",
  "request": "POST /api/generate HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:11434",
    "Accept": "*/*",
    "Accept-Encoding": "gzip, deflate, zstd",
    "User-Agent": "aiohttp [redacted]",
    "Content-Type": "application/json",
    "Content-Length": 102
  },
  "status": 200,
  "retainedBytes": 102,
  "finalUser": {
    "field": "prompt",
    "text": "[redacted]",
    "characters": 47
  },
  "body": {
    "model": "llama3.3:70b",
    "stream": true,
    "prompt": {
      "text": "[redacted]",
      "characters": 47
    }
  }
}
```
