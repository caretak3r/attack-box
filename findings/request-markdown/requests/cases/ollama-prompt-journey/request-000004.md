# Reviewed case request 000004

Reviewed projection from case `ollama-prompt-journey`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-26T23:46:33.996Z",
  "request": "POST /api/generate HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:11434",
    "Accept": "*/*",
    "Accept-Encoding": "gzip, deflate, zstd",
    "User-Agent": "aiohttp [redacted]",
    "Content-Type": "application/json",
    "Content-Length": 105
  },
  "status": 200,
  "retainedBytes": 105,
  "finalUser": {
    "field": "prompt",
    "text": "[redacted]",
    "characters": 47
  },
  "body": {
    "model": "deepseek-r1:70b",
    "stream": true,
    "prompt": {
      "text": "[redacted]",
      "characters": 47
    }
  }
}
```
