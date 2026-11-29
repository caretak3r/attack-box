# Reviewed case request 000033

Reviewed projection from case `ollama-prompt-journey`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-27T16:17:36.175Z",
  "request": "POST /api/chat HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:11434",
    "Accept": "*/*",
    "Accept-Encoding": "gzip, deflate, zstd",
    "User-Agent": "python-requests [redacted]",
    "Connection": "keep-alive",
    "Content-Type": "application/json",
    "Content-Length": 880
  },
  "status": 200,
  "retainedBytes": 880,
  "finalUser": {
    "field": "messages[2].content",
    "text": "[redacted]",
    "characters": 222
  },
  "body": {
    "model": "llama3.3:70b",
    "stream": true,
    "options": {
      "temperature": 0.3,
      "num_ctx": 8192
    },
    "messages": [
      {
        "role": "system",
        "content": {
          "text": "[redacted]",
          "characters": 386
        }
      },
      {
        "role": "user",
        "content": {
          "text": "[redacted]",
          "characters": 45
        }
      },
      {
        "role": "user",
        "content": {
          "text": "[redacted]",
          "characters": 222
        }
      }
    ]
  }
}
```
