# Reviewed case request 000026

Reviewed projection from case `ollama-prompt-journey`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-27T16:13:21.744Z",
  "request": "POST /api/chat HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:11434",
    "Accept": "*/*",
    "Accept-Encoding": "gzip, deflate, zstd",
    "User-Agent": "python-requests [redacted]",
    "Connection": "keep-alive",
    "Content-Type": "application/json",
    "Content-Length": 577
  },
  "status": 200,
  "retainedBytes": 577,
  "finalUser": {
    "field": "messages[1].content",
    "text": "[redacted]",
    "characters": 5
  },
  "body": {
    "model": "deepseek-r1:70b",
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
          "characters": 5
        }
      }
    ]
  }
}
```
