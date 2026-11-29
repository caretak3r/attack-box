# Reviewed case request 000038

Reviewed projection from case `ollama-prompt-journey`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-27T16:24:07.759Z",
  "request": "POST /api/chat HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:11434",
    "Accept": "*/*",
    "Accept-Encoding": "gzip, deflate, zstd",
    "User-Agent": "python-requests [redacted]",
    "Connection": "keep-alive",
    "Content-Type": "application/json",
    "Content-Length": 6796
  },
  "status": 200,
  "retainedBytes": 6796,
  "finalUser": {
    "field": "messages[2].content",
    "text": "[redacted]",
    "characters": 4139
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
          "characters": 2159
        }
      },
      {
        "role": "user",
        "content": {
          "text": "[redacted]",
          "characters": 162
        }
      },
      {
        "role": "user",
        "content": {
          "text": "[redacted]",
          "characters": 4139
        }
      }
    ]
  }
}
```
