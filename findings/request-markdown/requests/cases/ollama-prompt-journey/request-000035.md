# Reviewed case request 000035

Reviewed projection from case `ollama-prompt-journey`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-27T16:22:59.534Z",
  "request": "POST /api/chat HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:11434",
    "Accept": "*/*",
    "Accept-Encoding": "gzip, deflate, zstd",
    "User-Agent": "python-requests [redacted]",
    "Connection": "keep-alive",
    "Content-Type": "application/json",
    "Content-Length": 476
  },
  "status": 200,
  "retainedBytes": 476,
  "finalUser": {
    "field": "messages[0].content",
    "text": "[redacted]",
    "characters": 27
  },
  "body": {
    "model": "llama3.3:70b",
    "stream": false,
    "options": {
      "temperature": 0,
      "num_ctx": 512,
      "num_predict": 80
    },
    "tools": {
      "declared_count": 1
    },
    "messages": [
      {
        "role": "user",
        "content": {
          "text": "[redacted]",
          "characters": 27
        }
      }
    ]
  }
}
```
