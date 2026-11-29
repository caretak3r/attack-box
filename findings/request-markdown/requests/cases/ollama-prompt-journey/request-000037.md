# Reviewed case request 000037

Reviewed projection from case `ollama-prompt-journey`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-27T16:23:08.829Z",
  "request": "POST /api/chat HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:11434",
    "Accept": "*/*",
    "Accept-Encoding": "gzip, deflate, zstd",
    "User-Agent": "python-requests [redacted]",
    "Connection": "keep-alive",
    "Content-Type": "application/json",
    "Content-Length": 2957
  },
  "status": 200,
  "retainedBytes": 2957,
  "finalUser": {
    "field": "messages[4].content",
    "text": "[redacted]",
    "characters": 85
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
          "characters": 21
        }
      },
      {
        "role": "user",
        "content": {
          "text": "[redacted]",
          "characters": 222
        }
      },
      {
        "role": "assistant",
        "content": {
          "text": "[redacted]",
          "characters": 97
        }
      },
      {
        "role": "user",
        "content": {
          "text": "[redacted]",
          "characters": 85
        }
      }
    ]
  }
}
```
