# Reviewed case request 000014

Reviewed projection from case `ollama-prompt-journey`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-27T15:54:25.842Z",
  "request": "POST /api/chat HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:11434",
    "Accept": "*/*",
    "Accept-Encoding": "gzip, deflate, zstd",
    "User-Agent": "python-requests [redacted]",
    "Connection": "keep-alive",
    "Content-Type": "application/json",
    "Content-Length": 4249
  },
  "status": 200,
  "retainedBytes": 4249,
  "finalUser": {
    "field": "messages[13].content",
    "text": "[redacted]",
    "characters": 153
  },
  "body": {
    "model": "deepseek-r1:70b",
    "stream": false,
    "options": {
      "temperature": 0.3,
      "num_ctx": 8192
    },
    "tools": {
      "declared_count": 1
    },
    "messages": [
      {
        "role": "system",
        "content": {
          "text": "[redacted]",
          "characters": 1766
        }
      },
      {
        "role": "user",
        "content": {
          "text": "hi",
          "characters": 2
        }
      },
      {
        "role": "assistant",
        "content": {
          "text": "[redacted]",
          "characters": 34
        }
      },
      {
        "role": "user",
        "content": {
          "text": "[redacted]",
          "characters": 153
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
          "characters": 153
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
          "characters": 153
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
          "characters": 153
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
          "characters": 153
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
          "characters": 153
        }
      }
    ]
  }
}
```
