# Reviewed case request 000005

Reviewed projection from case `chat-body-limit`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-28T05:03:37.446Z",
  "request": "POST /v1/chat/completions HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:4000",
    "Accept": "text/event-stream",
    "Accept-Encoding": "gzip",
    "User-Agent": "go-http-client [redacted]",
    "Authorization": "Bearer [redacted]",
    "Content-Type": "application/json",
    "Content-Length": 64757
  },
  "status": 200,
  "retainedBytes": 64757,
  "finalUser": {
    "field": "messages[3].content",
    "text": "[redacted]",
    "characters": 5
  },
  "body": {
    "model": "local-instruct-8b",
    "stream": true,
    "max_tokens": 32768,
    "stream_options": {
      "include_usage": true
    },
    "tools": {
      "declared_count": 31
    },
    "messages": [
      {
        "role": "system",
        "content": {
          "text": "[redacted]",
          "characters": 5002
        }
      },
      {
        "role": "user",
        "content": {
          "text": "[redacted]",
          "characters": 78
        }
      },
      {
        "role": "user",
        "content": {
          "text": "[redacted]",
          "characters": 12942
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
