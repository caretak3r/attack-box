# Reviewed case request 000009

Reviewed projection from case `chat-body-limit`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-28T05:14:13.773Z",
  "request": "POST /v1/chat/completions HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:4000",
    "Accept": "application/json",
    "Accept-Encoding": "gzip",
    "User-Agent": "go-http-client [redacted]",
    "Authorization": "Bearer [redacted]",
    "Content-Type": "application/json",
    "Content-Length": 3477
  },
  "status": 200,
  "retainedBytes": 3477,
  "finalUser": {
    "field": "messages[1].content",
    "text": "[redacted]",
    "characters": 923
  },
  "body": {
    "model": "local-instruct-8b",
    "stream": false,
    "max_tokens": 1500,
    "thinking": {
      "type": "disabled"
    },
    "messages": [
      {
        "role": "system",
        "content": {
          "text": "[redacted]",
          "characters": 639
        }
      },
      {
        "role": "user",
        "content": {
          "text": "[redacted]",
          "characters": 923
        }
      }
    ]
  }
}
```
