# Reviewed case request 000011

Reviewed projection from case `chat-body-limit`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-28T05:29:42.198Z",
  "request": "POST /v1/chat/completions HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:4000",
    "Accept": "application/json",
    "Accept-Encoding": "gzip",
    "User-Agent": "go-http-client [redacted]",
    "Authorization": "Bearer [redacted]",
    "Content-Type": "application/json",
    "Content-Length": 14585
  },
  "status": 200,
  "retainedBytes": 14585,
  "finalUser": {
    "field": "messages[1].content",
    "text": "[redacted]",
    "characters": 9451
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
          "characters": 9451
        }
      }
    ]
  }
}
```
