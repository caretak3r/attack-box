# Reviewed case request 000001

Reviewed projection from case `chat-body-limit`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-28T05:00:37.169Z",
  "request": "POST /v1/chat/completions HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:4000",
    "Accept": "text/event-stream",
    "Accept-Encoding": "gzip",
    "User-Agent": "go-http-client [redacted]",
    "Authorization": "Bearer [redacted]",
    "Content-Type": "application/json",
    "Content-Length": 70056
  },
  "status": 413,
  "retainedBytes": 0,
  "finalUser": null,
  "body": null
}
```
