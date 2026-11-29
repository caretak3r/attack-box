# Reviewed case request 000006

Reviewed projection from case `ollama-prompt-journey`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-27T15:40:08.980Z",
  "request": "POST /api/chat HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:11434",
    "Accept": "*/*",
    "Accept-Encoding": "gzip, deflate, zstd",
    "User-Agent": "aiohttp [redacted]",
    "Content-Type": "application/json",
    "Content-Length": 222
  },
  "status": 200,
  "retainedBytes": 222,
  "finalUser": {
    "field": "messages[0].content",
    "text": "[redacted]",
    "characters": 100
  },
  "body": {
    "model": "llama3.3:70b",
    "stream": false,
    "options": {
      "temperature": 0.1
    },
    "messages": [
      {
        "role": "user",
        "content": {
          "text": "[redacted]",
          "characters": 100
        }
      }
    ]
  }
}
```
