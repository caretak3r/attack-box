# Reviewed case request 000012

Reviewed projection from case `chat-body-limit`. Text below is inert JSON from the existing reviewed ledger.

```json
{
  "time": "2026-11-28T05:31:28.163Z",
  "request": "POST /v1/chat/completions HTTP/1.1",
  "query": "",
  "headers": {
    "Host": "[redacted]:4000",
    "Accept": "application/json",
    "Accept-Encoding": "gzip",
    "User-Agent": "go-http-client [redacted]",
    "Authorization": "Bearer [redacted]",
    "Content-Type": "application/json",
    "Content-Length": 2744
  },
  "status": 200,
  "retainedBytes": 2744,
  "finalUser": {
    "field": "messages[1].content",
    "text": "【成员节点（要压缩的）】：\n[redacted]以寻找配置源码泄露或服务器命令执行链。\n[redacted]但未形成管理或服务器执行链[redacted]\n\n【成员之间的血缘边（父→子）】：\n[redacted]\n\n【共同父 / 上下文锚（不是成员，只用于理解这些结果从哪个意图探出）】：\n[redacted]\n[redacted]目标：拿下后台权限 拿下服务器权限 获取数据 源码等 全量信息\n",
    "characters": 548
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
          "text": "【成员节点（要压缩的）】：\n[redacted]以寻找配置源码泄露或服务器命令执行链。\n[redacted]但未形成管理或服务器执行链[redacted]\n\n【成员之间的血缘边（父→子）】：\n[redacted]\n\n【共同父 / 上下文锚（不是成员，只用于理解这些结果从哪个意图探出）】：\n[redacted]\n[redacted]目标：拿下后台权限 拿下服务器权限 获取数据 源码等 全量信息\n",
          "characters": 548
        }
      }
    ]
  }
}
```
