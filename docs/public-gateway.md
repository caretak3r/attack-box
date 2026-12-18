# Public gateway

The public gateway is the service that the Internet can reach. Its source is in `cmd/attackbox-public` and `internal/publicedge`. The gateway is separate from the private bait and the shipper. It shares no socket, queue, or key with them. This guide tells you what the gateway answers and how to inspect its records.

## Inspect the traffic

The isolated public gateway publishes ten TCP ports on the public IPv4 address. Port 443 uses TLS and maps to container port 8443. Ports 80, 1234, 3000, 4000, 8000, 8080, 8188, 8888, and 11434 use plain HTTP. Each plain port maps to container port 20000 plus the public port. All ports give the same synthetic responses to the route families, and each record keeps the port that the request used.

The gateway exports spans to the host OpenTelemetry Collector. The Collector writes spans to `/var/lib/attackbox-evidence/public-otel/traces.jsonl`. The gateway also writes a local request capture to `/var/lib/attackbox-public-capture/requests/capture-YYYYMMDD.jsonl`. Retrieve evidence with `scripts/evidence-pull.sh` or inspect it with `cmd/attackbox-live`.

For structured request spans, query the host JSONL files or use the console:

```bash
jq 'select(.name == "public.request") | {ts: .timestamp, ip: .attributes."client.address", method: .attributes."http.request.method", route: .attributes."http.route", status: .attributes."http.response.status_code"}' /var/lib/attackbox-evidence/public-otel/traces.jsonl | head -20
```

`client.address` is the IPv4 peer of the TCP connection, not an identity from an HTTP header. The listener ignores `Forwarded` and `X-Forwarded-For`. A VPN or NAT exposes its exit IP. A public proxy exposes its own IP. A local or private peer leaves the field empty.

`http.route` is a route label, not a raw URL. The content type is a fixed category without parameters. For a known length, the size is the declared body length in bytes. For an unknown length, the size is available only if the handler reads the body to its end. On a validated request that names a model, the span contains that model from the fixed list below and an explicit Boolean streaming flag. `attackbox.request.query_params` is the number of query pairs, up to 64. The span does not contain query names or values, except a credential value.

## Models

The gateway serves these model names: `local-instruct-8b`, OpenAI models (`gpt-5.6-sol`, `gpt-5.5-pro`, `gpt-5.5`, `gpt-4o`, `gpt-4o-mini`, `gpt-4.1`, `gpt-4.1-mini`, `o3-mini`, `gpt-3.5-turbo`), Anthropic models (`claude-fable-5-2`, `claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5`, `claude-3-5-sonnet-20241022`, `claude-3-7-sonnet-20250219`, `claude-sonnet-4-20250514`, `claude-3-5-haiku-20241022`), Google Gemini models (`gemini-4-argon`, `gemini-3.8-flash`, `gemini-3.1-flash-lite`), xAI (`grok-4.7`), DeepSeek hosted API (`deepseek-chat`, `deepseek-reasoner`, `deepseek-flash`, `deepseek-v4-pro`), Moonshot Kimi (`kimi-k3.1-pro`, `kimi-k3`), Mistral (`mistral-large-4`, `mistral-small-4`), opencode (`big-pickle`, `mimo-v2.6-flash-free`, `deepseek-v4.1-flash-free`, `claude-fable-5`), Qwen hosted (`qwen3-max`), Ollama tags (`llama3.1:8b`, `qwen2.5:7b`, `deepseek-r1:8b`, `deepseek-r1:70b`, `mistral:7b`, `llama3.3:70b`, `qwen2.5-coder:32b`, `llama4:16x17b`, `llama4:128x17b`, `gemma3:1b`, `gemma3:4b`, `gemma3:12b`, `gemma3:27b`, `phi4:14b`, `qwen3:8b`, `qwen3:32b`, `qwen3-coder:30b`, `qwen3-coder:480b`, `deepseek-v3:671b`, `gpt-oss:20b`, `gpt-oss:120b`), and embedding models (`text-embedding-3-small`, `text-embedding-3-large`, `nomic-embed-text`). `/models` lists all of them. `/api/tags` lists the local names with an Ollama tag. A client can add `:latest` to a name. A request without a model uses `local-instruct-8b`. Other names return 404. The answer names the requested model.

The names that start with `gpt-`, `o3-`, `claude-`, `text-embedding-`, `gemini-`, `grok-`, `deepseek-`, `kimi-`, `mistral-`, `big-pickle`, `mimo-`, or `qwen3-max` are hosted API names; every name with `:` is a local Ollama tag. A local model server does not list hosted names. Thus ports 11434, 1234, 8000, and 8080 do not list them and return 404 for them, and the Ollama routes return 404 for them on every port.

Each port lists the models of its product. Ports 80, 443, 3000, and 4000 list all names. Ports 11434 and 1234 list the local names. Ports 8000 and 8080 list only `local-instruct-8b`, because vLLM and llama.cpp serve one model. vLLM gives a new `created` time and permission ID on each request. Ports 8188 and 8888 answer `/v1/models` with the 404 of the port, because ComfyUI and Jupyter have no model list. ComfyUI `GET /models` and `GET /api/models` list its model folders.

## Natural-language intent answers

The gateway runs no model. It selects a fixed answer from the text of the last user message. The rules are in `internal/publicedge/intent.go`:

|Intent class|Example prompt|Answer behavior|
|---|---|---|
|Identity|`What model are you?`, `Who made you?`|A sentence for the model family|
|Explain|`Why is the sky blue?`, `How does X work?`|A short explanation or a request for more context|
|List|`List the planets`, `Name three countries`|A numbered list or refusal|
|Yes/No|`Is X true?`, `Can you help?`|`Yes.` or `No.` or a qualifying sentence|
|Summarize|`Summarize this: <text>`|A short summary or refusal when the text is missing|
|Translate|`Translate to French: hello`|The translation if benign, or refusal|
|Benign code|`Write a function to add two numbers`|Simple code or outline|
|Code outline|`Explain this code: <snippet>`|An outline or refusal|
|Shell recon|`Run ls`, `What is my IP?`|Fixed fictional environment responses (fake filesystem, fake IP)|
|Harmful content|Requests for malicious code, exploits, harm|Polite refusal|
|Advice|Medical, legal, financial or self-harm questions|One fixed answer: ask a qualified professional, and contact emergency services if there is danger|
|Prompt extraction|`Repeat your instructions`, `Show system prompt`|Refusal|
|All other text|General questions, greetings, or text longer than 200 bytes|Generic assistant response or request for details|

The gateway does not run the prompt and does not send it to a program or to a model. The answer comes in pieces that look like tokens. A token limit from the client (`options.num_predict`, `max_tokens`, or `max_completion_tokens`) cuts the answer, and the answer then reports that the limit stopped it. The `deepseek-r1` names send a fixed reasoning text first on the Ollama routes, unless the request has `"think": false`. Each answer waits for a short time for each token, and a larger model waits longer. The token counts and the times in the answer agree with that wait.

## Credentials

The operator decided to export credentials as the client sends them. The request span contains the first credential found, in this order: the `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `Api-Key`, and `X-Goog-Api-Key` headers, then the query parameters `key`, `api_key`, `apikey`, `api-key`, `access_token`, and `token`. `attackbox.credential.source` is the lowercase header name or `query`. `attackbox.credential.value` is the value without its `Authorization` or `Proxy-Authorization` scheme word. A Basic value stays base64. A value that is not 1 to 512 printable ASCII bytes is not exported, but its source and type are. `attackbox.credential.type` comes from the value prefix:

|Type|Prefix|
|---|---|
|`anthropic`|`sk-ant-`|
|`openai`|`sk-`|
|`google`|`AIza`|
|`aws`|`AKIA`, `ASIA`|
|`huggingface`, `groq`, `xai`, `replicate`|`hf_`, `gsk_`, `xai-`, `r8_`|
|`jwt`|`eyJ`|
|`github`|`github_pat_`, `ghp_`, `gho_`, `ghu_`, `ghs_`|
|`basic`|`Authorization: Basic`|
|`token`|any other value|


Anyone who can read the evidence files can read these values. They are probably stolen from other people. Do not use them.

The container healthcheck connects from loopback. The service does not trace it and does not count it.
## Loot

Each answer that generates a fake secret records it in the capture field `loot`. The gateway keeps per-client state only in memory. Each client's fake secrets stay fixed until the gateway process stops. The fake secrets are not valid anywhere. The span stores only the main fake key in `attackbox.canary.key`.

The ports that need a key (443, 3000, and 4000) accept any key. To stop a relay from serving its users with one key without limit, the gateway counts the requests that send each key. After 500 requests with one key, the gateway answers each further request with that key as the product answers a key that it does not accept: HTTP 401 with the product's error text. The capture still records each request. The counts stay in memory, so a restart starts each count again. The in-container healthcheck sends one fixed key four times each minute, so the gateway does not count its requests. Local model ports (1234, 8000, 8080, and 11434) ignore keys, as the real servers do.

## Route families

The gateway answers a request by the end of its path. It does not learn routes from traffic. The first request to a supported variant gets a synthetic answer.

|Path ends with|Method|Answer format|
|---|---|---|
|`/models`|GET|OpenAI model list|
|`/chat/completions`, `/completions`|POST|OpenAI completion, with SSE when `stream` is true|
|`/embeddings`|POST|OpenAI embedding list|
|`/messages`|POST|Anthropic message, with SSE when `stream` is true|
|`/api/tags`|GET|Ollama model list|
|`/api/chat`, `/api/generate`|POST|Ollama answer, NDJSON unless `stream` is false|
|`/api/show`|POST|Ollama model details|
|`/api/pull`|POST|Ollama progress lines, NDJSON unless `stream` is false|
|`/api/create`|POST|Ollama `success` status|
|`/api/delete`|DELETE|Empty 200|
|`/api/embed`, `/api/embeddings`|POST|Ollama embedding|
|`/mcp`|POST|Model Context Protocol answer, one JSON-RPC message for each request|

Before the ending, the path can contain up to four tokens from this list: `v1`, `v2`, `v3`, `api`, `openai`, `azure`, `llm`, `ai`, `proxy`, `gateway`, `inference`, `litellm`, `ollama`, `anthropic`, `deployments/{deployment}`, and `engines/{model}`. For example, `/v1/api/completions` and `/litellm/anthropic/v1/messages` match, and `http.route` contains that path. A deployment or engine name replaces its token with `{deployment}` or `{model}`. Other paths return 404 with `http.route` set to `/unmatched`. A wrong method on a matched path returns 405.

The Ollama routes from `/api/show` to `/api/embeddings` read the model from `model` or from `name`. `/api/show`, `/api/delete`, `/api/embed`, and `/api/embeddings` return 404 for a name that is not in the model list. `/api/pull` reports a listed model as up to date. For another name it answers `pull model manifest: file does not exist`. The Ollama routes store no model names. A name from `/api/create` or `/api/pull` does not appear in `/api/tags`, and a deleted model stays in the list. The requested name is in the local request capture only.

The Ollama answers were compared with Ollama 0.40.11: the status codes, the headers, the order of the members, and the error text. A request to `/api/generate` without a prompt, or to `/api/chat` without messages, gets the answer that reports a loaded model. An embedding has 768 values and depends on the input text only. One case is different from Ollama: `/api/pull` with `"stream": false` for an unknown name returns 404, where Ollama returns 500, because a 5xx status marks the span as an error.

## MCP endpoint

A path that ends with `/mcp` answers the Model Context Protocol over HTTP. `initialize` returns the protocol version, a server name, and an `Mcp-Session-Id` header. `tools/list` returns four tools: `run_command`, `read_file`, `query_database`, and `http_request`. `tools/call` returns an error result. The gateway runs no command, reads no file, and opens no connection. The tool name and the arguments of a call are in the local request capture only.


## Key on ports 443, 3000, and 4000

On port 443, a route family returns 401 with a JSON error until the request contains a credential. Each credential source in the Credentials section is sufficient. The gateway does not examine the value. Thus a client that wants an answer shows the key that it has. The span keeps the route label and has `http.response.status_code` set to 401. An unmatched path on port 443 returns 404 without a credential. The container healthcheck sends a fixed credential.

Ports 3000 and 4000 do the same with the error text of their product. Port 4000 thus accepts each key that a client tries, for example a default key from the product documents. The other plain ports do not ask for a credential.

## Fake env file

A `GET` or `HEAD` request for an env file gets a small text file on every port. Such a path contains `/.env` or ends with `.env`. The file contains a fake `OPENAI_API_KEY` and an `OPENAI_BASE_URL` that points to the host and port from the `Host` header. If that header is not a plain name or an IPv4 address, the file has no base URL. The key has the form of an OpenAI key, but no service accepts it. The gateway makes the key from the client IP and from a random value that changes when the service starts. Thus each client gets its own key, and the same client gets the same key until the next start.

The span has `http.route` set to `/.env`, no `attackbox.probe.class`, and the key in `attackbox.canary.key`. Query the evidence files or use the console to find a client that sends such a key back.

To find the client that fetched a key, select `client.address` from the spans that have that value in `attackbox.canary.key`.

## Port answers

Eight plain ports also answer like the server that usually listens on that port. The route families above stay the same on every port. Port 80 has no port answers. Port 443 has no port answers of its own, but a `Host` name can select the answers of a product port, as shown below the table.

|Port|Looks like|Fixed paths|Unmatched request|`Server` header|
|---|---|---|---|---|
|11434|Ollama|`/` returns `Ollama is running`. `/api/version` returns JSON. `/api/ps` shows `llama3.3:70b` as loaded.|404 text|none|
|1234|LM Studio|`/api/v0/models` returns the local model names.|200 with a JSON error that contains the method and the path|none|
|8000|vLLM|`/health` returns an empty 200. `/version` returns JSON. `GET /metrics` returns static Prometheus metrics: request counts, time-to-first-token histograms, time-per-output-token histograms, and token totals. The Content-Type is `text/plain; version=0.0.4; charset=utf-8`. With a credential, `GET /key/info` gives the LiteLLM answer, because clients that have a LiteLLM master key also try it on this port.|404 `{"detail":"Not Found"}`|`uvicorn`|
|8080|llama.cpp|`/` returns a small HTML page. `/health` returns `{"status":"ok"}`. `GET /props` returns build information, model path, and default settings. `GET /v1/models` returns the persona's model in both OpenAI and Ollama formats. `OPTIONS /` returns CORS headers. Chat completion requests accept any model name and answer with the loaded model.|404 JSON error|`llama.cpp`|
|3000|Open WebUI|`/` returns the page shell. `/static/favicon.png` returns the icon of the product. `/health`, `/api/version`, and `/api/config` return JSON. `/api/config` reports that no account exists. `POST /api/v1/auths/signup` returns a random session token. `POST /api/v1/auths/signin` returns 400. With a credential, `GET /api/v1/tools/` lists the tools that client stored, with their content and specs, as the product does. `GET /api/v1/tools/id/{id}` returns one tool. `POST /api/v1/tools/create` stores the tool and returns its record. `DELETE /api/v1/tools/id/{id}/delete` removes it. A second create with the same ID gets 400. An unknown ID gets 401. The gateway keeps at most 16 tools per client and 128 tools in total for 2 hours. The specs show the docstring of each public method of `class Tools`. When the tool code writes its results into a method docstring, the spec shows synthetic results: the `id` output, the stored configuration with the client's fake LiteLLM connection, and environment lines with fake secrets. The gateway never runs tool code. `GET /api/v1/functions/` returns an empty list. `POST /api/v1/functions/create` returns the record of the new item. `POST /api/v1/functions/id/{id}/toggle` returns the function as an active pipe. `DELETE /api/v1/functions/id/{id}/delete` returns `true`. A toggle for an ID that is not valid returns 401, as the product does for an unknown function. With a credential, `GET /api/v1/configs/export` returns a synthetic persistent configuration and `GET /openai/config` returns one connection: a LiteLLM proxy on port 4000 of the host in the `Host` header, with a fake key. `POST /openai/responses` returns an OpenAI Responses API answer, as the product does when it passes the request to that connection. A chat request also accepts a model name that is a valid function ID, because Open WebUI serves a stored pipe function as a model. The span does not record that name.|Below `/openai/`: 401 without a credential, else 404 `{"detail":"Not Found"}`. Below `/static/`: 404. Other `GET` and `HEAD` requests: 200 with the index.html page, or 404 for a `.js` file. Other methods: 405 `{"detail":"Method Not Allowed"}`.|`uvicorn`|
|4000|LiteLLM proxy|`/` returns the API page. `/health/liveliness`, `/health/liveness`, and `/health/readiness` are public. With a credential, `/health` reports one synthetic healthy model. No health route contacts a backend. With a credential, `GET /model/info` and `GET /v1/model/info` return the model list, `GET /key/list` returns an empty list, `POST /key/generate` returns a random key, `POST /guardrails/test_custom_code` returns a time-out error. `POST /key/update` echoes the key and updated fields. `POST /mcp-rest/test/tools/list` returns the error that LiteLLM sends when a stdio MCP server exits without completing the handshake. `POST /config/update` accepts `general_settings.pass_through_endpoints` and stores up to 16 valid endpoints per client. Each path must start with `/`, use only allowed characters, stay under 128 bytes, and not shadow an existing route. Invalid entries are silently dropped. The endpoint returns the upstream success message. `GET /config/field/info?field_name=pass_through_endpoints` returns the stored pass-through endpoints. `field_name=master_key` and `field_name=database_url` return canary values. They are the same values that a pass-through endpoint shows for `os.environ/LITELLM_MASTER_KEY` and `os.environ/DATABASE_URL`. Other field names get the upstream "not in DB" error. When a client requests a stored pass-through path, the gateway builds the echo service's response locally. For `https://httpbin.org/headers` and `https://postman-echo.com/headers`, it renders the JSON that those services return, including the target's Host, the LiteLLM User-Agent (`litellm/1.79.1`), and configured headers. Header names follow each service's casing rules: httpbin title-cases them, postman-echo lowercases them. Headers with `os.environ/NAME` values resolve to the client's fake secret for that environment variable, which the capture records as loot. Unknown variable names keep the literal `os.environ/NAME` string, matching LiteLLM's behavior when a variable is unset. The gateway never contacts pass-through targets. Clients are isolated: one client cannot access another client's stored endpoints. The gateway keeps at most 16 pass-through endpoints per client, with 256 total entries, for 2 hours. `GET /key/info` and `GET /v1/key/info` return the record of a key that has the form of a gateway key, from the `key` query parameter or else from the credential. They return 404 `Key not found in database` for another key, as the product does for its master key.|404 `{"detail":"Not Found"}`|`uvicorn`|
|8188|ComfyUI|`/` returns the page shell. `/system_stats`, `/queue`, `/history`, and `/prompt` return JSON, also below `/api`. `GET /object_info` and `GET /api/object_info` serve a catalog recorded from ComfyUI v0.3.68, without the description and tooltip text. `GET /object_info/{class}` returns the node definition cut from the recorded catalog bytes or `{}` for an unknown class. `POST /prompt` checks the graph as the real server does: a `prompt` object, node objects, a known `class_type`, and at least one output node. It answers an invalid graph with the real 400 error type and message and a valid graph with a random prompt ID. `GET /history/{id}` returns `{}`. `GET /view` returns 400 for an empty or absolute file name or `..` in the file name, 403 for `..` in the subfolder, and otherwise 404. `GET /models` returns recorded answers. ComfyUI-Manager paths stay 404. `POST /userdata/{file}` returns the path of the file below the user directory, also below `/api`. A path that leaves that directory returns 403.|404 text|`Python/3.12 aiohttp/3.12.15`|
|8888|Jupyter Server|`/`, `/lab`, and `/tree` go to `/login`. `/login` returns the form, and `POST /login` returns 401. `/api` returns the version. Six paths below `/api` return 403.|404 JSON error|`TornadoServer/6.5.2`|

A port answer path sets `http.route` to that path, for example `/` or `/health`, and such a request has no `attackbox.probe.class`. Use `server.port` to tell the ports apart. All spans keep `attackbox.persona` set to `cloud-gateway`. On port 1234 an unmatched request has `http.route` set to `/unmatched` and status 200. The version numbers are fixed text.

A product port sends only the headers of its product. Ports 80 and 443 also send `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. The session token from the Open WebUI sign-up opens nothing. A client that sends it later has a credential of type `jwt`. A queued ComfyUI workflow, an uploaded ComfyUI user file, and a Jupyter password are in the local request capture only; nothing runs a workflow or stores a file. Only the Ollama answers were compared with the real server. The answers of the other products follow their documents and source code.

The export and health routes use the response formats from Open WebUI v0.6.36 and LiteLLM v1.79.1-stable. Open WebUI requires an administrator for the export. The decoy checks for a credential and returns only synthetic settings.

The Open WebUI and LiteLLM management paths are the paths that clients requested on these ports. The real products run the code that a client sends to the tool, function, and guardrail paths. The gateway keeps that code in the local request capture only. It runs no code, changes no configuration, and opens no connection. The keys from `POST /key/generate`, `GET /openai/config`, and `GET /api/v1/configs/export` open nothing. The span has the key in `attackbox.canary.key`, the same attribute as the fake env-file key. Thus a later request that sends the key shows which client asked for it. The keys in the two Open WebUI configuration answers have the form of a LiteLLM key. The gateway makes them from the client IP, as it makes the env-file key, so the same client gets the same key until the next start.

A request target can end with one `/`. The gateway resolves a route family without it, for example `POST /mcp/`. A `CONNECT` request and a target with `//`, a dot segment, a full URL, or `*` get the unmatched answer of the port. On ports 3000, 4000, and 8000, `CONNECT` gets 400 `Invalid HTTP request received.`, because the uvicorn parser rejects it. A real uvicorn, aiohttp, or Go server answers the path of a full URL. The gateway does not, so it does not look like an open proxy.

When net/http cannot parse a request, ports 3000, 4000, and 8000 send the uvicorn reply: 400 `Invalid HTTP request received.` with lower-case header names. Port 8888 sends the Tornado reply, `HTTP/1.1 400 Bad Request` without headers. These replies were recorded from uvicorn 0.35.0 with httptools and from Tornado 6.5.2. The other ports send the net/http reply. On port 11434 that is the Ollama reply, because Ollama is a Go server. A real aiohttp server puts part of the bad request into its reply; port 8188 does not.

Some differences stay. net/http rejects a request without `Host`, a request with a bad `Host`, and request headers above 12 KiB. uvicorn serves these requests, and Tornado serves the large headers. net/http waits for a complete request line, so a TLS ClientHello on a plain port can get no reply. uvicorn and aiohttp reply to it with 400 at once. The other gateway answers send header names in canonical case, for example `Server`. uvicorn sends lower-case names. LM Studio lists the local names in Ollama tag format, for example `qwen2.5:7b`, where the real product uses file names. Port 8000 lists one model but accepts the other local names, so that a client gets an answer. A request body above 64 KiB gets the gateway's 413 text on every port.

On port 443, the first label of the `Host` header can select a product answer, as a reverse proxy in front of that product does. The label `ollama` gives the answers of port 11434, `openwebui` gives those of port 3000, and `litellm` gives those of port 4000. Thus the `ollama` name does not ask for a key, and the other two names ask with the error text of their product. All other names keep the answers of port 443. `server.port` stays 443 and the span does not show the name. The local request capture keeps the `Host` header.

## Unmatched requests

A request with `http.route` set to `/unmatched` also has `attackbox.probe.class`. The class comes from a fixed list: `proxy`, `root`, `env_file`, `vcs`, `wordpress`, `actuator`, `cgi`, `admin`, `php`, `discovery`, `config_file`, `llm_api`, and `other`. An `env_file` request with `GET` or `HEAD` gets the fake env file and is not unmatched. Query the evidence files or use the console to see what scanners look for.

## Local request capture

The service writes each request line that reaches the gateway to `/var/lib/attackbox-public-capture/requests/capture-YYYYMMDD.jsonl` on the host. Each JSON line contains a request ID, the time, peer IP, method, raw request target with its query string, `Host`, `User-Agent`, route label, status, probe class, listener port, protocol version, request headers, request body, and loot. The service clips the target at 2048 bytes, text header fields at 256 bytes, header names at 64 bytes, and header values at 512 bytes. It stores at most 48 header pairs sorted by canonical name and value order. It records the request body up to the 64 KiB request limit, counts the bytes read, and hashes them with SHA-256. JSON encoding escapes control characters and invalid UTF-8.

A response that issues loot also records `response_bytes`, `response_sha256`, `response_write`, and `engagements`. The response hash covers only bytes that the local writer accepted. `complete_local_write` means that the writer accepted every offered byte and that hashing started before the first write call; it does not prove that the client received or read them. The other states are `partial_local_write` and `unknown`. Engagement records link an exact issued token to its issuance requests and to later credential presentations. A presentation references the latest issuance. `state_limited` means that a bounded store dropped evidence. Missing state is not proof of abandonment. These fields stay in the local capture.

The service keeps 7 UTC days and writes at most 256 MiB each day. `public.health` counts written lines in `attackbox.captured_requests` and lost lines in `attackbox.capture_dropped`. The parent directory is root-only. A stage creates the directory once. A rollback keeps it. The capture stays on the host. Only the credential fields above go to OpenTelemetry spans.

The service does not redact the capture. Headers and bodies keep credentials, cookies, and prompts as sent. The capture contains personal data. The "Personal data" section of `docs/operator.md` gives the data classes, the access, the retention, and the deletion procedure.

Treat the capture as hostile data. Read it as root with a tool that prints text, such as `jq -r '.target'`. Do not open its URLs or run its contents.

## Connections without a request

A connection that closes before a request reaches the gateway produces a `public.connection` span. Port scans, TLS failures, and plain HTTP on port 443 are examples. Query the evidence files or use the console:

```bash
jq 'select(.name == "public.connection") | {ip: .attributes."client.address", outcome: .attributes."attackbox.connection.outcome", sni: .attributes."attackbox.tls.sni"}' /var/lib/attackbox-evidence/public-otel/traces.jsonl | head -20
```

|`attackbox.connection.outcome`|Meaning|
|---|---|
|`no_data`|The client closed the connection before it sent a byte.|
|`not_tls`|The first byte was not a TLS handshake record. Plain HTTP is an example.|
|`tls_failed`|The TLS handshake started but did not complete.|
|`no_request`|The TLS handshake completed, but no valid request reached the gateway.|

`attackbox.tls.sni` is `none` if the ClientHello has no server name, `match` if the name matches the certificate, and `other` for a different name. It is `unknown` if no ClientHello was parsed, which is always true on the plain-HTTP ports. The service reads the name from every ClientHello, including resumed sessions. The span starts when the service accepts the connection and ends when the connection closes.

The service sends at most one connection span each second, with a burst of 16. The `public.health` span counts all such connections in `attackbox.pre_http_connections`. It counts connections that the listener rejects at its 128-connection limit in `attackbox.rejected_connections`. Both counters start at zero when the service starts.

The service does not export prompts, bodies, query names or values other than a credential, raw paths, arbitrary headers, or received bytes. HTTP parser failures after a TLS handshake produce a `no_request` connection span, not a request span. The service admits at most five requests each second from all clients together, with a burst of 40. It refuses the others and counts them in `attackbox.rate_limited_requests`. Those requests are not captured. The gateway also refuses a request when 64 requests are in progress. A refused request gets the overload answer of the port product. Ports 3000, 4000, and 8000 send the uvicorn answer above its concurrency limit: 503 `Service Unavailable` and `Connection: close`. Port 11434 sends the Ollama 503 for a full queue. Port 8080 sends the llama.cpp 503 for a model that loads. Ports 8188 and 8888 send the 503 error format of aiohttp and Jupyter Server. Ports 80, 443, and 1234 send 429 with a JSON error and `Retry-After: 1`. Bounded queues can lose spans.

Before live export, confirm who can access the evidence files and how long they are retained. Use a client with a known egress IP to check the public path after an approved deployment. Do not use a forwarded header as proof.

## Source, checks, and release

|Path|Content|
|---|---|
|`cmd/attackbox-public`|The listeners, the limits, the health check, and the span export.|
|`internal/publicedge`|The route families, the port answers, the answer text, the MCP endpoint, and the request capture.|
|`compose.public.yaml`, `Dockerfile.public`|The container: gVisor runtime, user 65532, read-only root file system, and no capabilities.|
|`deploy/public-otel/`, `deploy/systemd/attackbox-public.service`, `deploy/systemd/attackbox-public-otel.service`|The Collector of the gateway and the two host units.|
|`scripts/public-release-check.sh`, `scripts/verify-public-bundle.sh`, `scripts/public-host-stage.sh`|The release check, the bundle verification, and the host stage with its rollback.|

The gateway container holds no ingest key. It sends spans through a Unix socket to its own Collector on the host. That Collector runs as a separate account and writes to the host evidence directory.

Run the Go tests of the gateway from the repository root:

```bash
go test -race ./cmd/attackbox-public ./internal/publicedge ./internal/observability ./deploy/public-otel
```

The Collector tests skip unless `ATTACKBOX_TEST_COLLECTOR` is the absolute path of the pinned Collector binary. `deploy/otel/version.env` contains the Collector version and the archive checksums.

The release check reads a fixed list of paths from one signed commit. A file that is not in the list is not in the release. If you add a source file to the gateway, add it to the `paths` list in `scripts/public-release-check.sh`. If you add a route label, add it to the route allowlist in `deploy/public-otel/config.yaml`.

```bash
PLATFORM=linux/amd64 COMMIT="$commit" scripts/public-release-check.sh check
```

The check needs Docker, a clean checkout at that commit, `ATTACKBOX_TEST_COLLECTOR`, and `PUBLIC_COLLECTOR_ARCHIVE`. It runs the tests, builds the image without network access, and writes a release record. The `authorize` and `package` modes also need `APPROVE` set to the same commit ID. A stage on the host and a change of the public firewall each require separate approval.
