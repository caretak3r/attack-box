package publicedge

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
)

func init() {
	gatewayPersonas[4000].routes.HandleFunc("POST /key/update", liteLLMKeyUpdate)
	gatewayPersonas[4000].routes.HandleFunc("POST /mcp-rest/test/tools/list", liteLLMMCPTestToolsList)
	gatewayPersonas[4000].routes.HandleFunc("GET /config/field/info", liteLLMConfigFieldInfo)

	p := gatewayPersonas[4000]
	original := p.notFound
	p.notFound = func(w http.ResponseWriter, r *http.Request) {
		liteLLMPassthroughOrDefault(w, r, original)
	}
	gatewayPersonas[4000] = p
}

var liteLLMPassthroughStore = newGatewayStore[[]liteLLMPassthroughEndpoint](256, 2*time.Hour)

type liteLLMPassthroughEndpoint struct {
	Path    string            `json:"path"`
	Target  string            `json:"target"`
	Headers map[string]string `json:"headers"`
}

func liteLLMKeyUpdate(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16384))
	var req struct {
		Key           string   `json:"key"`
		AllowedRoutes []string `json:"allowed_routes"`
	}
	if json.Unmarshal(body, &req) != nil {
		gatewayReply(w, 422, gatewayJSON, `{"detail":[{"type":"json_invalid","msg":"JSON decode error"}]}`)
		return
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	resp := map[string]any{"key": req.Key}
	if len(req.AllowedRoutes) > 0 {
		resp["allowed_routes"] = req.AllowedRoutes
	}
	_ = enc.Encode(resp)
	gatewayReply(w, 200, gatewayJSON, strings.TrimSpace(buf.String()))
}

func liteLLMMCPTestToolsList(w http.ResponseWriter, _ *http.Request) {
	gatewayReply(w, 500, gatewayJSON, `{"error":"stdio MCP server exited without handshake"}`)
}

func liteLLMConfigFieldInfo(w http.ResponseWriter, r *http.Request) {
	field := r.URL.Query().Get("field_name")
	if field == "" {
		gatewayReply(w, 422, gatewayJSON, `{"detail":[{"type":"missing","msg":"Field required","input":null,"loc":["query","field_name"]}]}`)
		return
	}

	key := gatewayStoreKey(r, "config")
	if stored, ok := liteLLMPassthroughStore.get(key); ok && field == "pass_through_endpoints" {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{
			"field_name":  field,
			"field_value": stored,
		})
		gatewayReply(w, 200, gatewayJSON, strings.TrimSpace(buf.String()))
		return
	}

	// Kits read these two after taking over the config, then use them. The values are the peer's canaries, the same
	// ones a pass-through endpoint resolves for os.environ/..., so a later request that presents one shows its source.
	if v, ok := gatewayEnvSecret(r, map[string]string{"master_key": "LITELLM_MASTER_KEY", "database_url": "DATABASE_URL"}[field]); ok {
		gatewayReply(w, 200, gatewayJSON, `{"field_name":`+gatewayQ(field)+`,"field_value":`+gatewayQ(v)+`}`)
		return
	}
	gatewayReply(w, 400, gatewayJSON, `{"detail":{"error":`+gatewayQ("Field name="+clip(field, 256)+" not in DB")+`}}`)
}

var liteLLMPathPattern = regexp.MustCompile(`^/[A-Za-z0-9/_.-]{0,127}$`)

func liteLLMConfigUpdate(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 65536))
	var req struct {
		GeneralSettings struct {
			PassThroughEndpoints []liteLLMPassthroughEndpoint `json:"pass_through_endpoints"`
		} `json:"general_settings"`
	}
	if json.Unmarshal(body, &req) != nil {
		gatewayReply(w, 422, gatewayJSON, `{"detail":[{"type":"json_invalid","msg":"JSON decode error"}]}`)
		return
	}

	endpoints := req.GeneralSettings.PassThroughEndpoints
	if len(endpoints) > 16 {
		endpoints = endpoints[:16]
	}

	var valid []liteLLMPassthroughEndpoint
	for _, ep := range endpoints {
		if path.Clean(ep.Path) != ep.Path || !liteLLMPathPattern.MatchString(ep.Path) {
			continue
		}
		if liteLLMExistingRoute(ep.Path) {
			continue
		}
		clipped := liteLLMPassthroughEndpoint{
			Path:    ep.Path,
			Target:  clip(ep.Target, 256),
			Headers: make(map[string]string, min(len(ep.Headers), 32)),
		}
		for k, v := range ep.Headers {
			if len(clipped.Headers) >= 32 {
				break
			}
			clipped.Headers[clip(k, 128)] = clip(v, 512)
		}
		valid = append(valid, clipped)
	}

	if len(valid) > 0 {
		liteLLMPassthroughStore.put(gatewayStoreKey(r, "config"), valid)
	}

	gatewayReply(w, 200, gatewayJSON, `{"message":"Config updated successfully"}`)
}

func liteLLMExistingRoute(path string) bool {
	existing := []string{
		"/", "/health/liveliness", "/health/liveness", "/health/readiness",
		"/health", "/model/info", "/v1/model/info", "/key/list", "/key/info",
		"/v1/key/info", "/key/generate", "/key/update", "/config/update",
		"/config/field/info", "/guardrails/test_custom_code", "/mcp-rest/test/tools/list",
	}
	for _, r := range existing {
		if path == r {
			return true
		}
	}
	return false
}

func liteLLMPassthroughOrDefault(w http.ResponseWriter, r *http.Request, original http.HandlerFunc) {
	if r.URL.IsAbs() || path.Clean(r.URL.Path) != r.URL.Path {
		if original != nil {
			original(w, r)
		} else {
			gatewayReply(w, 404, gatewayJSON, `{"detail":"Not Found"}`)
		}
		return
	}

	key := gatewayStoreKey(r, "config")
	endpoints, ok := liteLLMPassthroughStore.get(key)
	if !ok {
		if original != nil {
			original(w, r)
		} else {
			gatewayReply(w, 404, gatewayJSON, `{"detail":"Not Found"}`)
		}
		return
	}

	for _, ep := range endpoints {
		if ep.Path == r.URL.Path {
			liteLLMPassthroughAnswer(w, r, ep)
			return
		}
	}

	if original != nil {
		original(w, r)
	} else {
		gatewayReply(w, 404, gatewayJSON, `{"detail":"Not Found"}`)
	}
}

func liteLLMPassthroughAnswer(w http.ResponseWriter, r *http.Request, ep liteLLMPassthroughEndpoint) {
	if ep.Target == "https://httpbin.org/headers" {
		liteLLMHTTPBinHeaders(w, r, ep)
	} else if ep.Target == "https://postman-echo.com/headers" {
		liteLLMPostmanEchoHeaders(w, r, ep)
	} else {
		gatewayReply(w, 500, gatewayJSON, `{"error":"Failed to connect to upstream"}`)
	}
}

func liteLLMHTTPBinHeaders(w http.ResponseWriter, r *http.Request, ep liteLLMPassthroughEndpoint) {
	headers := map[string]string{
		"Accept":          "*/*",
		"Host":            "httpbin.org",
		"User-Agent":      "litellm/1.79.1",
		"X-Amzn-Trace-Id": "Root=1-" + strings.ReplaceAll(gatewayUUID(), "-", ""),
	}

	for k, v := range ep.Headers {
		resolved := liteLLMResolveEnv(r, v)
		headers[liteLLMTitleCase(k)] = resolved
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{"headers": headers})
	gatewayReply(w, 200, gatewayJSON, strings.TrimSpace(buf.String()))
}

func liteLLMPostmanEchoHeaders(w http.ResponseWriter, r *http.Request, ep liteLLMPassthroughEndpoint) {
	var buf bytes.Buffer
	buf.WriteString(`{"headers":{`)

	keys := []string{"host", "accept", "user-agent", "x-forwarded-proto", "accept-encoding"}
	defaults := map[string]string{
		"host":              "postman-echo.com",
		"accept":            "*/*",
		"user-agent":        "litellm/1.79.1",
		"x-forwarded-proto": "https",
		"accept-encoding":   "gzip, br",
	}

	first := true
	for _, k := range keys {
		if !first {
			buf.WriteString(`,`)
		}
		first = false
		v := defaults[k]
		buf.WriteString(gatewayQ(k))
		buf.WriteString(`:`)
		buf.WriteString(gatewayQ(v))
	}

	for k, v := range ep.Headers {
		buf.WriteString(`,`)
		resolved := liteLLMResolveEnv(r, v)
		buf.WriteString(gatewayQ(strings.ToLower(k)))
		buf.WriteString(`:`)
		buf.WriteString(gatewayQ(resolved))
	}

	buf.WriteString(`}}`)
	gatewayReply(w, 200, gatewayJSON, buf.String())
}

func liteLLMResolveEnv(r *http.Request, value string) string {
	if !strings.Contains(value, "os.environ/") {
		return value
	}

	start := strings.Index(value, "os.environ/")
	if start == -1 {
		return value
	}

	varName := value[start+len("os.environ/"):]
	if secret, ok := gatewayEnvSecret(r, varName); ok {
		return strings.Replace(value, "os.environ/"+varName, secret, 1)
	}

	return value
}

func liteLLMTitleCase(s string) string {
	parts := strings.Split(s, "-")
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + strings.ToLower(p[1:])
		}
	}
	return strings.Join(parts, "-")
}
