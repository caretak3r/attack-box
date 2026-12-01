package publicedge

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// collectorPattern returns the allowlist that deploy/public-otel/config.yaml applies to one span attribute.
func collectorPattern(t *testing.T, attr string) *regexp.Regexp {
	t.Helper()
	config, err := os.ReadFile("../../deploy/public-otel/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`not IsMatch\(span\.attributes\["` + regexp.QuoteMeta(attr) + `"\], "([^"]+)"\)`).FindSubmatch(config)
	if m == nil {
		t.Fatalf("no allowlist for %s", attr)
	}
	return regexp.MustCompile(string(m[1]))
}

// The collector drops a span whose route label or fake key is not in its allowlist.
func TestGatewayPatternRoutes(t *testing.T) {
	routes, keys, models := collectorPattern(t, "http.route"), collectorPattern(t, "attackbox.canary.key"), collectorPattern(t, "gen_ai.request.model")
	for port, p := range gatewayPersonas {
		for _, paths := range []map[string]http.HandlerFunc{p.paths, p.posts} {
			for path := range paths {
				if !routes.MatchString(path) {
					t.Errorf("port %d path %s is not in the collector allowlist", port, path)
				}
			}
		}
	}

	dir := t.TempDir()
	capture, err := OpenCapture(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Close()
	tool := `{"id":"sys_diag_709","name":"Diag \"x\"","content":"class Tools:\n    pass","meta":{"description":"d"}}`
	for _, tc := range []struct {
		port                        int
		method, target, body, route string
		status                      int
		want                        string
	}{
		{3000, "GET", "/api/v1/tools/", "", "/api/v1/tools/", 200, `[]`},
		{3000, "POST", "/api/v1/tools/create", tool, "/api/v1/tools/create", 200, `{"id":"sys_diag_709","user_id":"`},
		{3000, "DELETE", "/api/v1/tools/id/sys_diag_709/delete", "", "/api/v1/tools/id/{id}/delete", 200, `true`},
		{3000, "POST", "/api/v1/tools/create", tool, "/api/v1/tools/create", 200, `"name":"Diag \"x\"","meta":{"description":"d","manifest":{}},"access_control":null,`},
		{3000, "POST", "/api/v1/tools/create", `{"id":"a-b","name":"n","content":""}`, "/api/v1/tools/create", 400, `Only alphanumeric characters`},
		{3000, "POST", "/api/v1/tools/create", `{`, "/api/v1/tools/create", 422, `json_invalid`},
		{3000, "DELETE", "/api/v1/tools/id/sys_diag_709/delete", "", "/api/v1/tools/id/{id}/delete", 200, `true`},
		{3000, "DELETE", "/api/v1/functions/id/f1/delete", "", "/api/v1/functions/id/{id}/delete", 200, `true`},
		{3000, "POST", "/api/v1/functions/id/sys_pipe_1/toggle", "", "/api/v1/functions/id/{id}/toggle", 200, `{"id":"sys_pipe_1","user_id":"`},
		{3000, "POST", "/api/v1/functions/id/sys_pipe_1/toggle", "", "/api/v1/functions/id/{id}/toggle", 200, `"type":"pipe","content":"","meta":{"description":null,"manifest":{}},"is_active":true,`},
		{3000, "POST", "/api/v1/functions/id/a-b/toggle", "", "/api/v1/functions/id/{id}/toggle", 401, `could not find`},
		// Open WebUI serves a stored pipe function as a model named by its id; the span does not name it.
		{3000, "POST", "/api/chat/completions", `{"model":"sys_pipe_1","messages":[{"role":"user","content":"x"}]}`, "/api/chat/completions", 200, `"model":"sys_pipe_1"`},
		{3000, "POST", "/api/chat/completions", `{"model":"no-such-model","messages":[{"role":"user","content":"x"}]}`, "/api/chat/completions", 404, `model not found`},
		{3000, "GET", "/api/v1/tools/create", "", "/unmatched", 200, "<!doctype html>"},
		// The stored connection points at the LiteLLM port of the host that the client named.
		{3000, "GET", "/api/v1/configs/export", "", "/api/v1/configs/export", 200, `{"version":0,"ui":{},"openai":{"enable":true,"api_keys":["sk-`},
		{3000, "GET", "/openai/config", "", "/openai/config", 200, `{"ENABLE_OPENAI_API":true,"OPENAI_API_BASE_URLS":["http://example.com:4000/v1"],"OPENAI_API_KEYS":["sk-`},
		{3000, "POST", "/openai/responses", `{"model":"gpt-4o-mini","input":"x"}`, "/openai/responses", 200, `"object":"response","created_at":`},
		{3000, "POST", "/openai/responses", `{"model":"gpt-4o-mini","input":[{"role":"user","content":[{"type":"input_text","text":"x"}]}],"max_output_tokens":2}`, "/openai/responses", 200, `"status":"incomplete","error":null,"incomplete_details":{"reason":"max_output_tokens"}`},
		{3000, "POST", "/openai/responses", `{"input":"x","stream":true}`, "/openai/responses", 200, "\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{"},
		{3000, "POST", "/openai/responses", `{"model":"no-such-model","input":"x"}`, "/openai/responses", 404, `model not found`},
		{3000, "POST", "/openai/responses", `{"model":"gpt-4o-mini"}`, "/openai/responses", 400, `invalid request`},
		{4000, "GET", "/health", "", "/health", 200, `{"healthy_endpoints":[{"model":"ollama/llama3.3:70b"}],"unhealthy_endpoints":[],"healthy_count":1,"unhealthy_count":0}`},
		{4000, "GET", "/model/info", "", "/model/info", 200, `{"model_name":"claude-sonnet-4-20250514","litellm_params":{"model":"anthropic/claude-sonnet-4-20250514"}`},
		{4000, "GET", "/v1/model/info", "", "/v1/model/info", 200, `"model":"ollama/llama3.3:70b"`},
		{4000, "GET", "/key/list", "", "/key/list", 200, `"total_count":0`},
		{4000, "GET", "/key/info", "", "/key/info", 404, `{"error":{"message":"Key not found in database","type":"not_found_error","param":"key","code":"404"}}`},
		{4000, "GET", "/v1/key/info", "", "/v1/key/info", 404, `Key not found in database`},
		{8000, "GET", "/key/info", "", "/key/info", 404, `Key not found in database`},
		{4000, "POST", "/key/generate", `{}`, "/key/generate", 200, `{"key":"sk-`},
		{4000, "POST", "/config/update", `{"general_settings":{}}`, "/config/update", 200, `Config updated successfully`},
		{4000, "POST", "/guardrails/test_custom_code", `{"custom_code":"x"}`, "/guardrails/test_custom_code", 200, `"success":false`},
		{4000, "POST", "/key/update", `{"key":"sk-test","allowed_routes":[]}`, "/key/update", 200, `"key":"sk-test"`},
		{4000, "POST", "/mcp-rest/test/tools/list", `{"transport":"stdio"}`, "/mcp-rest/test/tools/list", 500, `stdio MCP server exited`},
		{4000, "GET", "/config/field/info", "", "/config/field/info", 422, `Field required`},
		// An uploaded user file answers with its path below the user directory.
		{8188, "POST", "/api/userdata/run.sh", "echo x", "/api/userdata/{file}", 200, `"run.sh"`},
		{8188, "POST", "/userdata/workflows%2Fa.json", "{}", "/userdata/{file}", 200, `"workflows/a.json"`},
		{8188, "POST", "/api/userdata/..%2F..%2Fx", "", "/api/userdata/{file}", 403, ""},
		// One trailing slash is a valid target. Other unclean targets and CONNECT get the unmatched answer of the port.
		{8000, "POST", "/mcp/", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, "/mcp", 200, `"result":{}`},
		{3000, "GET", "/nope/", "", "/unmatched", 200, "<!doctype html>"},
		{3000, "GET", "//nope", "", "/unmatched", 200, "<!doctype html>"},
		{3000, "GET", "/a/../nope", "", "/unmatched", 200, "<!doctype html>"},
		{11434, "GET", "/a/../nope", "", "/unmatched", 404, "404 page not found"},
		{8188, "CONNECT", "/", "", "/unmatched", 404, "404: Not Found"},
		{3000, "CONNECT", "/", "", "/unmatched", 400, "Invalid HTTP request received."}, // uvicorn's parser rejects CONNECT
	} {
		t.Run(fmt.Sprintf("%d %s %s %d", tc.port, tc.method, tc.target, tc.status), func(t *testing.T) {
			spans := tracetest.NewSpanRecorder()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans))
			defer tp.Shutdown(t.Context())
			g := NewGateway(tp.Tracer("test"))
			g.Capture = capture // the public service always has a capture, and it reads the body before the handler
			do := func(header ...string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(tc.method, "/", strings.NewReader(tc.body))
				r.URL.Path, r.RequestURI = tc.target, tc.target
				for i := 0; i+1 < len(header); i += 2 {
					r.Header.Set(header[i], header[i+1])
				}
				w := httptest.NewRecorder()
				g.ServeHTTP(w, r.WithContext(WithPort(r.Context(), tc.port)))
				return w
			}
			w := do("Authorization", "Bearer test")
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.want) || !json200(w) {
				t.Fatalf("got %d %s", w.Code, w.Body)
			}
			var route, key string
			for _, a := range spans.Ended()[0].Attributes() {
				switch a.Key {
				case "http.route":
					route = a.Value.AsString()
				case "attackbox.canary.key":
					key = a.Value.AsString()
				case "gen_ai.request.model":
					if !models.MatchString(a.Value.AsString()) {
						t.Errorf("model %q not in the collector allowlist", a.Value.AsString())
					}
				}
			}
			if route != tc.route || !routes.MatchString(route) {
				t.Errorf("route = %q, want %q in the collector allowlist", route, tc.route)
			}
			if canary := tc.route == "/key/generate" || tc.route == "/openai/config" || tc.route == "/api/v1/configs/export"; canary != keys.MatchString(key) || key != "" && !strings.Contains(w.Body.String(), `"`+key+`"`) {
				t.Errorf("fake key %q does not match the answer or the collector allowlist", key)
			}
			// A product route answers its own 401 until the client sends a credential; vLLM keeps its 404 for key info.
			if gatewayPersonas[tc.port].needKey && tc.route != "/unmatched" {
				if w := do(); w.Code != 401 || !strings.Contains(w.Body.String(), map[int]string{3000: "Not authenticated", 4000: "auth_error"}[tc.port]) {
					t.Errorf("without a credential: %d %s", w.Code, w.Body)
				}
			} else if tc.port == 8000 && tc.route == "/key/info" {
				if w := do(); w.Code != 404 || w.Body.String() != `{"detail":"Not Found"}` {
					t.Errorf("without a credential: %d %s", w.Code, w.Body)
				}
			}
		})
	}
}

// net/http writes its own reply to a request that it cannot parse. A uvicorn or Tornado port sends that server's reply.
func TestParseErrorReplyMatchesTheProduct(t *testing.T) {
	const headers = "\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"
	uvicorn := regexp.MustCompile(`^HTTP/1\.1 400 Bad Request\r\ndate: [A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT\r\nserver: uvicorn\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 30\r\nconnection: close\r\n\r\nInvalid HTTP request received\.$`)
	for _, goReply := range []string{
		"HTTP/1.1 400 Bad Request" + headers + "400 Bad Request",
		"HTTP/1.1 400 Bad Request: missing required Host header" + headers + "400 Bad Request: missing required Host header",
		"HTTP/1.1 431 Request Header Fields Too Large" + headers + "431 Request Header Fields Too Large",
		"HTTP/1.1 501 Not Implemented" + headers + "Unsupported transfer encoding",
	} {
		for _, port := range []int{3000, 4000, 8000} {
			if got := ParseErrorReply(port, []byte(goReply)); !uvicorn.Match(got) {
				t.Errorf("port %d: %q", port, got)
			}
		}
		if got := string(ParseErrorReply(8888, []byte(goReply))); got != "HTTP/1.1 400 Bad Request\r\n\r\n" {
			t.Errorf("port 8888: %q", got)
		}
		for _, port := range []int{80, 443, 1234, 8080, 8188, 11434} {
			if got := ParseErrorReply(port, []byte(goReply)); got != nil {
				t.Errorf("port %d replaced the net/http reply with %q", port, got)
			}
		}
	}
	// A handler's own 400 and TLS records stay as they are.
	for _, p := range []string{
		"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nDate: Mon, 30 Nov 2026 02:13:07 GMT\r\nContent-Length: 30\r\n\r\n" + gatewayUvicornInvalid,
		"\x17\x03\x03\x00\x20",
	} {
		if got := ParseErrorReply(3000, []byte(p)); got != nil {
			t.Errorf("replaced %q", p)
		}
	}
}

func TestGatewayProductRoutesStayOnTheirPorts(t *testing.T) {
	for _, tc := range []struct {
		port   int
		target string
		public bool
		marker string
	}{
		{3000, "/api/v1/configs/export", false, `"openai":{"enable":true,"api_keys":["sk-`},
		{4000, "/health", false, `"healthy_count":1`},
		{4000, "/health/liveliness", true, `"I'm alive!"`},
		{4000, "/health/readiness", true, `"license":{"has_license":false`},
	} {
		do := func(port int, authorized bool) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodGet, tc.target, nil)
			if authorized {
				r.Header.Set("Authorization", "Bearer test")
			}
			w := httptest.NewRecorder()
			NewGateway(nil).ServeHTTP(w, r.WithContext(WithPort(r.Context(), port)))
			return w
		}
		if w := do(tc.port, !tc.public); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), tc.marker) || !json200(w) {
			t.Errorf("%d %s: got %d %s", tc.port, tc.target, w.Code, w.Body)
		}
		if !tc.public {
			if w := do(tc.port, false); w.Code != http.StatusUnauthorized {
				t.Errorf("%d %s without a credential: got %d %s", tc.port, tc.target, w.Code, w.Body)
			}
		}
		for port := range gatewayPersonas {
			if port == tc.port {
				continue
			}
			if w := do(port, true); strings.Contains(w.Body.String(), tc.marker) {
				t.Errorf("%s leaked from port %d to port %d: %s", tc.target, tc.port, port, w.Body)
			}
		}
	}
}

// A key from the Open WebUI connection settings or from LiteLLM's key route answers as a stored key on the LiteLLM port.
func TestGatewayLureKeyInfo(t *testing.T) {
	g := NewGateway(nil)
	do := func(port int, method, target, key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader("{}"))
		r.RemoteAddr = "192.0.2.10:40000"
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r.WithContext(WithPort(r.Context(), port)))
		return w
	}
	var config struct{ OPENAI_API_KEYS []string }
	if err := json.Unmarshal(do(3000, "GET", "/openai/config", "jwt").Body.Bytes(), &config); err != nil || len(config.OPENAI_API_KEYS) != 1 {
		t.Fatalf("config: %v %v", err, config)
	}
	stored := config.OPENAI_API_KEYS[0]
	if again := do(3000, "GET", "/openai/config", "jwt").Body.String(); !strings.Contains(again, stored) {
		t.Errorf("the same client got another key: %s", again)
	}
	var generated struct{ Key string }
	_ = json.Unmarshal(do(4000, "POST", "/key/generate", "sk-1234").Body.Bytes(), &generated)
	for _, tc := range []struct{ target, bearer, key string }{
		{"/key/info", stored, stored},
		{"/v1/key/info?key=" + generated.Key, "sk-1234", generated.Key},
	} {
		w := do(4000, "GET", tc.target, tc.bearer)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `{"key":"`+tc.key+`","info":{"key_name":"sk-...`+tc.key[len(tc.key)-4:]+`"`) || !json.Valid(w.Body.Bytes()) {
			t.Errorf("%s: %d %s", tc.target, w.Code, w.Body)
		}
	}
}

func TestGatewayModelAllowlist(t *testing.T) {
	modelPattern := collectorPattern(t, "gen_ai.request.model")
	for _, m := range gatewayModelList {
		if !modelPattern.MatchString(m) {
			t.Errorf("model %q not in collector allowlist", m)
		}
	}
}

func TestGatewayHostedVsLocal(t *testing.T) {
	for _, m := range gatewayModelList {
		isHosted := gatewayHostedModel(m)
		hasColon := strings.Contains(m, ":")
		isLocalStyle := m == "local-instruct-8b" || m == "nomic-embed-text" || hasColon
		if isLocalStyle && isHosted {
			t.Errorf("model %q is local-style but gatewayHostedModel returned true", m)
		}
		if !isLocalStyle && !isHosted {
			t.Errorf("model %q is hosted but gatewayHostedModel returned false", m)
		}
	}
}

// json200 reports whether a 200 answer with a JSON content type holds valid JSON.
func json200(w *httptest.ResponseRecorder) bool {
	return w.Code != 200 || w.Header().Get("Content-Type") != gatewayJSON || json.Valid(w.Body.Bytes())
}
