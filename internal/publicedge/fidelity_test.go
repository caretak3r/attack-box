package publicedge

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestLlamaCppProps(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/props", nil)
	w := httptest.NewRecorder()
	NewGateway(nil).ServeHTTP(w, r.WithContext(WithPort(r.Context(), 8080)))
	if w.Code != 200 {
		t.Errorf("GET /props: got %d", w.Code)
	}
	body := w.Body.String()
	for _, marker := range []string{
		`"build_info":"b12855-9a278b02b"`,
		`"model_path":"/models/` + gatewayModel + `/model.gguf"`,
		`"model_alias":"` + gatewayModel + `"`,
		`"endpoint_metrics":false`,
		`"default_generation_settings":{"params":`,
		`"n_ctx":2048}`,
	} {
		if !strings.Contains(body, marker) {
			t.Errorf("GET /props: missing %q in %s", marker, body)
		}
	}
}

func TestLlamaCppModels(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	w := httptest.NewRecorder()
	NewGateway(nil).ServeHTTP(w, r.WithContext(WithPort(r.Context(), 8080)))
	if w.Code != 200 {
		t.Errorf("GET /v1/models: got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"id":"`+gatewayModel+`"`) {
		t.Errorf("GET /v1/models: missing model id: %s", w.Body)
	}
	if !strings.Contains(w.Body.String(), `"owned_by":"llamacpp"`) {
		t.Errorf("GET /v1/models: missing owned_by: %s", w.Body)
	}
}

func TestLlamaCppOptions(t *testing.T) {
	for _, target := range []string{"/", "/v1/chat/completions"} {
		r := httptest.NewRequest(http.MethodOptions, target, nil)
		w := httptest.NewRecorder()
		NewGateway(nil).ServeHTTP(w, r.WithContext(WithPort(r.Context(), 8080)))
		if w.Code != 200 {
			t.Errorf("OPTIONS %s: got %d", target, w.Code)
		}
		if w.Header().Get("Access-Control-Allow-Methods") != "GET, POST, DELETE, OPTIONS" {
			t.Errorf("OPTIONS %s: wrong CORS methods: %s", target, w.Header().Get("Access-Control-Allow-Methods"))
		}
	}
}

func TestLlamaCppAnyModel(t *testing.T) {
	spans := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans))
	defer tp.Shutdown(t.Context())
	modelPattern := collectorPattern(t, "gen_ai.request.model")
	for _, model := range []string{"gpt-4o", "claude-3-5-sonnet", "unknown-model-123"} {
		r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"`+model+`","messages":[{"role":"user","content":"hi"}]}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		NewGateway(tp.Tracer("test")).ServeHTTP(w, r.WithContext(WithPort(r.Context(), 8080)))
		if w.Code != 200 {
			t.Errorf("POST /v1/chat/completions model=%s: got %d %s", model, w.Code, w.Body)
		}
		if !strings.Contains(w.Body.String(), `"model":"`+gatewayModel+`"`) {
			t.Errorf("POST /v1/chat/completions model=%s: wrong model in response: %s", model, w.Body)
		}
		for _, a := range spans.Ended()[len(spans.Ended())-1].Attributes() {
			if a.Key == "gen_ai.request.model" && !modelPattern.MatchString(a.Value.AsString()) {
				t.Errorf("model=%s: span model %q not in collector allowlist", model, a.Value.AsString())
			}
		}
	}
}

func TestVLLMMetrics(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	w := httptest.NewRecorder()
	NewGateway(nil).ServeHTTP(w, r.WithContext(WithPort(r.Context(), 8000)))
	if w.Code != 200 {
		t.Errorf("GET /metrics: got %d", w.Code)
	}
	ct := w.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/plain") || !strings.Contains(ct, "version=0.0.4") {
		t.Errorf("GET /metrics: wrong Content-Type: %s", ct)
	}
	body := w.Body.String()
	for _, line := range []string{
		`# HELP vllm:request_success_total Count of successfully processed requests.`,
		`# TYPE vllm:request_success_total counter`,
		`vllm:request_success_total{engine="0",finished_reason="stop",model_name="vllm"}`,
		`# HELP vllm:time_to_first_token_seconds Histogram of time to first token in seconds.`,
		`vllm:time_to_first_token_seconds_bucket{engine="0",model_name="vllm",le="0.001"}`,
		`# HELP vllm:prompt_tokens_total Number of prefill tokens processed.`,
		`vllm:prompt_tokens_total{engine="0",model_name="vllm"}`,
		`# HELP vllm:num_requests_running Number of requests currently being processed.`,
		`vllm:num_requests_running{engine="0",model_name="vllm"}`,
	} {
		if !strings.Contains(body, line) {
			t.Errorf("GET /metrics: missing line %q", line)
		}
	}
	if !regexp.MustCompile(`vllm:time_to_first_token_seconds_bucket.*le="0\.001"`).MatchString(body) {
		t.Error("GET /metrics: missing 0.001 bucket")
	}
}

func TestOpenWebUISPA(t *testing.T) {
	for _, tc := range []struct {
		method string
		path   string
		code   int
		marker string
	}{
		{"GET", "/unknown", 200, "<!doctype html>"},
		{"HEAD", "/unknown", 200, ""},
		{"GET", "//nope", 200, "<!doctype html>"},
		{"GET", "/a/../nope", 200, "<!doctype html>"},
		{"GET", "/missing.js", 404, `{"detail":"Not Found"}`},
		{"POST", "/unknown", 405, `{"detail":"Method Not Allowed"}`},
		{"PUT", "/unknown", 405, `{"detail":"Method Not Allowed"}`},
		{"GET", "/openai/unknown", 401, `{"detail":"Not authenticated"}`},
		{"POST", "/openai/unknown", 401, `{"detail":"Not authenticated"}`},
		{"GET", "/static/unknown.png", 404, `{"detail":"Not Found"}`},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		if !strings.Contains(tc.marker, "Not authenticated") {
			r.Header.Set("Authorization", "Bearer test")
		}
		w := httptest.NewRecorder()
		NewGateway(nil).ServeHTTP(w, r.WithContext(WithPort(r.Context(), 3000)))
		if w.Code != tc.code {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, w.Code, tc.code)
		}
		if tc.marker != "" && !strings.Contains(w.Body.String(), tc.marker) {
			t.Errorf("%s %s: missing marker %q in %s", tc.method, tc.path, tc.marker, w.Body)
		}
	}
}

func TestOpenWebUIOpenaiWithCredential(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/openai/unknown", nil)
	r.Header.Set("Authorization", "Bearer test")
	w := httptest.NewRecorder()
	NewGateway(nil).ServeHTTP(w, r.WithContext(WithPort(r.Context(), 3000)))
	if w.Code != 404 || w.Body.String() != `{"detail":"Not Found"}` {
		t.Errorf("GET /openai/unknown with credential: got %d %s", w.Code, w.Body)
	}
}

func TestOpenWebUICredentialRoutes(t *testing.T) {
	for _, path := range []string{"/api/v1/configs/export", "/openai/config"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		NewGateway(nil).ServeHTTP(w, r.WithContext(WithPort(r.Context(), 3000)))
		if w.Code != 401 {
			t.Errorf("GET %s without credential: got %d, want 401", path, w.Code)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auths/signin", strings.NewReader(`{"email":"a@b.c","password":"x"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	NewGateway(nil).ServeHTTP(w, r.WithContext(WithPort(r.Context(), 3000)))
	if w.Code != 400 {
		t.Errorf("POST /api/v1/auths/signin: got %d, want 400", w.Code)
	}
}

func TestOpenWebUIConnectBadRequest(t *testing.T) {
	r := httptest.NewRequest("CONNECT", "/", nil)
	w := httptest.NewRecorder()
	NewGateway(nil).ServeHTTP(w, r.WithContext(WithPort(r.Context(), 3000)))
	if w.Code != 400 {
		t.Errorf("CONNECT: got %d, want 400", w.Code)
	}
}
