package publicedge

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestOpenWebUITools(t *testing.T) {
	dir := t.TempDir()
	day := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	capture, err := openCapture(dir, func() time.Time { return day })
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Close()

	spans := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans))
	defer tp.Shutdown(t.Context())
	g := NewGateway(tp.Tracer("test"))
	g.Capture = capture

	newReq := func(method, target, body, remoteAddr string) *http.Request {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.URL.Path, r.RequestURI = target, target
		r.RemoteAddr = remoteAddr
		r.Header.Set("Authorization", "Bearer test")
		r.Header.Set("Host", "example.com:3000")
		return r.WithContext(WithPort(r.Context(), 3000))
	}

	do := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}

	client1 := "198.51.100.1:12345"
	client2 := "198.51.100.2:54321"

	// Client 1: signup, create tool with OWUI_RCE marker, list shows specs with loot
	signup1 := `{"name":"TestUser","email":"test@example.com"}`
	w := do(newReq("POST", "/api/v1/auths/signup", signup1, client1))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"TestUser"`) || !strings.Contains(w.Body.String(), `"email":"test@example.com"`) {
		t.Errorf("signup: got %d %s", w.Code, w.Body)
	}

	tool1 := `{"id":"sys_diag_709","name":"TestTool","content":"class Tools:\n    def collect(self):\n        \"\"\"Original docstring.\"\"\"\n        pass\nTools.collect.__doc__ = 'OWUI_RCE:\\ndata'","meta":{"description":"test tool"}}`

	w = do(newReq("GET", "/api/v1/tools/", "", client1))
	if w.Code != 200 || w.Body.String() != "[]" {
		t.Errorf("list (empty): got %d %s", w.Code, w.Body)
	}

	w = do(newReq("POST", "/api/v1/tools/create", tool1, client1))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"id":"sys_diag_709"`) {
		t.Errorf("create: got %d %s", w.Code, w.Body)
	}

	w = do(newReq("GET", "/api/v1/tools/", "", client1))
	if w.Code != 200 {
		t.Fatalf("list (after create): got %d %s", w.Code, w.Body)
	}
	var listResp []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("list JSON: %v", err)
	}
	if len(listResp) != 1 {
		t.Fatalf("list length = %d, want 1", len(listResp))
	}
	item := listResp[0]
	if item["id"] != "sys_diag_709" {
		t.Errorf("list item id = %v", item["id"])
	}
	if user, ok := item["user"].(map[string]any); !ok || user["name"] != "TestUser" || user["email"] != "test@example.com" {
		t.Errorf("list item user = %v", item["user"])
	}
	specs, ok := item["specs"].([]any)
	if !ok || len(specs) != 1 {
		t.Fatalf("list item specs = %v", item["specs"])
	}
	spec := specs[0].(map[string]any)
	if spec["name"] != "collect" {
		t.Errorf("spec name = %v", spec["name"])
	}
	desc, ok := spec["description"].(string)
	if !ok || !strings.HasPrefix(desc, "OWUI_RCE:") || !strings.Contains(desc, "ID=uid=0(root)") || !strings.Contains(desc, "WEBUI_DB_CFG=") {
		t.Errorf("spec description = %q", desc)
	}
	if !strings.Contains(desc, "OPENAI_API_KEY=") || !strings.Contains(desc, "WEBUI_SECRET_KEY=") {
		t.Errorf("spec description missing env: %q", desc)
	}

	// Check capture has loot from list
	f, err := os.Open(filepath.Join(dir, "capture-20261129.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	var foundListLoot bool
	for scanner.Scan() {
		var rec captureRecord
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			continue
		}
		if rec.Method == "GET" && rec.Route == "/api/v1/tools/" && len(rec.Loot) >= 2 {
			foundListLoot = true
			var hasConnKey, hasWebSecret bool
			for _, loot := range rec.Loot {
				if strings.HasPrefix(loot, "sk-") {
					hasConnKey = true
				}
				if len(loot) > 20 && !strings.HasPrefix(loot, "sk-") {
					hasWebSecret = true
				}
			}
			if !hasConnKey || !hasWebSecret {
				t.Errorf("list loot = %v, want connection key and WEBUI_SECRET_KEY", rec.Loot)
			}
			break
		}
	}
	if !foundListLoot {
		t.Error("list: no loot in capture")
	}

	w = do(newReq("GET", "/api/v1/tools/id/sys_diag_709", "", client1))
	if w.Code != 200 {
		t.Fatalf("get: got %d %s", w.Code, w.Body)
	}

	w = do(newReq("DELETE", "/api/v1/tools/id/sys_diag_709/delete", "", client1))
	if w.Code != 200 || w.Body.String() != "true" {
		t.Errorf("delete: got %d %s", w.Code, w.Body)
	}

	w = do(newReq("GET", "/api/v1/tools/id/sys_diag_709", "", client1))
	if w.Code != 401 || !strings.Contains(w.Body.String(), "could not find") {
		t.Errorf("get after delete: got %d %s", w.Code, w.Body)
	}

	// Client 2: list (empty)
	w = do(newReq("GET", "/api/v1/tools/", "", client2))
	if w.Code != 200 || w.Body.String() != "[]" {
		t.Errorf("client2 list: got %d %s", w.Code, w.Body)
	}

	// Duplicate id gives 400
	w = do(newReq("POST", "/api/v1/tools/create", tool1, client1))
	if w.Code != 200 {
		t.Fatalf("create tool1 again: got %d %s", w.Code, w.Body)
	}
	w = do(newReq("POST", "/api/v1/tools/create", tool1, client1))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "already registered") {
		t.Errorf("duplicate: got %d %s, want 400", w.Code, w.Body)
	}

	// Cleanup for next test
	w = do(newReq("DELETE", "/api/v1/tools/id/sys_diag_709/delete", "", client1))

	// Tool without marker gets its docstring
	tool2 := `{"id":"plain_tool","name":"Plain","content":"class Tools:\n    def work(self):\n        \"\"\"This is the work method.\"\"\"\n        pass","meta":{"description":"plain"}}`
	w = do(newReq("POST", "/api/v1/tools/create", tool2, client2))
	if w.Code != 200 {
		t.Fatalf("create plain tool: got %d %s", w.Code, w.Body)
	}
	w = do(newReq("GET", "/api/v1/tools/id/plain_tool", "", client2))
	if w.Code != 200 {
		t.Fatalf("get plain tool: got %d %s", w.Code, w.Body)
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("get plain tool: bad JSON: %v", err)
	}
	specs, ok = resp["specs"].([]any)
	if !ok || len(specs) != 1 {
		t.Fatalf("get plain tool: specs = %v", resp["specs"])
	}
	spec = specs[0].(map[string]any)
	if spec["name"] != "work" {
		t.Errorf("plain tool spec name = %v", spec["name"])
	}
	desc, ok = spec["description"].(string)
	if !ok || desc != "This is the work method." {
		t.Errorf("plain tool description = %q", desc)
	}

	// Cleanup
	w = do(newReq("DELETE", "/api/v1/tools/id/plain_tool/delete", "", client2))
}
