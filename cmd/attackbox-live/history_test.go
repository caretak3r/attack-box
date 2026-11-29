package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeHistoryDay(t *testing.T, root, day string, records ...map[string]any) {
	t.Helper()
	dir := filepath.Join(root, historyCaptureDirectory)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var data strings.Builder
	for _, record := range records {
		line, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		data.Write(line)
		data.WriteByte('\n')
	}
	name := "capture-" + strings.ReplaceAll(day, "-", "") + ".jsonl"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(data.String()), 0600); err != nil {
		t.Fatal(err)
	}
}

func historyCapture(at, peer, route, agent string) map[string]any {
	return map[string]any{
		"time": at, "peer": peer, "port": 443, "method": "POST", "target": route,
		"route": route, "status": 200, "user_agent": agent,
	}
}

func syntheticHistoryHandler(root string, st *store) http.Handler {
	hosts := map[string]bool{"127.0.0.1:8765": true}
	return handler(st, hosts, []int{443}, &sourceStatus{}, root)
}

func requestHistory(h http.Handler, method, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://127.0.0.1:8765"+target, nil)
	req.Host = "127.0.0.1:8765"
	req.RemoteAddr = "127.0.0.1:54321"
	response := httptest.NewRecorder()
	h.ServeHTTP(response, req)
	return response
}

func TestHistoryDefaultsToNewestAndSelectsOlderThanSevenDays(t *testing.T) {
	root := t.TempDir()
	writeHistoryDay(t, root, "2026-11-10", historyCapture("2026-11-10T10:00:00Z", "198.51.100.10", "/older", "older-agent"))
	writeHistoryDay(t, root, "2026-11-29", historyCapture("2026-11-29T10:00:00Z", "198.51.100.29", "/newest", "newest-agent"))
	h := syntheticHistoryHandler(root, newStore(10))

	response := requestHistory(h, http.MethodGet, "/history")
	if response.Code != http.StatusOK {
		t.Fatalf("newest status = %d, body = %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if !strings.Contains(body, "2026-11-29 UTC") || !strings.Contains(body, "newest-agent") || strings.Contains(body, "older-agent") {
		t.Errorf("default history did not select only the newest day: %s", body)
	}
	if !strings.Contains(body, `value="2026-11-10"`) {
		t.Error("older date is not selectable")
	}

	response = requestHistory(h, http.MethodGet, "/history?day=2026-11-10")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "older-agent") {
		t.Errorf("older history selection failed: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestHistorySortsChronologicallyAndKeepsEqualTimestampLineOrder(t *testing.T) {
	root := t.TempDir()
	writeHistoryDay(t, root, "2026-11-29",
		historyCapture("2026-11-29T03:00:00Z", "198.51.100.1", "/line-one", "agent-one"),
		historyCapture("2026-11-29T01:00:00Z", "198.51.100.2", "/line-two", "agent-two"),
		historyCapture("2026-11-29T01:00:00Z", "198.51.100.3", "/line-three", "agent-three"),
	)
	response := requestHistory(syntheticHistoryHandler(root, newStore(10)), http.MethodGet, "/history?day=2026-11-29&who=all")
	body := response.Body.String()
	lineTwo, lineThree, lineOne := strings.Index(body, "record=2"), strings.Index(body, "record=3"), strings.Index(body, "record=1")
	if response.Code != http.StatusOK || lineTwo < 0 || lineThree < 0 || lineOne < 0 || !(lineTwo < lineThree && lineThree < lineOne) {
		t.Errorf("record order is not line 2, line 3, line 1: status=%d indexes=%d,%d,%d", response.Code, lineTwo, lineThree, lineOne)
	}
}

func TestHistoryStableSelectionAndExactFilters(t *testing.T) {
	root := t.TempDir()
	own := historyCapture("2026-11-29T01:00:00Z", "192.0.2.10", "/own", "own-agent")
	outside := historyCapture("2026-11-29T02:00:00Z", "198.51.100.20", "/v1/chat/completions", "outside-agent")
	outside["body"] = `{"messages":[{"role":"user","content":"hi"}]}`
	other := historyCapture("2026-11-29T03:00:00Z", "198.51.100.30", "/other", "other-agent")
	writeHistoryDay(t, root, "2026-11-29", own, outside, other)
	st := newStore(10)
	st.own["192.0.2.10"] = true
	h := syntheticHistoryHandler(root, st)

	response := requestHistory(h, http.MethodGet, "/history?day=2026-11-29")
	if strings.Contains(response.Body.String(), "own-agent") || !strings.Contains(response.Body.String(), "outside-agent") || !strings.Contains(response.Body.String(), "peer=198.51.100.20") {
		t.Errorf("default outside filter is wrong: %s", response.Body.String())
	}

	query := url.Values{
		"day": {"2026-11-29"}, "who": {"own"}, "prompt": {"no"},
		"peer": {"192.0.2.10"}, "route": {"/own"}, "agent": {"own-agent"},
	}
	response = requestHistory(h, http.MethodGet, "/history?"+query.Encode())
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "own-agent") || strings.Contains(response.Body.String(), "outside-agent") {
		t.Errorf("exact own filters failed: status=%d body=%s", response.Code, response.Body.String())
	}

	query = url.Values{
		"day": {"2026-11-29"}, "who": {"outside"}, "prompt": {"yes"},
		"peer": {"198.51.100.20"}, "route": {"/v1/chat/completions"}, "agent": {"outside-agent"},
		"record": {"2"},
	}
	response = requestHistory(h, http.MethodGet, "/history?"+query.Encode())
	body := response.Body.String()
	for _, want := range []string{"Audit record 2", "capture-20261129.jsonl:2", "198.51.100.20", "outside-agent", "2 characters", "Exact fixed benign wording.", ">hi<"} {
		if !strings.Contains(body, want) {
			t.Errorf("selected record missing %q", want)
		}
	}
}

func TestHistoryRejectsTraversalHostMethodRemotePeerAndPublicBind(t *testing.T) {
	root := t.TempDir()
	writeHistoryDay(t, root, "2026-11-29", historyCapture("2026-11-29T01:00:00Z", "198.51.100.1", "/", "agent"))
	h := syntheticHistoryHandler(root, newStore(10))

	if response := requestHistory(h, http.MethodGet, "/history?day=../../etc/passwd"); response.Code != http.StatusBadRequest {
		t.Errorf("traversal status = %d, want 400", response.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "http://evil.example/history", nil)
	req.Host = "evil.example"
	req.RemoteAddr = "127.0.0.1:54321"
	response := httptest.NewRecorder()
	h.ServeHTTP(response, req)
	if response.Code != http.StatusForbidden {
		t.Errorf("host status = %d, want 403", response.Code)
	}

	if response = requestHistory(h, http.MethodPost, "/history"); response.Code != http.StatusForbidden {
		t.Errorf("method status = %d, want 403", response.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/history", nil)
	req.Host = "127.0.0.1:8765"
	req.RemoteAddr = "198.51.100.1:54321"
	response = httptest.NewRecorder()
	h.ServeHTTP(response, req)
	if response.Code != http.StatusForbidden {
		t.Errorf("remote peer status = %d, want 403", response.Code)
	}
	if response = requestHistory(h, http.MethodGet, "/history.html"); response.Code != http.StatusNotFound {
		t.Errorf("raw template status = %d, want 404", response.Code)
	}

	for _, address := range []string{"127.0.0.1:8765", "[::1]:8765"} {
		if !isLoopbackHostPort(address) {
			t.Errorf("loopback address %q rejected", address)
		}
	}
	for _, address := range []string{"0.0.0.0:8765", "[::]:8765", "127.evil:8765", "127.0.0.1.evil:8765", "127.0.0.1"} {
		if isLoopbackHostPort(address) {
			t.Errorf("public or malformed address %q accepted", address)
		}
	}
}

func TestHistoryRendersHostileContentInertWithoutRawPayloadOrCredentials(t *testing.T) {
	root := t.TempDir()
	record := historyCapture("2026-11-29T01:00:00Z", "198.51.100.40", "/v1/chat/completions", `<script>alert(1)</script>`)
	record["target"] = "/v1/chat/completions?token=SECRET_QUERY"
	record["headers"] = [][2]string{{"Authorization", "Bearer SECRET_CREDENTIAL"}}
	record["body"] = `{"model":"SECRET_MODEL","tools":[{"name":"run_SECRET_TOOL"}],"messages":[{"role":"user","content":"SECRET_PAYLOAD <img src=x onerror=alert(1)>"}]}`
	writeHistoryDay(t, root, "2026-11-29", record)

	response := requestHistory(syntheticHistoryHandler(root, newStore(10)), http.MethodGet, "/history?day=2026-11-29&record=1")
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, body)
	}
	for _, forbidden := range []string{"SECRET_QUERY", "SECRET_CREDENTIAL", "SECRET_MODEL", "run_SECRET_TOOL", "SECRET_PAYLOAD", `<script>alert(1)</script>`, `<img src=x onerror=alert(1)>`} {
		if strings.Contains(body, forbidden) {
			t.Errorf("response leaked or activated %q", forbidden)
		}
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("recorded user-agent was not safely escaped")
	}
	if !strings.Contains(body, "Withheld: wording is not an exact fixed benign phrase.") {
		t.Error("unreviewed prompt wording was not marked withheld")
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("privacy headers missing: %v", response.Header())
	}
	if !strings.Contains(response.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("CSP is not restrictive: %q", response.Header().Get("Content-Security-Policy"))
	}
}

func TestHistoryPagesAtMostOneHundredRecords(t *testing.T) {
	root := t.TempDir()
	records := make([]map[string]any, 101)
	base := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	for i := range records {
		records[i] = historyCapture(base.Add(time.Duration(i)*time.Second).Format(time.RFC3339), fmt.Sprintf("198.51.100.%d", i%200+1), fmt.Sprintf("/record-%d", i+1), fmt.Sprintf("agent-%d", i+1))
	}
	writeHistoryDay(t, root, "2026-11-29", records...)
	h := syntheticHistoryHandler(root, newStore(10))

	first := requestHistory(h, http.MethodGet, "/history?day=2026-11-29&who=all")
	if count := strings.Count(first.Body.String(), "record="); count != historyPageSize {
		t.Errorf("first page has %d record links, want %d", count, historyPageSize)
	}
	if !strings.Contains(first.Body.String(), "Next page") {
		t.Error("first page has no next-page link")
	}
	second := requestHistory(h, http.MethodGet, "/history?day=2026-11-29&who=all&page=2")
	if count := strings.Count(second.Body.String(), "record="); count != 1 {
		t.Errorf("second page has %d record links, want 1", count)
	}
}
