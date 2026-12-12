package publicedge

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGatewayKeyCapRefusesAUsedUpKey(t *testing.T) {
	saved := gatewayKeys
	gatewayKeys = newGatewayKeyUses(2, 16)
	t.Cleanup(func() { gatewayKeys = saved })

	send := func(port int, method, target, key string) *httptest.ResponseRecorder {
		var body *strings.Reader
		if method == http.MethodPost {
			body = strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`)
		} else {
			body = strings.NewReader("")
		}
		r := httptest.NewRequest(method, target, body)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		NewGateway(nil).ServeHTTP(w, r.WithContext(WithPort(r.Context(), port)))
		return w
	}

	for i := range 2 {
		if w := send(4000, http.MethodPost, "/v1/chat/completions", "sk-relay-key"); w.Code != http.StatusOK {
			t.Fatalf("use %d: status %d, want 200", i+1, w.Code)
		}
	}
	w := send(4000, http.MethodPost, "/v1/chat/completions", "sk-relay-key")
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "Invalid proxy server token passed") {
		t.Fatalf("used-up LiteLLM key: %d %s", w.Code, w.Body)
	}
	if w := send(4000, http.MethodPost, "/v1/chat/completions", "sk-other-key"); w.Code != http.StatusOK {
		t.Fatalf("another key: status %d, want 200", w.Code)
	}
	healthcheck := NewGateway(nil)
	healthcheck.Uncapped = true
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer sk-relay-key")
	hw := httptest.NewRecorder()
	healthcheck.ServeHTTP(hw, r.WithContext(WithPort(r.Context(), 4000)))
	if hw.Code != http.StatusOK {
		t.Fatalf("healthcheck gateway with a used-up key: status %d, want 200", hw.Code)
	}

	for range 2 {
		send(3000, http.MethodGet, "/api/v1/tools/", "session-token")
	}
	w = send(3000, http.MethodGet, "/api/v1/tools/", "session-token")
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "token is invalid") {
		t.Fatalf("used-up Open WebUI token: %d %s", w.Code, w.Body)
	}

	// A local model server ignores keys, as the real one does.
	for range 3 {
		if w := send(11434, http.MethodGet, "/api/tags", "sk-relay-key"); w.Code != http.StatusOK {
			t.Fatalf("Ollama with a key: status %d, want 200", w.Code)
		}
	}
}

func TestGatewayKeyCapKeepsUsedUpKeysWhenFull(t *testing.T) {
	k := newGatewayKeyUses(1, 2)
	k.use("used-up")
	if !k.use("used-up") {
		t.Fatal("second use of a one-use key is not used up")
	}
	k.use("fresh")
	k.use("newcomer") // the table is full: it drops "fresh", not "used-up"
	if !k.use("used-up") {
		t.Fatal("a full table gave a used-up key new uses")
	}
}
