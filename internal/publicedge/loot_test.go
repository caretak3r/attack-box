package publicedge

import (
	"net/http/httptest"
	"regexp"
	"testing"
	"time"
)

func TestEnvSecretsAreFixedPerPeerAndLookReal(t *testing.T) {
	forms := map[string]string{
		"OPENAI_API_KEY":      `^sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}$`,
		"ANTHROPIC_API_KEY":   `^sk-ant-api03-[A-Za-z0-9_-]{93}AA$`,
		"OPENROUTER_API_KEY":  `^sk-or-v1-[0-9a-f]{64}$`,
		"GEMINI_API_KEY":      `^AIza[A-Za-z0-9_-]{35}$`,
		"GROQ_API_KEY":        `^gsk_[A-Za-z0-9]{52}$`,
		"XAI_API_KEY":         `^xai-[A-Za-z0-9]{80}$`,
		"SILICONFLOW_API_KEY": `^sk-[a-z0-9]{48}$`,
		"LITELLM_MASTER_KEY":  `^sk-[A-Za-z0-9]{32}$`,
		"DATABASE_URL":        `^postgresql://llmproxy:[A-Za-z0-9]{24}@db:5432/litellm$`,
	}
	a := httptest.NewRequest("GET", "/", nil)
	a.RemoteAddr = "203.0.113.9:4242"
	b := httptest.NewRequest("GET", "/", nil)
	b.RemoteAddr = "203.0.113.10:4242"
	for name, form := range forms {
		v1, ok := gatewayEnvSecret(a, name)
		v2, _ := gatewayEnvSecret(a, name)
		v3, _ := gatewayEnvSecret(b, name)
		if !ok || !regexp.MustCompile(form).MatchString(v1) {
			t.Errorf("%s = %q, want form %s", name, v1, form)
		}
		if v1 != v2 || v1 == v3 {
			t.Errorf("%s: same peer %q/%q, other peer %q", name, v1, v2, v3)
		}
	}
	gemini, _ := gatewayEnvSecret(a, "GEMINI_API_KEY")
	if google, _ := gatewayEnvSecret(a, "GOOGLE_API_KEY"); gemini == google {
		t.Error("two names share one value")
	}
	if _, ok := gatewayEnvSecret(a, "HOME"); ok {
		t.Error("a name without a secret got a value")
	}
}

func TestStoreIsBoundedAndForgets(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	s := newGatewayStore[int](2, time.Hour)
	s.now = func() time.Time { return now }
	s.put("a\x00x", 1)
	now = now.Add(time.Minute)
	s.put("a\x00y", 2)
	now = now.Add(time.Minute)
	s.put("b\x00x", 3) // full: the oldest entry goes
	if _, ok := s.get("a\x00x"); ok {
		t.Fatal("the oldest entry stayed in a full store")
	}
	if got := s.list("a\x00"); len(got) != 1 || got[0] != 2 {
		t.Fatalf("list = %v", got)
	}
	now = now.Add(2 * time.Hour)
	if _, ok := s.get("b\x00x"); ok {
		t.Fatal("an expired entry answered")
	}
	if s.remove("b\x00x") {
		t.Fatal("removed an expired entry")
	}
}
