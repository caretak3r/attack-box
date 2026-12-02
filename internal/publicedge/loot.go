package publicedge

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// gatewayLootKey keys the fake secrets that one answer hands out. The capture keeps them with the request,
// so a later request that presents one links back to the peer that received it.
type gatewayLootKey struct{}

const gatewayLootMax = 32 // values kept for one answer

// issueLoot records fake secrets that this answer hands out.
func issueLoot(r *http.Request, values ...string) {
	l, ok := r.Context().Value(gatewayLootKey{}).(*[]string)
	if !ok {
		return
	}
	for _, v := range values {
		if v != "" && len(*l) < gatewayLootMax {
			v = clip(v, 512)
			*l = append(*l, v)
			gatewayObserveLoot(r, v)
		}
	}
}

const (
	gatewayAlnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	gatewayHex   = "0123456789abcdef"
	gatewayB64   = gatewayAlnum + "-_"
)

// gatewayFake returns n characters of alphabet that stay fixed for one peer and one kind until the process stops.
func gatewayFake(r *http.Request, kind, alphabet string, n int) string {
	out := make([]byte, n)
	var block [32]byte
	for i := range out {
		if i%len(block) == 0 {
			block = gatewayPeerSecret(r, kind+"#"+strconv.Itoa(i/len(block)))
		}
		out[i] = alphabet[int(block[i%len(block)])%len(alphabet)]
	}
	return string(out)
}

// gatewayEnvSecret returns the fake value of a secret environment variable of the servers behind the gateway, and
// records it as loot of this answer. The value is fixed for one peer and is not valid anywhere.
func gatewayEnvSecret(r *http.Request, name string) (string, bool) {
	var v string
	switch name {
	case "OPENAI_API_KEY": // the form of the env-file answer, so both answers show the same key
		sum := gatewayPeerSecret(r, "")
		s := strings.NewReplacer("-", "A", "_", "B").Replace(base64.RawURLEncoding.EncodeToString(sum[:]))
		v = "sk-" + s[:20] + "T3BlbkFJ" + s[20:40]
	case "ANTHROPIC_API_KEY":
		v = "sk-ant-api03-" + gatewayFake(r, name, gatewayB64, 93) + "AA"
	case "OPENROUTER_API_KEY":
		v = "sk-or-v1-" + gatewayFake(r, name, gatewayHex, 64)
	case "GEMINI_API_KEY", "GOOGLE_API_KEY":
		v = "AIza" + gatewayFake(r, name, gatewayB64, 35)
	case "GROQ_API_KEY":
		v = "gsk_" + gatewayFake(r, name, gatewayAlnum, 52)
	case "XAI_API_KEY":
		v = "xai-" + gatewayFake(r, name, gatewayAlnum, 80)
	case "MISTRAL_API_KEY":
		v = gatewayFake(r, name, gatewayAlnum, 32)
	case "DEEPSEEK_API_KEY", "DASHSCOPE_API_KEY":
		v = "sk-" + gatewayFake(r, name, gatewayHex, 32)
	case "SILICONFLOW_API_KEY":
		v = "sk-" + gatewayFake(r, name, gatewayAlnum[26:], 48)
	case "LITELLM_MASTER_KEY", "LITELLM_SALT_KEY":
		v = "sk-" + gatewayFake(r, name, gatewayAlnum, 32)
	case "DATABASE_URL":
		v = "postgresql://llmproxy:" + gatewayFake(r, name, gatewayAlnum, 24) + "@db:5432/litellm"
	case "WEBUI_SECRET_KEY":
		v = gatewayFake(r, name, gatewayAlnum, 32)
	default:
		return "", false
	}
	issueLoot(r, v)
	return v, true
}

// gatewayStore keeps a little state for each client, so that a later request of the same client sees what it stored.
// It holds at most max entries, forgets an entry after ttl, and loses everything when the process stops.
type gatewayStore[V any] struct {
	mu      sync.Mutex
	max     int
	ttl     time.Duration
	now     func() time.Time
	entries map[string]gatewayStoreEntry[V]
}

type gatewayStoreEntry[V any] struct {
	value V
	at    time.Time
}

func newGatewayStore[V any](max int, ttl time.Duration) *gatewayStore[V] {
	return &gatewayStore[V]{max: max, ttl: ttl, now: time.Now, entries: map[string]gatewayStoreEntry[V]{}}
}

// gatewayStoreKey scopes a name to the client that sent r.
func gatewayStoreKey(r *http.Request, name string) string {
	return ClientAddress(r.RemoteAddr) + "\x00" + name
}

// put stores value under key; when the store is full, the oldest entry goes.
func (s *gatewayStore[V]) put(key string, value V) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.expire(now)
	if _, ok := s.entries[key]; !ok && len(s.entries) >= s.max {
		oldest := ""
		for k, e := range s.entries {
			if oldest == "" || e.at.Before(s.entries[oldest].at) {
				oldest = k
			}
		}
		delete(s.entries, oldest)
	}
	s.entries[key] = gatewayStoreEntry[V]{value: value, at: now}
}

func (s *gatewayStore[V]) get(key string) (V, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(s.now())
	e, ok := s.entries[key]
	return e.value, ok
}

// remove deletes key and reports whether it was present.
func (s *gatewayStore[V]) remove(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(s.now())
	_, ok := s.entries[key]
	delete(s.entries, key)
	return ok
}

// list returns the values whose keys start with prefix, newest first.
func (s *gatewayStore[V]) list(prefix string) []V {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(s.now())
	var found []gatewayStoreEntry[V]
	for k, e := range s.entries {
		if strings.HasPrefix(k, prefix) {
			found = append(found, e)
		}
	}
	for i := 1; i < len(found); i++ { // insertion sort: at most max entries
		for j := i; j > 0 && found[j].at.After(found[j-1].at); j-- {
			found[j], found[j-1] = found[j-1], found[j]
		}
	}
	out := make([]V, len(found))
	for i, e := range found {
		out[i] = e.value
	}
	return out
}

func (s *gatewayStore[V]) expire(now time.Time) {
	for k, e := range s.entries {
		if now.Sub(e.at) > s.ttl {
			delete(s.entries, k)
		}
	}
}
