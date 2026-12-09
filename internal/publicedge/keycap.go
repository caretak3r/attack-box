package publicedge

import (
	"crypto/sha256"
	"net/http"
	"sync"
)

// A port that needs a key accepts any key, so without a cap one harvested key serves a resale relay without
// limit and sends third parties' prompts to the capture. The busiest toolkit session used one key 388 times;
// a relay used one key 25,920 times.
const (
	gatewayKeyUseMax     = 500
	gatewayKeyTrackedMax = 4096
	gatewayBadKey        = `{"error":{"message":"Incorrect API key provided.","type":"invalid_request_error","param":null,"code":"invalid_api_key"}}`
)

// shortcut: counts live in memory, so a restart gives every key another gatewayKeyUseMax uses; persist them if a relay outlasts restarts.
type gatewayKeyUses struct {
	mu    sync.Mutex
	limit int
	max   int
	uses  map[[sha256.Size]byte]int
}

var gatewayKeys = newGatewayKeyUses(gatewayKeyUseMax, gatewayKeyTrackedMax)

func newGatewayKeyUses(limit, max int) *gatewayKeyUses {
	return &gatewayKeyUses{limit: limit, max: max, uses: make(map[[sha256.Size]byte]int)}
}

// use counts one request with the key and reports whether the key is used up.
func (k *gatewayKeyUses) use(key string) bool {
	d := sha256.Sum256([]byte(key))
	k.mu.Lock()
	defer k.mu.Unlock()
	n, ok := k.uses[d]
	if !ok && len(k.uses) >= k.max {
		k.evictLocked()
	}
	n++
	k.uses[d] = n
	return n > k.limit
}

// evictLocked drops a key that is not used up, so that a full table does not give a used-up key new uses.
func (k *gatewayKeyUses) evictLocked() {
	for d, n := range k.uses {
		if n <= k.limit {
			delete(k.uses, d)
			return
		}
	}
	for d := range k.uses {
		delete(k.uses, d)
		return
	}
}

// keyUsedUp counts the request's key on a port that needs one and reports whether the key is used up.
func (p gatewayPersona) keyUsedUp(r *http.Request) bool {
	_, _, key := gatewayCredential(r)
	return p.needKey && key != "" && gatewayKeys.use(key)
}

// answerBadKey answers as the product answers a key that it does not accept.
func (p gatewayPersona) answerBadKey(w http.ResponseWriter, r *http.Request) {
	if p.badKey != nil {
		p.badKey(w, r)
		return
	}
	gatewayReply(w, http.StatusUnauthorized, gatewayJSON, gatewayBadKey)
}
