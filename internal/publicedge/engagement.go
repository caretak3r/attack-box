package publicedge

import (
	"context"
	"crypto/sha256"
	"hash"
	"net/http"
	"sync"
	"time"
)

const (
	engagementMax                  = 1024
	engagementIdleTTL              = 2 * time.Hour
	engagementEventMax             = 32
	engagementTokenMax             = 8
	engagementIssuedTokenMax       = 4096
	engagementEventLootIssued      = "loot_issued"
	engagementEventCredentialUsed  = "credential_presented"
	engagementPrerequisitePending  = "prerequisite_not_finalized"
	engagementPrerequisitePartial  = "partial_local_write"
	engagementObservationStateFull = "state_limited"
)

type engagementObservation struct {
	ID              string `json:"id"`
	Event           string `json:"event"`
	IssuedRequestID string `json:"issued_request_id,omitempty"`
	Prerequisite    string `json:"prerequisite,omitempty"`
	State           string `json:"state,omitempty"`
	PeerChange      bool   `json:"peer_change,omitempty"`
}

type engagementEvent struct {
	observation engagementObservation
	at          time.Time
	requestID   string
	writeState  string
	responseSHA string
}

type engagementToken struct {
	engagementID string
	requestID    string
	touched      time.Time
}

type engagement struct {
	id       string
	peer     string
	touched  time.Time
	events   []engagementEvent
	tokens   map[[sha256.Size]byte]struct{}
	requests map[string]struct{}
}

type engagementStore struct {
	mu                     sync.Mutex
	now                    func() time.Time
	maxEngagements         int
	maxTokens              int
	maxEvents              int
	maxTokensPerEngagement int
	idleTTL                time.Duration
	engagements            map[string]*engagement
	tokens                 map[[sha256.Size]byte]engagementToken
	requests               map[string]string
	limited                uint64
}

var gatewayEngagements = newEngagementStore()

func newEngagementStore() *engagementStore {
	return &engagementStore{
		now:                    time.Now,
		maxEngagements:         engagementMax,
		maxTokens:              engagementIssuedTokenMax,
		maxEvents:              engagementEventMax,
		maxTokensPerEngagement: engagementTokenMax,
		idleTTL:                engagementIdleTTL,
		engagements:            make(map[string]*engagement),
		tokens:                 make(map[[sha256.Size]byte]engagementToken),
		requests:               make(map[string]string),
	}
}

// issue links every credential issued by one response to one engagement.
func (s *engagementStore) issue(peer, requestID, presented, value string) engagementObservation {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.expireLocked(now)
	digest := sha256.Sum256([]byte(value))
	e := s.engagementForIssueLocked(requestID, presented, digest)
	limited := false
	if e == nil {
		if s.maxEngagements == 0 {
			s.limited++
			return engagementObservation{Event: engagementEventLootIssued, State: engagementObservationStateFull}
		}
		if len(s.engagements) >= s.maxEngagements {
			s.evictOldestEngagementLocked()
			s.limited++
			limited = true
		}
		e = &engagement{
			id:       gatewayUUID(),
			peer:     peer,
			tokens:   make(map[[sha256.Size]byte]struct{}),
			requests: make(map[string]struct{}),
		}
		s.engagements[e.id] = e
	}
	e.touched = now

	if requestID != "" {
		if _, ok := e.requests[requestID]; !ok && len(e.requests) >= s.maxEvents {
			s.limited++
			limited = true
		} else {
			e.requests[requestID] = struct{}{}
			s.requests[requestID] = e.id
		}
	}

	if previous, ok := s.tokens[digest]; ok && previous.engagementID != e.id {
		if previousEngagement := s.engagements[previous.engagementID]; previousEngagement != nil {
			delete(previousEngagement.tokens, digest)
		}
		delete(s.tokens, digest) // Treat a moved token as new so the receiving engagement's cap applies.
	}
	if _, ok := s.tokens[digest]; !ok {
		if s.maxTokensPerEngagement == 0 || s.maxTokens == 0 {
			s.limited++
			limited = true
		} else {
			if len(e.tokens) >= s.maxTokensPerEngagement {
				s.evictOldestTokenLocked(e.tokens)
				s.limited++
				limited = true
			}
			if len(s.tokens) >= s.maxTokens {
				s.evictOldestTokenLocked(nil)
				s.limited++
				limited = true
			}
			s.tokens[digest] = engagementToken{engagementID: e.id, requestID: requestID, touched: now}
			e.tokens[digest] = struct{}{}
		}
	} else {
		s.tokens[digest] = engagementToken{engagementID: e.id, requestID: requestID, touched: now}
		e.tokens[digest] = struct{}{}
	}

	obs := engagementObservation{ID: e.id, Event: engagementEventLootIssued, IssuedRequestID: requestID}
	if limited {
		obs.State = engagementObservationStateFull
	}
	if len(e.events) >= s.maxEvents {
		s.limited++
		obs.State = engagementObservationStateFull
	} else {
		e.events = append(e.events, engagementEvent{observation: obs, at: now, requestID: requestID})
	}
	return obs
}

func (s *engagementStore) engagementForIssueLocked(requestID, presented string, issued [sha256.Size]byte) *engagement {
	if id := s.requests[requestID]; id != "" {
		if e := s.engagements[id]; e != nil {
			return e
		}
	}
	if presented != "" {
		if token, ok := s.tokens[sha256.Sum256([]byte(presented))]; ok {
			if e := s.engagements[token.engagementID]; e != nil {
				return e
			}
		}
	}
	if token, ok := s.tokens[issued]; ok {
		return s.engagements[token.engagementID]
	}
	return nil
}

func (s *engagementStore) resolve(peer, requestID, value string) (engagementObservation, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.expireLocked(now)
	digest := sha256.Sum256([]byte(value))
	token, ok := s.tokens[digest]
	if !ok {
		return engagementObservation{}, false
	}
	e := s.engagements[token.engagementID]
	if e == nil {
		delete(s.tokens, digest)
		return engagementObservation{}, false
	}
	e.touched = now
	token.touched = now
	s.tokens[digest] = token

	obs := engagementObservation{
		ID:              e.id,
		Event:           engagementEventCredentialUsed,
		IssuedRequestID: token.requestID,
		PeerChange:      peer != e.peer,
		Prerequisite:    s.prerequisiteLocked(e, token.requestID),
	}
	if len(e.events) >= s.maxEvents {
		s.limited++
		obs.State = engagementObservationStateFull
	} else {
		e.events = append(e.events, engagementEvent{observation: obs, at: now, requestID: requestID})
	}
	return obs, true
}

func (s *engagementStore) prerequisiteLocked(e *engagement, issuedRequestID string) string {
	for i := len(e.events) - 1; i >= 0; i-- {
		event := e.events[i]
		if event.requestID != issuedRequestID || event.observation.Event != engagementEventLootIssued {
			continue
		}
		switch event.writeState {
		case "complete_local_write":
			return ""
		case engagementPrerequisitePartial:
			return engagementPrerequisitePartial
		default:
			return engagementPrerequisitePending
		}
	}
	return engagementPrerequisitePending
}

func (s *engagementStore) finalize(requestID, writeState, responseSHA string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.expireLocked(now)
	e := s.engagements[s.requests[requestID]]
	if e == nil {
		return
	}
	e.touched = now
	for i := range e.events {
		if e.events[i].requestID == requestID {
			e.events[i].writeState = writeState
			e.events[i].responseSHA = responseSHA
		}
	}
}

func (s *engagementStore) limitedCount() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.limited
}

func (s *engagementStore) expireLocked(now time.Time) {
	for id, e := range s.engagements {
		if now.Sub(e.touched) >= s.idleTTL {
			s.removeEngagementLocked(id)
			s.limited++
		}
	}
}

func (s *engagementStore) evictOldestEngagementLocked() {
	oldest := ""
	for id, e := range s.engagements {
		if oldest == "" || e.touched.Before(s.engagements[oldest].touched) ||
			e.touched.Equal(s.engagements[oldest].touched) && id < s.engagements[oldest].id {
			oldest = id
		}
	}
	s.removeEngagementLocked(oldest)
}

func (s *engagementStore) removeEngagementLocked(id string) {
	e := s.engagements[id]
	if e == nil {
		return
	}
	for digest := range e.tokens {
		delete(s.tokens, digest)
	}
	for requestID := range e.requests {
		delete(s.requests, requestID)
	}
	delete(s.engagements, id)
}

// evictOldestTokenLocked evicts from candidates, or from every token when candidates is nil.
func (s *engagementStore) evictOldestTokenLocked(candidates map[[sha256.Size]byte]struct{}) {
	var oldest [sha256.Size]byte
	found := false
	for digest, token := range s.tokens {
		if candidates != nil {
			if _, ok := candidates[digest]; !ok {
				continue
			}
		}
		if !found || token.touched.Before(s.tokens[oldest].touched) {
			oldest, found = digest, true
		}
	}
	if found {
		token := s.tokens[oldest]
		delete(s.tokens, oldest)
		if e := s.engagements[token.engagementID]; e != nil {
			delete(e.tokens, oldest)
		}
	}
}

type gatewayResponseEvidence struct {
	enabled      bool
	offered      int64
	written      int64
	partial      bool
	late         bool
	writeStarted bool
	hash         hash.Hash
}

type gatewayEvidence struct {
	requestID             string
	response              *gatewayResponseEvidence
	store                 *engagementStore
	mu                    sync.Mutex
	observations          []engagementObservation
	credentialSpanAllowed bool
}

type gatewayEvidenceKey struct{}

func withGatewayEvidence(ctx context.Context) context.Context {
	e := &gatewayEvidence{
		requestID:             gatewayUUID(),
		response:              new(gatewayResponseEvidence),
		store:                 gatewayEngagements,
		credentialSpanAllowed: true,
	}
	ctx = context.WithValue(ctx, gatewayLootKey{}, new([]string))
	return context.WithValue(ctx, gatewayEvidenceKey{}, e)
}

func gatewayEvidenceFor(r *http.Request) *gatewayEvidence {
	e, _ := r.Context().Value(gatewayEvidenceKey{}).(*gatewayEvidence)
	return e
}

func gatewayRequestID(r *http.Request) string {
	if e := gatewayEvidenceFor(r); e != nil {
		return e.requestID
	}
	return ""
}

func gatewayResponseFor(r *http.Request) *gatewayResponseEvidence {
	if e := gatewayEvidenceFor(r); e != nil {
		return e.response
	}
	return nil
}

func gatewayEngagementObservations(r *http.Request) []engagementObservation {
	e := gatewayEvidenceFor(r)
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]engagementObservation(nil), e.observations...)
}

func (e *gatewayEvidence) observe(obs engagementObservation) {
	e.mu.Lock()
	e.observations = append(e.observations, obs)
	e.mu.Unlock()
}

func gatewayObserveLoot(r *http.Request, value string) {
	e := gatewayEvidenceFor(r)
	if e == nil || value == "" {
		return
	}
	if !e.response.enabled {
		e.response.enabled = true
		e.response.late = e.response.writeStarted
	}
	_, _, presented := gatewayCredential(r)
	e.observe(e.store.issue(ClientAddress(r.RemoteAddr), e.requestID, presented, value))
}

func gatewayResolveEngagement(r *http.Request) {
	e := gatewayEvidenceFor(r)
	if e == nil {
		return
	}
	_, _, value := gatewayCredential(r)
	if value == "" {
		return
	}
	if obs, ok := e.store.resolve(ClientAddress(r.RemoteAddr), e.requestID, value); ok {
		e.observe(obs)
	}
}

func gatewayFinalizeEngagements(r *http.Request, writeState, responseSHA string) {
	if e := gatewayEvidenceFor(r); e != nil {
		e.store.finalize(e.requestID, writeState, responseSHA)
	}
}

func gatewaySuppressCredentialSpan(r *http.Request) {
	if e := gatewayEvidenceFor(r); e != nil {
		e.mu.Lock()
		e.credentialSpanAllowed = false
		e.mu.Unlock()
	}
}

func gatewayCredentialSpanAllowed(r *http.Request) bool {
	e := gatewayEvidenceFor(r)
	if e == nil {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.credentialSpanAllowed
}
