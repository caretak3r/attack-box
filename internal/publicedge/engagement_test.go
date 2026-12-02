package publicedge

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

const (
	testEngagementPeerA = "192.0.2.10:1234"
	testEngagementPeerB = "192.0.2.11:1234"
)

func localEngagementRequest(store *engagementStore, requestID, peer, credential string) *http.Request {
	ctx := withGatewayEvidence(context.Background())
	e := ctx.Value(gatewayEvidenceKey{}).(*gatewayEvidence)
	e.store = store
	e.requestID = requestID
	r := httptest.NewRequest(http.MethodGet, "http://example.invalid/", nil).WithContext(ctx)
	r.RemoteAddr = peer
	if credential != "" {
		r.Header.Set("Authorization", "Bearer "+credential)
	}
	return r
}

func TestGatewayEvidence(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	r = r.WithContext(withGatewayEvidence(r.Context()))
	if len(gatewayRequestID(r)) != 36 {
		t.Fatalf("request ID = %q, want a UUID", gatewayRequestID(r))
	}
	if gatewayResponseFor(r) == nil {
		t.Fatal("missing response evidence")
	}
	if _, ok := r.Context().Value(gatewayLootKey{}).(*[]string); !ok {
		t.Fatal("missing issued-loot context")
	}
	issueLoot(r, "synthetic-loot")
	loot := r.Context().Value(gatewayLootKey{}).(*[]string)
	if len(*loot) != 1 || (*loot)[0] != "synthetic-loot" {
		t.Fatalf("issued loot = %v", *loot)
	}
	if !gatewayCredentialSpanAllowed(r) {
		t.Fatal("credential spans are not allowed by default")
	}
	gatewaySuppressCredentialSpan(r)
	if gatewayCredentialSpanAllowed(r) {
		t.Fatal("credential span suppression did not take effect")
	}

	plain := httptest.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	if !gatewayCredentialSpanAllowed(plain) {
		t.Fatal("request without evidence should allow credential spans")
	}
	gatewaySuppressCredentialSpan(plain)
	if gatewayResponseFor(plain) != nil || gatewayRequestID(plain) != "" {
		t.Fatal("request without evidence returned evidence")
	}
}

func TestGatewayEvidenceLateLoot(t *testing.T) {
	store := newEngagementStore()
	r := localEngagementRequest(store, "issue-late", testEngagementPeerA, "")
	response := gatewayResponseFor(r)
	response.offered = 10
	response.writeStarted = true
	gatewayObserveLoot(r, "synthetic-token")
	if !response.enabled || !response.late {
		t.Fatalf("late loot evidence = enabled %v, late %v", response.enabled, response.late)
	}
	if response.hash != nil {
		t.Fatal("response hash should be initialized by the writer")
	}
	observations := gatewayEngagementObservations(r)
	if len(observations) != 1 || observations[0].Event != engagementEventLootIssued {
		t.Fatalf("observations = %+v", observations)
	}
}

func TestEngagementExactTokenResolution(t *testing.T) {
	store := newEngagementStore()
	const token = "synthetic-exact-token"
	issued := localEngagementRequest(store, "issue-exact", testEngagementPeerA, "")
	gatewayObserveLoot(issued, token)
	issuedObservations := gatewayEngagementObservations(issued)
	if len(issuedObservations) != 1 || issuedObservations[0].ID == "" {
		t.Fatalf("issue observations = %+v", issuedObservations)
	}
	if issuedObservations[0].IssuedRequestID != "issue-exact" {
		t.Fatalf("issue request ID = %q", issuedObservations[0].IssuedRequestID)
	}
	if response := gatewayResponseFor(issued); !response.enabled || response.late {
		t.Fatalf("early loot evidence = enabled %v, late %v", response.enabled, response.late)
	}

	resolved := localEngagementRequest(store, "resolve-exact", testEngagementPeerA, token)
	gatewayResolveEngagement(resolved)
	observations := gatewayEngagementObservations(resolved)
	if len(observations) != 1 {
		t.Fatalf("resolve observations = %+v", observations)
	}
	if observations[0].ID != issuedObservations[0].ID || observations[0].Event != engagementEventCredentialUsed {
		t.Fatalf("resolved observation = %+v", observations[0])
	}
	if observations[0].IssuedRequestID != "issue-exact" {
		t.Fatalf("issued request ID = %q", observations[0].IssuedRequestID)
	}

	for _, test := range []struct {
		name       string
		credential string
	}{
		{name: "unknown", credential: token + "-suffix"},
		{name: "anonymous", credential: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := localEngagementRequest(store, "reject-"+test.name, testEngagementPeerA, test.credential)
			gatewayResolveEngagement(r)
			if got := gatewayEngagementObservations(r); len(got) != 0 {
				t.Fatalf("observations = %+v, want none", got)
			}
		})
	}
	if len(store.engagements) != 1 {
		t.Fatalf("engagement count = %d, want 1", len(store.engagements))
	}
}

func TestEngagementIdleTTLRefresh(t *testing.T) {
	store := newEngagementStore()
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.issue("peer-a", "issue-ttl", "", "synthetic-ttl-token")

	now = now.Add(time.Hour)
	if _, ok := store.resolve("peer-a", "resolve-ttl-1", "synthetic-ttl-token"); !ok {
		t.Fatal("first active resolution failed")
	}
	now = now.Add(time.Hour)
	if _, ok := store.resolve("peer-a", "resolve-ttl-2", "synthetic-ttl-token"); !ok {
		t.Fatal("activity did not refresh idle TTL")
	}
	now = now.Add(2*time.Hour + time.Nanosecond)
	if _, ok := store.resolve("peer-a", "resolve-ttl-expired", "synthetic-ttl-token"); ok {
		t.Fatal("expired token resolved")
	}
	if got := store.limitedCount(); got != 1 {
		t.Fatalf("limited counter = %d, want 1 after expiry", got)
	}
}

func TestEngagementEventCap(t *testing.T) {
	store := newEngagementStore()
	store.maxEvents = 1
	store.issue("peer-a", "issue-cap", "", "synthetic-cap-token")
	obs, ok := store.resolve("peer-a", "resolve-cap", "synthetic-cap-token")
	if !ok {
		t.Fatal("issued token did not resolve")
	}
	if obs.State != engagementObservationStateFull {
		t.Fatalf("state = %q, want %q", obs.State, engagementObservationStateFull)
	}
	if len(store.engagements[obs.ID].events) != 1 {
		t.Fatalf("event count = %d, want 1", len(store.engagements[obs.ID].events))
	}
	if got := store.limitedCount(); got != 1 {
		t.Fatalf("limited counter = %d, want 1", got)
	}
}

func TestEngagementStoreEviction(t *testing.T) {
	store := newEngagementStore()
	store.maxEngagements = 1
	store.issue("peer-a", "issue-old", "", "synthetic-old-token")
	obs := store.issue("peer-b", "issue-new", "", "synthetic-new-token")
	if obs.State != engagementObservationStateFull {
		t.Fatalf("state = %q, want %q", obs.State, engagementObservationStateFull)
	}
	if _, ok := store.resolve("peer-a", "resolve-old", "synthetic-old-token"); ok {
		t.Fatal("evicted token resolved")
	}
	if _, ok := store.resolve("peer-b", "resolve-new", "synthetic-new-token"); !ok {
		t.Fatal("replacement token did not resolve")
	}
	if len(store.engagements) != 1 || len(store.tokens) != 1 || len(store.requests) != 1 {
		t.Fatalf("bounds after eviction: engagements %d, tokens %d, requests %d", len(store.engagements), len(store.tokens), len(store.requests))
	}
}

func TestEngagementPeerChange(t *testing.T) {
	store := newEngagementStore()
	issued := store.issue("peer-a", "issue-peer", "", "synthetic-peer-token")
	first, ok := store.resolve("peer-a", "resolve-peer-a", "synthetic-peer-token")
	if !ok || first.PeerChange {
		t.Fatalf("same-peer resolution = %+v, %v", first, ok)
	}
	second, ok := store.resolve("peer-b", "resolve-peer-b", "synthetic-peer-token")
	if !ok || !second.PeerChange {
		t.Fatalf("changed-peer resolution = %+v, %v", second, ok)
	}
	if second.ID != issued.ID || len(store.engagements) != 1 {
		t.Fatal("peer change created or merged another engagement")
	}
	if peer := store.engagements[issued.ID].peer; peer != "peer-a" {
		t.Fatalf("engagement peer = %q, want original peer", peer)
	}
}

func TestEngagementPrerequisitesAndFinalization(t *testing.T) {
	store := newEngagementStore()
	store.issue("peer-a", "issue-prerequisite", "", "synthetic-prerequisite-a")
	store.issue("peer-a", "issue-prerequisite", "", "synthetic-prerequisite-b")

	pending, ok := store.resolve("peer-a", "resolve-pending", "synthetic-prerequisite-a")
	if !ok || pending.Prerequisite != engagementPrerequisitePending {
		t.Fatalf("pending prerequisite = %+v, %v", pending, ok)
	}
	store.finalize("another-request", "complete_local_write", "unrelated-digest")
	for _, event := range store.engagements[pending.ID].events {
		if event.requestID == "issue-prerequisite" && (event.writeState != "" || event.responseSHA != "") {
			t.Fatal("finalization by another request changed prerequisite evidence")
		}
	}

	store.finalize("issue-prerequisite", "partial_local_write", "partial-digest")
	partial, ok := store.resolve("peer-a", "resolve-partial", "synthetic-prerequisite-a")
	if !ok || partial.Prerequisite != engagementPrerequisitePartial {
		t.Fatalf("partial prerequisite = %+v, %v", partial, ok)
	}
	finalized := 0
	for _, event := range store.engagements[pending.ID].events {
		if event.requestID == "issue-prerequisite" {
			finalized++
			if event.writeState != "partial_local_write" || event.responseSHA != "partial-digest" {
				t.Fatalf("finalized event = %+v", event)
			}
		}
	}
	if finalized != 2 {
		t.Fatalf("finalized events = %d, want both issue events", finalized)
	}

	store.finalize("issue-prerequisite", "complete_local_write", "complete-digest")
	complete, ok := store.resolve("peer-a", "resolve-complete", "synthetic-prerequisite-a")
	if !ok || complete.Prerequisite != "" {
		t.Fatalf("complete prerequisite = %+v, %v", complete, ok)
	}
}

func TestEngagementTokenBound(t *testing.T) {
	store := newEngagementStore()
	store.maxTokensPerEngagement = 1
	store.issue("peer-a", "issue-token-bound", "", "synthetic-first-token")
	obs := store.issue("peer-a", "issue-token-bound", "", "synthetic-second-token")
	if obs.State != engagementObservationStateFull {
		t.Fatalf("state = %q, want %q", obs.State, engagementObservationStateFull)
	}
	if _, ok := store.resolve("peer-a", "resolve-first", "synthetic-first-token"); ok {
		t.Fatal("evicted per-engagement token resolved")
	}
	if _, ok := store.resolve("peer-a", "resolve-second", "synthetic-second-token"); !ok {
		t.Fatal("live per-engagement token did not resolve")
	}
	if got := len(store.engagements[obs.ID].tokens); got != 1 {
		t.Fatalf("live tokens = %d, want 1", got)
	}
}

func TestEngagementMovedTokenHonorsBound(t *testing.T) {
	store := newEngagementStore()
	store.maxTokensPerEngagement = 2
	first := store.issue("peer-a", "issue-receiving", "", "synthetic-receiving-a")
	store.issue("peer-a", "issue-receiving", "", "synthetic-receiving-b")
	donor := store.issue("peer-b", "issue-donor", "", "synthetic-moved-token")
	if first.ID == donor.ID {
		t.Fatal("test setup did not create separate engagements")
	}
	moved := store.issue("peer-a", "issue-moved", "synthetic-receiving-a", "synthetic-moved-token")
	if moved.ID != first.ID || moved.State != engagementObservationStateFull {
		t.Fatalf("moved token observation = %+v", moved)
	}
	if got := len(store.engagements[first.ID].tokens); got != 2 {
		t.Fatalf("receiving engagement tokens = %d, want 2", got)
	}
	if got := len(store.engagements[donor.ID].tokens); got != 0 {
		t.Fatalf("donor engagement tokens = %d, want 0", got)
	}
	resolved, ok := store.resolve("peer-a", "resolve-moved", "synthetic-moved-token")
	if !ok || resolved.ID != first.ID {
		t.Fatalf("moved token resolution = %+v, %v", resolved, ok)
	}
}

func TestEngagementLatestIssuance(t *testing.T) {
	store := newEngagementStore()
	issued := store.issue("peer-a", "issue-first", "", "synthetic-reissued-token")
	store.finalize("issue-first", "complete_local_write", "first-digest")
	store.issue("peer-a", "issue-second", "", "synthetic-reissued-token")
	pending, ok := store.resolve("peer-a", "resolve-reissued-pending", "synthetic-reissued-token")
	if !ok || pending.IssuedRequestID != "issue-second" || pending.Prerequisite != engagementPrerequisitePending {
		t.Fatalf("latest pending issuance = %+v, %v", pending, ok)
	}
	store.finalize("issue-second", "complete_local_write", "second-digest")
	resolved, ok := store.resolve("peer-a", "resolve-reissued-complete", "synthetic-reissued-token")
	if !ok || resolved.ID != issued.ID || resolved.IssuedRequestID != "issue-second" || resolved.Prerequisite != "" {
		t.Fatalf("latest finalized issuance = %+v, %v", resolved, ok)
	}
}

func TestEngagementConcurrentAccess(t *testing.T) {
	store := newEngagementStore()
	const workers = 16
	errs := make(chan string, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			token := fmt.Sprintf("synthetic-concurrent-%d", i)
			requestID := fmt.Sprintf("issue-concurrent-%d", i)
			store.issue("peer-a", requestID, "", token)
			if _, ok := store.resolve("peer-a", fmt.Sprintf("resolve-concurrent-%d", i), token); !ok {
				errs <- token
				return
			}
			store.finalize(requestID, "complete_local_write", fmt.Sprintf("digest-%d", i))
		}(i)
	}
	wg.Wait()
	close(errs)
	for token := range errs {
		t.Errorf("concurrent token %s did not resolve", token)
	}
	if len(store.engagements) != workers || len(store.tokens) != workers {
		t.Fatalf("concurrent state: engagements %d, tokens %d", len(store.engagements), len(store.tokens))
	}
	for i := range workers {
		token := fmt.Sprintf("synthetic-concurrent-%d", i)
		if _, ok := store.resolve("peer-a", fmt.Sprintf("verify-concurrent-%d", i), token); !ok {
			t.Errorf("token %s missing after concurrent writes", token)
		}
	}
}
