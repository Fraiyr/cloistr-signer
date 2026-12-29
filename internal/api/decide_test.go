package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/signer"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

const decideClient = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

// decisionReplicas builds replicas A and B over one store, both forwarding,
// with A's address recorded on the requests A holds. The request will wait on
// A; decisions are made on B.
func decisionReplicas(t *testing.T) (a, b *Handler, key *storage.Key, aSrv *httptest.Server) {
	t.Helper()
	a, b, key, aSrv, _ = twoReplicas(t)
	a.signer.SetHolderAddr(strings.TrimPrefix(aSrv.URL, "http://"))
	return a, b, key, aSrv
}

// waitOn starts a request waiting on h and returns its id and outcome.
func waitOn(t *testing.T, h *Handler, key *storage.Key, timeout time.Duration) (string, <-chan signer.ApprovalOutcome) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	out := h.signer.WaitForApprovalForTest(ctx, key.Pubkey, decideClient, "sign_event", timeout)
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		reqs, _ := h.storage.ListPendingRequests(ctx, key.Pubkey)
		for _, r := range reqs {
			if r.ClientPubkey == decideClient {
				return r.ID, out
			}
		}
	}
	t.Fatal("request never started waiting")
	return "", nil
}

func decide(t *testing.T, h *Handler, id, action string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/requests/"+id+"/"+action, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+makeSessionToken(t, h, testUserIDSess))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	if action == "approve" {
		h.handleApproveRequest(rr, req, id)
	} else {
		h.handleDenyRequest(rr, req, id)
	}
	return rr
}

func outcomeWithin(t *testing.T, out <-chan signer.ApprovalOutcome, d time.Duration) signer.ApprovalOutcome {
	t.Helper()
	select {
	case o := <-out:
		return o
	case <-time.After(d):
		t.Fatalf("the waiting request got no decision within %v", d)
		return signer.ApprovalOutcome{}
	}
}

// R8: Deny made on B reaches the request waiting on A at once.
func TestDecision_DenyOnOtherReplica_ReachesHolder(t *testing.T) {
	a, b, key, _ := decisionReplicas(t)
	id, out := waitOn(t, a, key, 20*time.Second)

	rr := decide(t, b, id, "deny", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("deny on B: status %d, want 200 (body %s)", rr.Code, rr.Body.String())
	}
	o := outcomeWithin(t, out, 2*time.Second)
	if o.Approved || o.Err != nil {
		t.Fatalf("outcome = %+v, want a denial", o)
	}
}

// R8 and R6: a one-time Approve made on B reaches A, and saves no grant.
func TestDecision_OneTimeApproveOnOtherReplica_ReachesHolder(t *testing.T) {
	a, b, key, _ := decisionReplicas(t)
	id, out := waitOn(t, a, key, 20*time.Second)

	rr := decide(t, b, id, "approve", []byte(`{"remember":false}`))
	if rr.Code != http.StatusOK {
		t.Fatalf("approve on B: status %d, want 200 (body %s)", rr.Code, rr.Body.String())
	}
	o := outcomeWithin(t, out, 2*time.Second)
	if !o.Approved || o.Err != nil {
		t.Fatalf("outcome = %+v, want approval", o)
	}
	if perm, err := b.storage.GetPermission(context.Background(), key.Pubkey, decideClient); err == nil {
		t.Fatalf("one-time approve saved a grant: %+v", perm)
	}
}

// R3: a decision counts once. Deny first; a later Approve (even "remember")
// is refused and saves nothing.
func TestDecision_SecondDecisionRefused_DenyWins(t *testing.T) {
	a, b, key, _ := decisionReplicas(t)
	id, out := waitOn(t, a, key, 20*time.Second)

	// Two clicks in a row: Deny, then Approve, both from B.
	pending := mustPending(t, a, id)
	if err := b.DecisionRouter().DenyRequest(id, pending); err != nil {
		t.Fatalf("first decision: %v", err)
	}
	err := b.deliverDecision(context.Background(), id, pending, true)
	if !errors.Is(err, signer.ErrRequestAlreadyDecided) && !errors.Is(err, signer.ErrRequestNotHere) {
		t.Fatalf("second decision: err %v, want refused", err)
	}
	o := outcomeWithin(t, out, 2*time.Second)
	if o.Approved {
		t.Fatal("a later approve overrode the deny")
	}
	// Once the holder has cleaned up, the row is gone: the API refuses too.
	rr := decide(t, b, id, "approve", []byte(`{"remember":true}`))
	if rr.Code == http.StatusOK {
		t.Fatalf("approve after deny answered 200 (body %s)", rr.Body.String())
	}
	if perm, err := b.storage.GetPermission(context.Background(), key.Pubkey, decideClient); err == nil {
		t.Fatalf("refused approve still saved a grant: %+v", perm)
	}
}

// The holder refuses a second decision with "already", not "not here".
func TestDecision_HolderRefusesSecondDecision(t *testing.T) {
	a, _, key, _ := decisionReplicas(t)
	id, _ := waitOn(t, a, key, 20*time.Second)
	if err := a.signer.DenyRequest(id, nil); err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := a.signer.ApproveRequest(id, nil); !errors.Is(err, signer.ErrRequestAlreadyDecided) && !errors.Is(err, signer.ErrRequestNotHere) {
		t.Fatalf("second: %v, want refused", err)
	}
}

// R2: if the holder cannot be reached, the button says so, and the request
// keeps waiting for a decision that can be delivered.
func TestDecision_HolderUnreachable_IsAnError(t *testing.T) {
	a, b, key, aSrv := decisionReplicas(t)
	id, out := waitOn(t, a, key, 20*time.Second)
	aSrv.Close()

	rr := decide(t, b, id, "deny", nil)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("deny with holder down: status %d, want 503 (body %s)", rr.Code, rr.Body.String())
	}
	select {
	case o := <-out:
		t.Fatalf("request ended (%+v) though no decision was delivered", o)
	case <-time.After(300 * time.Millisecond):
	}
	if rr := decide(t, a, id, "deny", nil); rr.Code != http.StatusOK {
		t.Fatalf("deny on the holder itself: status %d", rr.Code)
	}
	if o := outcomeWithin(t, out, 2*time.Second); o.Approved {
		t.Fatal("want denial")
	}
}

// R2: a request that no longer waits anywhere gets a plain error, and its
// stale row is cleared; nothing is saved.
func TestDecision_NoLongerWaiting_IsAnError(t *testing.T) {
	_, b, key, aSrv := decisionReplicas(t)
	if err := b.storage.CreatePendingRequest(context.Background(), &storage.PendingRequest{
		ID: "stale", KeyPubkey: key.Pubkey, ClientPubkey: decideClient, Method: "sign_event",
		HolderAddr: strings.TrimPrefix(aSrv.URL, "http://"),
		ExpiresAt:  time.Now().Add(time.Minute), CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	rr := decide(t, b, "stale", "approve", []byte(`{"remember":true}`))
	if rr.Code != http.StatusGone {
		t.Fatalf("approve of a request no longer waiting: status %d, want 410 (body %s)", rr.Code, rr.Body.String())
	}
	if _, err := b.storage.GetPermission(context.Background(), key.Pubkey, decideClient); err == nil {
		t.Fatal("approve of an ended request saved a grant")
	}
	if _, err := b.storage.GetPendingRequest(context.Background(), "stale"); err == nil {
		t.Fatal("stale row was not cleared")
	}
}

// R7: the admin DM and web paths use the router, which reaches the holder.
func TestDecision_RouterReachesHolder(t *testing.T) {
	a, b, key, _ := decisionReplicas(t)
	id, out := waitOn(t, a, key, 20*time.Second)
	if err := b.DecisionRouter().DenyRequest(id, mustPending(t, b, id)); err != nil {
		t.Fatalf("router deny on B: %v", err)
	}
	if o := outcomeWithin(t, out, 2*time.Second); o.Approved {
		t.Fatal("want denial")
	}
}

// R5: a decision sealed for another endpoint, or replayed, is refused.
func TestDecision_ForwardRefusesForeignSealAndReplay(t *testing.T) {
	a, b, key, aSrv := decisionReplicas(t)
	id, out := waitOn(t, a, key, 20*time.Second)
	addr := strings.TrimPrefix(aSrv.URL, "http://")

	// A session-forward seal ("req|") presented at the decide endpoint.
	sealed, ts, nonceHex, err := b.forward.sealRequest(forwardedRequest{Body: []byte(`{"id":"` + id + `","approve":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+decidePath, bytes.NewReader(sealed))
	req.Header.Set(hdrFwdTs, ts)
	req.Header.Set(hdrFwdNonce, nonceHex)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("foreign seal: status %d, want 401", resp.StatusCode)
	}
	select {
	case o := <-out:
		t.Fatalf("foreign seal decided the request: %+v", o)
	case <-time.After(200 * time.Millisecond):
	}

	// A genuine decision, captured and sent twice.
	plain, _ := json.Marshal(decideRequest{ID: id, Approve: false})
	nonce := make([]byte, b.forward.aead.NonceSize())
	ts2 := ts
	body := b.forward.aead.Seal(nil, nonce, plain, []byte("decide|"+ts2))
	send := func() int {
		r, _ := http.NewRequest(http.MethodPost, "http://"+addr+decidePath, bytes.NewReader(body))
		r.Header.Set(hdrFwdTs, ts2)
		r.Header.Set(hdrFwdNonce, strings.Repeat("00", len(nonce)))
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := send(); c != http.StatusOK {
		t.Fatalf("genuine decision: status %d", c)
	}
	if c := send(); c != http.StatusUnauthorized {
		t.Fatalf("replayed decision: status %d, want 401", c)
	}
	if o := outcomeWithin(t, out, 2*time.Second); o.Approved {
		t.Fatal("want denial")
	}
}

func mustPending(t *testing.T, h *Handler, id string) *storage.PendingRequest {
	t.Helper()
	p, err := h.storage.GetPendingRequest(context.Background(), id)
	if err != nil {
		t.Fatalf("GetPendingRequest(%s): %v", id, err)
	}
	return p
}
