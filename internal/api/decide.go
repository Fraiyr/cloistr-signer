package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/signer"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Approve and Deny reach the request they answer.
//
// A request that needs approval waits in the memory of the replica that
// received it, and its row records that replica's forward address
// (PendingRequest.HolderAddr). A decision made on any replica -- API, web
// page or admin DM -- is delivered here: to the waiting request directly if
// it waits on this replica, otherwise to the holder over the sealed forward
// (same key, timestamp window and replay cache as the session forward; its
// own "decide|" binding, so no other sealed message can be replayed as a
// decision). The holder answers, sealed, whether its waiting request took
// the decision; a caller reports success only then.
//
// Who may decide is checked where the decision is made, before delivery,
// exactly as before. The forward carries only the request id and the
// verdict: a one-time approval, never a grant.

const decidePath = "/internal/v1/requests/decide"

// ErrDecisionUndelivered means the replica holding the request could not be
// reached or did not answer; the request may still be waiting.
var ErrDecisionUndelivered = errors.New("could not reach the signer holding this request")

type decideRequest struct {
	ID      string `json:"id"`
	Approve bool   `json:"approve"`
}

const (
	decideTaken   = "taken"
	decideNotHere = "not_here"
	decideAlready = "already"
)

type decideResponse struct {
	Outcome string `json:"o"`
}

// DecisionRouter delivers approvals and denials made on this replica to the
// replica where the request waits. It is what the web UI and the admin DM
// handler call.
type DecisionRouter struct{ h *Handler }

// DecisionRouter returns the router for this handler. Forwarding set up later
// (SetForwarding) is picked up at call time.
func (h *Handler) DecisionRouter() *DecisionRouter { return &DecisionRouter{h: h} }

// ApproveRequest delivers a one-time approval. See Handler.deliverDecision.
func (d *DecisionRouter) ApproveRequest(requestID string, pendingReq *storage.PendingRequest) error {
	return d.h.deliverDecision(context.Background(), requestID, pendingReq, true)
}

// GetStatus passes through to the signer (the admin DM handler needs it).
func (d *DecisionRouter) GetStatus() map[string]interface{} { return d.h.signer.GetStatus() }

// DenyRequest delivers a denial. See Handler.deliverDecision.
func (d *DecisionRouter) DenyRequest(requestID string, pendingReq *storage.PendingRequest) error {
	return d.h.deliverDecision(context.Background(), requestID, pendingReq, false)
}

// deliverDecision returns nil only when the waiting request took the
// decision; signer.ErrRequestNotHere when it no longer waits anywhere;
// signer.ErrRequestAlreadyDecided when it was already decided; or
// ErrDecisionUndelivered.
func (h *Handler) deliverDecision(ctx context.Context, requestID string, pendingReq *storage.PendingRequest, approve bool) error {
	var err error
	if approve {
		err = h.signer.ApproveRequest(requestID, pendingReq)
	} else {
		err = h.signer.DenyRequest(requestID, pendingReq)
	}
	if !errors.Is(err, signer.ErrRequestNotHere) {
		return err
	}
	if pendingReq == nil || pendingReq.HolderAddr == "" || h.forward == nil {
		return signer.ErrRequestNotHere
	}
	ctx, cancel := context.WithTimeout(ctx, forwardTimeout)
	defer cancel()
	outcome, ferr := h.forward.forwardDecision(ctx, pendingReq.HolderAddr, decideRequest{ID: requestID, Approve: approve})
	if ferr != nil {
		slog.Warn("decision not delivered to the holding replica", "request_id", requestID, "error", ferr)
		return ErrDecisionUndelivered
	}
	switch outcome {
	case decideTaken:
		return nil
	case decideAlready:
		return signer.ErrRequestAlreadyDecided
	default:
		return signer.ErrRequestNotHere
	}
}

// decisionStatus maps an undelivered decision to the HTTP answer.
func decisionStatus(err error) (status int, message string) {
	switch {
	case errors.Is(err, signer.ErrRequestAlreadyDecided):
		return http.StatusConflict, "this request was already answered"
	case errors.Is(err, signer.ErrRequestNotHere):
		return http.StatusGone, "this request is no longer waiting"
	default:
		return http.StatusServiceUnavailable, "could not deliver your answer; try again"
	}
}

func (f *forwarder) forwardDecision(ctx context.Context, addr string, dr decideRequest) (string, error) {
	if !f.allowAnyAddr {
		host, _, err := net.SplitHostPort(addr)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsPrivate() {
			return "", fmt.Errorf("refusing forward to non-pod address %q", addr)
		}
	}
	plain, err := json.Marshal(dr)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, f.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	nonceHex := hex.EncodeToString(nonce)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sealed := f.aead.Seal(nil, nonce, plain, []byte("decide|"+ts))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+decidePath, bytes.NewReader(sealed))
	if err != nil {
		return "", err
	}
	req.Header.Set(hdrFwdTs, ts)
	req.Header.Set(hdrFwdNonce, nonceHex)
	resp, err := f.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("holder refused decision: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxForwardBody))
	if err != nil {
		return "", err
	}
	respNonce, err := hex.DecodeString(resp.Header.Get(hdrFwdNonce))
	if err != nil || len(respNonce) != f.aead.NonceSize() {
		return "", errors.New("decision response not sealed")
	}
	out, err := f.aead.Open(nil, respNonce, raw, []byte("decided|"+nonceHex))
	if err != nil {
		return "", errors.New("decision response failed authentication")
	}
	var dresp decideResponse
	if err := json.Unmarshal(out, &dresp); err != nil {
		return "", err
	}
	return dresp.Outcome, nil
}

func (f *forwarder) receiveDecision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ts := r.Header.Get(hdrFwdTs)
	nonceHex := r.Header.Get(hdrFwdNonce)
	sent, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || time.Since(time.Unix(sent, 0)).Abs() > forwardSkew {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil || len(nonce) != f.aead.NonceSize() {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxForwardBody))
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	plain, err := f.aead.Open(nil, nonce, raw, []byte("decide|"+ts))
	if err != nil || !f.firstUse(nonceHex) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var dr decideRequest
	if err := json.Unmarshal(plain, &dr); err != nil || dr.ID == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	// Decide locally only: a forwarded decision is never forwarded again.
	outcome := decideTaken
	if err := f.decideLocal(dr.ID, dr.Approve); err != nil {
		outcome = decideNotHere
		if errors.Is(err, signer.ErrRequestAlreadyDecided) {
			outcome = decideAlready
		}
	}
	slog.Info("decision received from another replica", "request_id", dr.ID, "approve", dr.Approve, "outcome", outcome)

	out, err := json.Marshal(decideResponse{Outcome: outcome})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	respNonce := make([]byte, f.aead.NonceSize())
	if _, err := rand.Read(respNonce); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set(hdrFwdNonce, hex.EncodeToString(respNonce))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(f.aead.Seal(nil, respNonce, out, []byte("decided|"+nonceHex)))
}
