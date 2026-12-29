package signer

import (
	"context"
	"time"
)

// ApprovalOutcome is how a wait started by WaitForApprovalForTest ended.
type ApprovalOutcome struct {
	Approved bool
	Err      error
}

// WaitForApprovalForTest starts the same wait a NIP-46 request needing
// approval starts (pending row, in-memory context, decision channel) for a
// client with no grant, and reports its outcome. For tests in other packages
// that need a request waiting on a given replica; nothing in production calls
// it.
func (s *Signer) WaitForApprovalForTest(ctx context.Context, keyPubkey, clientPubkey, method string, timeout time.Duration) <-chan ApprovalOutcome {
	out := make(chan ApprovalOutcome, 1)
	reqCtx := &pendingRequestContext{
		targetPubkey: keyPubkey,
		clientPubkey: clientPubkey,
		request:      &NIP46Request{ID: "test", Method: method},
	}
	go func() {
		approved, _, err := s.waitForAuthorization(ctx, reqCtx, timeout)
		out <- ApprovalOutcome{Approved: approved, Err: err}
	}()
	return out
}
