package api

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Signing out everywhere promises "locks your keys", and every replica can hold
// them. The others are told at once (evictRemote). One that misses that finds the
// sign-out in the database within signOutSweepEvery.
//
// The record, and not merely "this user has no session": a session that ran out
// by itself does not stop the user's connected apps.

const (
	signOutSweepEvery = 20 * time.Second
	signOutSweepBack  = time.Hour
)

// unloadUserKeysEverywhere drops the keys userID has to unlock, on this replica
// and on all others. Call it after the user's sessions are deleted. An error means
// that another replica may not have heard of it.
func (h *Handler) unloadUserKeysEverywhere(ctx context.Context, userID string) error {
	err := h.storage.RecordSignOut(ctx, userID)
	if errors.Is(err, storage.ErrUserNotFound) {
		err = nil // an account that is gone; its keys go on their next use
	}
	if err != nil {
		slog.Error("sign-out not recorded for the other replicas", "user_id", userID, "error", err)
	}
	pubkeys := h.unloadUserVaultKeys(ctx, userID)
	if h.forward != nil && len(pubkeys) > 0 {
		h.forward.evictRemote(ctx, pubkeys)
	}
	return err
}

// relockIfSignedOut drops userID's keys and seals again if they signed out while
// this replica was loading or sealing their keys. Call it after that work: a
// sign-out deletes the sessions before it unloads the keys, so either this sees
// it, or that unload comes after the load.
func (h *Handler) relockIfSignedOut(ctx context.Context, userID string) bool {
	// Not cut short by the caller's limit: the loading may have used it up.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	left, err := h.storage.ListUserSessions(ctx, userID)
	if err != nil {
		slog.Warn("key load: cannot check for a sign-out meanwhile", "user_id", userID, "error", err)
		return false
	}
	if len(left) > 0 {
		return false
	}
	h.revokeUserSeals(ctx, userID, "signed out while the keys were loading")
	h.unloadUserVaultKeys(ctx, userID)
	return true
}

// RunSignOutSweep applies recorded sign-outs until ctx ends.
func (h *Handler) RunSignOutSweep(ctx context.Context) {
	done := map[string]time.Time{}
	last := time.Now()
	t := time.NewTicker(signOutSweepEvery)
	defer t.Stop()
	for {
		// From the last read that worked: a long outage must not hide a sign-out.
		if now := time.Now(); h.sweepSignOuts(ctx, done, last.Add(-signOutSweepBack)) {
			last = now
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sweepSignOuts drops the keys of users who signed out everywhere and have not
// signed in again. done holds the sign-outs dealt with already. It returns false
// if the record, or somebody's sessions, could not be read.
func (h *Handler) sweepSignOuts(ctx context.Context, done map[string]time.Time, since time.Time) bool {
	ctx, cancel := context.WithTimeout(ctx, signOutSweepEvery)
	defer cancel()
	outs, err := h.storage.SignOuts(ctx, since)
	if err != nil {
		slog.Warn("sign-out sweep: cannot read the record", "error", err)
		return false
	}
	complete := true
	maps.DeleteFunc(done, func(userID string, _ time.Time) bool { _, ok := outs[userID]; return !ok })
	for userID, at := range outs {
		if done[userID].Equal(at) {
			continue
		}
		sessions, err := h.storage.ListUserSessions(ctx, userID)
		if err != nil {
			slog.Warn("sign-out sweep: cannot list sessions; trying again", "user_id", userID, "error", err)
			complete = false
			continue
		}
		if len(sessions) == 0 {
			h.unloadUserVaultKeys(ctx, userID)
		}
		done[userID] = at
	}
	return complete
}
