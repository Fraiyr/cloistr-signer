package signer

import (
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/nbd-wtf/go-nostr"
)

// Some of our pages ask a person to confirm an action with their key, such as an
// account recovery. Such a proof is made on that page, by whoever holds the key,
// and nowhere else. It carries ConfirmTag with the action's name; the page's
// server requires that, and this signer signs no event with the tag.

// ConfirmTag is the tag name, ConfirmRecovery its value for an account recovery.
const (
	ConfirmTag      = "cloistr-confirm"
	ConfirmRecovery = "recover-account"
)

var errConfirmProof = errors.New("a confirmation is made on the page that asks for it only")

// IsConfirmProof reports whether tags mark a confirmation, of whatever action.
func IsConfirmProof(tags nostr.Tags) bool {
	return slices.ContainsFunc(tags, func(t nostr.Tag) bool { return len(t) > 0 && t[0] == ConfirmTag })
}

// IsRecoveryProof reports whether tags mark the confirmation of a recovery.
func IsRecoveryProof(tags nostr.Tags) bool {
	return slices.ContainsFunc(tags, func(t nostr.Tag) bool {
		return len(t) >= 2 && t[0] == ConfirmTag && t[1] == ConfirmRecovery
	})
}

// refuseForwardedConfirmProof checks an event that is passed on as text for an
// upstream signer to parse. That one may read the text differently from us (a
// repeated "tags" field), so the tag name counts wherever it stands.
func refuseForwardedConfirmProof(params []string) error {
	for _, p := range params {
		dec := json.NewDecoder(strings.NewReader(p))
		for {
			tok, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return errors.New("invalid event")
			}
			if s, ok := tok.(string); ok && s == ConfirmTag {
				return errConfirmProof
			}
		}
	}
	return nil
}
