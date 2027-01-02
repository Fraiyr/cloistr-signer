package relayaddr

import (
	"errors"
	"log/slog"
	"strings"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
)

// refusal is a relay's answer that it does not take an event. Printed, it gives
// the machine-readable prefix only: the rest is the relay's free text.
type refusal struct{ text string }

func (r *refusal) Error() string {
	return "relay refused: " + shorten.Reason(strings.TrimPrefix(r.text, okFalse))
}

const okFalse = "msg: " // how go-nostr begins the error for an OK false

// Refused makes the error of a publish or a sign-in to a relay fit for logs and
// for passing on. Every such error goes through it. Other errors stay as they are.
// "duplicate" is no error: the relay has the event.
func Refused(err error) error {
	if err == nil || !strings.HasPrefix(err.Error(), okFalse) {
		return err
	}
	if strings.HasPrefix(strings.ToLower(err.Error()), okFalse+"duplicate:") {
		return nil
	}
	return &refusal{text: err.Error()}
}

// Text is an error's full text, with the relay's own words, for deciding what to
// do next. It is not for logs.
func Text(err error) string {
	var r *refusal
	if errors.As(err, &r) {
		return r.text
	}
	return err.Error()
}

// ForGood reports whether a relay refused an event in a way that trying again does
// not change.
func ForGood(err error) bool {
	var r *refusal
	if !errors.As(err, &r) {
		return false
	}
	text := strings.ToLower(strings.TrimPrefix(r.text, okFalse))
	return strings.HasPrefix(text, "blocked:") || strings.HasPrefix(text, "invalid:")
}

// notices replaces go-nostr's default, which logs a NOTICE whole.
func notices(relay string) nostr.RelayOption {
	return nostr.WithNoticeHandler(func(notice string) {
		slog.Info("relay notice", "relay_host", relay, "reason", shorten.Reason(notice))
	})
}
