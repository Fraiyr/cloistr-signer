package proxy

import (
	"errors"
	"strings"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
)

// upstreamError is an error another signer answered with. Printed, it gives the
// machine-readable prefix only: the rest is that signer's free text.
type upstreamError struct{ text string }

func (e *upstreamError) Error() string { return "upstream error: " + shorten.Reason(e.text) }

// ClientText is the text of err for the client whose request failed: with the
// upstream signer's own words, which are for the client and not for our logs.
func ClientText(err error) string {
	var e *upstreamError
	if !errors.As(err, &e) {
		return err.Error()
	}
	return strings.Replace(err.Error(), e.Error(), "upstream error: "+e.text, 1)
}
