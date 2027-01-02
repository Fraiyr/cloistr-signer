// Package shorten cuts identifiers down for logs and labels. Use it instead of
// slicing them.
package shorten

import "strings"

// ID returns the first 16 bytes of s followed by "...", or s when it is no longer
// than that.
func ID(s string) string {
	if len(s) <= 16 {
		return s
	}
	return s[:16] + "..."
}

// Tail returns at most the last n bytes of s.
func Tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// To returns at most the first n bytes of s.
func To(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Reason returns the machine-readable prefix of a reason that another server or
// signer gave ("blocked" of "blocked: no posts by alice"), and "other" when there
// is none. The rest is free text and may name a person, so it is not for logs.
func Reason(s string) string {
	prefix, _, found := strings.Cut(s, ":")
	if !found || prefix == "" || len(prefix) > 32 {
		return "other"
	}
	for _, r := range prefix {
		if (r < 'a' || r > 'z') && r != '-' {
			return "other"
		}
	}
	return prefix
}
