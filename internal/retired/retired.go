// Package retired refuses retired endpoints inside the signer itself.
//
// The edge proxy blocks the same paths (Atlas nginx_proxy:
// cloistr_edge_retired_paths and cloistr_edge_retired_subtrees), but a
// request from inside the cluster never passes the edge. Keep this list and
// the Atlas list in agreement.
package retired

import (
	"net/http"
	"path"
	"strings"
)

// Paths are refused exactly (trailing slashes ignored); sub-paths and
// siblings are not.
var Paths = []string{
	"/web/api/login/nip07",
	"/web/api/register",
	"/web/api/settings/pubkey",
	"/web/api/approve",
	"/web/api/deny",
}

// Subtrees are refused with everything below them; /api/v1/tokens-x is not.
var Subtrees = []string{
	"/api/v1/policies",
	"/api/v1/tokens",
	"/api/v1/frost/dkg",
}

// FrostMigrateBPaths are retired in production only; staging keeps them open
// (SIGNER_OPEN_FROST_MIGRATE_B=true), as the edge does.
var FrostMigrateBPaths = []string{
	"/api/v1/keys/frost-migrate-b/init",
	"/api/v1/keys/frost-migrate-b/finalize",
}

// normalize is the path the router would act on: percent-decoded (net/http
// already decodes URL.Path, %2F included), with doubled slashes, "." and
// ".." resolved, and no trailing slash.
func normalize(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

// IsRetired reports whether a request path is retired.
func IsRetired(rawPath string, openFrostMigrateB bool) bool {
	p := normalize(rawPath)
	for _, r := range Paths {
		if p == r {
			return true
		}
	}
	if !openFrostMigrateB {
		for _, r := range FrostMigrateBPaths {
			if p == r {
				return true
			}
		}
	}
	for _, s := range Subtrees {
		if p == s || strings.HasPrefix(p, s+"/") {
			return true
		}
	}
	return false
}

// Middleware answers 404 for retired paths, for every method, before any
// route sees the request.
func Middleware(openFrostMigrateB bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsRetired(r.URL.Path, openFrostMigrateB) {
				http.NotFound(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
