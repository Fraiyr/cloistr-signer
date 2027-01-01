// Package logsafe sets the signer's one log handler: the shared one of
// cloistr-common, which cleans every line, with the signer's own fields.
package logsafe

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"regexp"

	shared "git.aegis-hq.xyz/coldforge/cloistr-common/logsafe"
	"github.com/redis/go-redis/v9"
)

// never are the signer's own fields that no line holds: what an app or a passkey
// is called, and the tag that names a page.
var never = []string{"app", "app_name", "cred_name", "d_tag", "tags"}

// vaultTokens are key store tokens anywhere in a line; the shared handler knows
// them only behind a word like "token". It has shortened some parts already,
// hence the dots. In JSON a line break before the old form is an escaped letter.
var (
	vaultTokens    = regexp.MustCompile(`hv[sbr]\.[A-Za-z0-9_.-]+`)
	oldVaultTokens = regexp.MustCompile(`(\b|\\[nrt])s\.([A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]+\.\.\.[A-Za-z0-9_-]*)`)
)

// noVaultTokens cleans finished lines: slog writes each with a single call.
type noVaultTokens struct{ w io.Writer }

func (n noVaultTokens) Write(line []byte) (int, error) {
	clean := vaultTokens.ReplaceAll(line, []byte("<token>"))
	clean = oldVaultTokens.ReplaceAll(clean, []byte("${1}<token>"))
	if _, err := n.w.Write(clean); err != nil {
		return 0, err
	}
	return len(line), nil
}

// New returns the logger production uses.
func New(w io.Writer, level slog.Leveler) *slog.Logger {
	return slog.New(shared.New(noVaultTokens{w}, level, never...))
}

// Install makes it the default at the level LOG_LEVEL names. The standard
// library's log (an HTTP panic, a relay's notice) follows slog's default by
// itself; the cache library prints to stderr unless told otherwise.
func Install(w io.Writer, logLevel string) {
	level, err := shared.Level(logLevel)
	l := New(w, level)
	slog.SetDefault(l)
	redis.SetLogger(redisLog{l})
	if err != nil {
		l.Warn("log level not understood", "error", err)
	}
}

type redisLog struct{ l *slog.Logger }

func (r redisLog) Printf(_ context.Context, format string, v ...any) {
	r.l.Warn(fmt.Sprintf(format, v...), "from", "redis")
}
