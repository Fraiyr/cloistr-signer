// Package logsafe sets the signer's one log handler: the shared one of
// cloistr-common, which cleans every line, with the signer's own fields.
package logsafe

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	shared "git.aegis-hq.xyz/coldforge/cloistr-common/logsafe"
	"github.com/redis/go-redis/v9"
)

// never are the signer's own fields that no line holds: what an app or a passkey
// is called, and the tag that names a page.
var never = []string{"app", "app_name", "cred_name", "d_tag", "tags"}

// New returns the logger production uses.
func New(w io.Writer, level slog.Leveler) *slog.Logger {
	return slog.New(shared.New(w, level, never...))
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
