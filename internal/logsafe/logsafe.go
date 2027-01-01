// Package logsafe is the one way log lines leave the signer. Its handler masks
// what a line must never hold, whoever wrote the line: names, e-mail addresses,
// tokens, passwords, whole keys and event ids, whole internet addresses, and
// the path and query of URLs. Callers should still not log such values; this is
// the net under them, also for errors that come from a library or a server.
package logsafe

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"github.com/redis/go-redis/v9"
)

// maxLen caps one masked string, so a foreign server's error page cannot fill
// the log.
const maxLen = 300

// idLen is how much of a key, an event id or a request id a line may hold.
const idLen = 8

// dropped are fields that never appear, whatever they hold.
var dropped = map[string]bool{
	"username": true, "user_name": true, "name": true, "display_name": true, "cred_name": true, "app": true,
	"email": true, "user_agent": true, "d_tag": true, "content": true,
	"password": true, "secret": true, "token": true, "cookie": true, "authorization": true,
}

// shortened are fields cut to idLen: a client or a random generator chose them.
var shortened = map[string]bool{"request_id": true, "event_id": true}

var (
	urlRe    = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9+.-]*)://[^\s"'<>\\]+`)
	emailRe  = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+`)
	bearerRe = regexp.MustCompile(`(?i)\b(bearer|basic|nostr)\s+[A-Za-z0-9+/_=.-]{16,}`)
	jwtRe    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*`)
	vaultRe  = regexp.MustCompile(`\b(hv[sbr]|s)\.[A-Za-z0-9_-]{20,}`)
	secretRe = regexp.MustCompile(`(?i)\b(password|passwd|secret|token)=[^\s&"']+`)
	bechRe   = regexp.MustCompile(`\b(nsec|ncryptsec|npub|nprofile|note|nevent|naddr)1[02-9ac-hj-np-z]{8,}`)
	hexRe    = regexp.MustCompile(`\b[0-9a-fA-F]{16,}\b(\.\.\.)?`)
	ipv4Re   = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	ipv6Re   = regexp.MustCompile(`[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}`)
)

// New returns the logger production uses: JSON lines through the mask.
func New(w io.Writer, level slog.Leveler) *slog.Logger {
	return slog.New(Wrap(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})))
}

// Install makes the masked logger the default. The standard library's log (an
// HTTP panic, a relay's notice) follows slog's default by itself; the cache
// library prints to stderr unless told otherwise.
func Install(w io.Writer, level slog.Leveler) {
	l := New(w, level)
	slog.SetDefault(l)
	redis.SetLogger(redisLog{l})
}

type redisLog struct{ l *slog.Logger }

func (r redisLog) Printf(_ context.Context, format string, v ...any) {
	r.l.Warn(fmt.Sprintf(format, v...), "from", "redis")
}

// Level reads LOG_LEVEL (debug, info, warn, error). Anything else is info.
func Level() slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(strings.TrimSpace(os.Getenv("LOG_LEVEL")))); err != nil {
		return slog.LevelInfo
	}
	return l
}

// Wrap puts the mask in front of next.
func Wrap(next slog.Handler) slog.Handler { return &handler{next: next} }

type handler struct{ next slog.Handler }

func (h *handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, Mask(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		if m, ok := maskAttr(a); ok {
			out.AddAttrs(m)
		}
		return true
	})
	return h.next.Handle(ctx, out)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &handler{next: h.next.WithAttrs(maskAttrs(attrs))}
}

func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{next: h.next.WithGroup(name)}
}

func maskAttrs(attrs []slog.Attr) []slog.Attr {
	out := make([]slog.Attr, 0, len(attrs))
	for _, a := range attrs {
		if m, ok := maskAttr(a); ok {
			out = append(out, m)
		}
	}
	return out
}

func maskAttr(a slog.Attr) (slog.Attr, bool) {
	key := strings.ToLower(a.Key)
	if dropped[key] {
		return slog.Attr{}, false
	}
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindGroup:
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(maskAttrs(v.Group())...)}, true
	case slog.KindString:
		s := v.String()
		if shortened[key] && len(s) > idLen {
			s = strings.ToValidUTF8(s[:idLen], "")
		}
		return slog.String(a.Key, Mask(s)), true
	case slog.KindAny:
		switch x := v.Any().(type) {
		case nil:
			return a, true
		case []string:
			masked := make([]string, len(x))
			for i, s := range x {
				masked[i] = Mask(s)
			}
			return slog.Any(a.Key, masked), true
		case error:
			return slog.String(a.Key, Mask(safeText(x))), true
		default:
			return slog.String(a.Key, Mask(safeText(x))), true
		}
	}
	return a, true
}

// safeText formats like fmt does, which also survives a nil pointer inside an
// error or a Stringer.
func safeText(x any) string { return fmt.Sprintf("%v", x) }

// Mask returns s without the values a log line must not hold.
func Mask(s string) string {
	s = urlRe.ReplaceAllStringFunc(s, maskURL)
	s = bearerRe.ReplaceAllString(s, "$1 [masked]")
	s = jwtRe.ReplaceAllString(s, "[token]")
	s = vaultRe.ReplaceAllString(s, "[token]")
	s = secretRe.ReplaceAllString(s, "$1=[masked]")
	s = bechRe.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasPrefix(m, "nsec") || strings.HasPrefix(m, "ncryptsec") {
			return "[secret key]"
		}
		i := strings.IndexByte(m, '1')
		return m[:i+1+idLen]
	})
	s = emailRe.ReplaceAllString(s, "[email]")
	s = hexRe.ReplaceAllStringFunc(s, func(m string) string {
		// A time in nanoseconds is digits only; a key of digits only does not
		// happen.
		if d := strings.TrimSuffix(m, "..."); len(d) < 32 && strings.Trim(d, "0123456789") == "" {
			return m
		}
		return m[:idLen]
	})
	s = ipv4Re.ReplaceAllStringFunc(s, maskIP)
	s = ipv6Re.ReplaceAllStringFunc(s, maskIP)
	if len(s) > maxLen {
		s = strings.ToValidUTF8(s[:maxLen], "") + "..."
	}
	return s
}

// maskURL keeps scheme and host. What follows names a person, a file or a
// secret; what stands before the host is a login.
func maskURL(u string) string {
	scheme, rest, _ := strings.Cut(u, "://")
	tail := ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		if len(rest) > i+1 {
			tail = "/..."
		}
		rest = rest[:i]
	} else if t := strings.TrimRight(rest, ":,;.)]"); t != rest && !strings.HasPrefix(rest, "[") {
		rest, tail = t, rest[len(t):]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	return scheme + "://" + rest + tail
}

// maskIP cuts a public address to its network: /24, or /48 for IPv6. Private
// and loopback addresses are the cluster's own.
func maskIP(m string) string {
	a, err := netip.ParseAddr(m)
	if err != nil {
		return m
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() {
		return m
	}
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return "[address]"
	}
	return p.String()
}
