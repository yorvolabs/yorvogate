package gate

import (
	"cmp"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"
)

// Refused lines are limited, so a client can't push others' lines, and its own trail, out of the log:
// each client (a scope; without one, a source on a listener) gets some lines a minute for each code, so
// that many cheap refusals don't hide the one that matters, and some in all, a small part of what all
// clients get together. The rest are counted, and each client's count is logged. Refusals of a scope
// past its limits, and those that are no scope's, have a limiter of their own each. The refusal itself is never limited, nor is its metric.
const (
	refusedLinesPerCode   = 10
	refusedLinesPerClient = 60
	// The clients whose dropped lines are told each by name; the others' are told together
	refusedReports = 20
)

// refusedClient is who a refused line is about.
type refusedClient struct{ scope, listener, source string }

type refusedCount struct {
	logged, dropped int
	codes           map[Code]int
}

type refusedLimiter struct {
	perClient int

	mu      sync.Mutex
	window  time.Time
	total   int
	clients map[refusedClient]*refusedCount
	// Dropped lines of clients there was no room to tell apart
	others int
}

func newRefusedLimiter(perClient int) *refusedLimiter {
	return &refusedLimiter{perClient: perClient, clients: map[refusedClient]*refusedCount{}}
}

// droppedLines is how many of a client's refused lines were dropped in a minute.
type droppedLines struct {
	refusedClient
	n int
}

// allow tells whether a line may be logged now. When a new minute starts, it gives what the last one
// dropped, to be logged once.
func (l *refusedLimiter) allow(who refusedClient, code Code, now time.Time) (bool, []droppedLines) {
	l.mu.Lock()
	defer l.mu.Unlock()

	var before []droppedLines
	if minute := now.Truncate(time.Minute); !minute.Equal(l.window) {
		before = l.take()
		l.window, l.total = minute, 0
		clear(l.clients)
	}

	c := l.clients[who]
	if c == nil && len(l.clients) < authSources {
		c = &refusedCount{codes: map[Code]int{}}
		l.clients[who] = c
	}

	if c == nil {
		// No room to tell it apart: it may not take the lines of those who are
		l.others++

		return false, before
	}

	if l.total >= authLinesGlobal || c.logged >= l.perClient || c.codes[code] >= refusedLinesPerCode {
		c.dropped++

		return false, before
	}

	l.total++
	c.logged++
	c.codes[code]++

	return true, before
}

// take gives what was dropped, the clients with the most first, and forgets it. Held l.mu.
func (l *refusedLimiter) take() []droppedLines {
	var all []droppedLines

	for who, c := range l.clients {
		if c.dropped > 0 {
			all = append(all, droppedLines{who, c.dropped})
			c.dropped = 0
		}
	}

	slices.SortFunc(all, func(a, b droppedLines) int {
		return cmp.Or(b.n-a.n, cmp.Compare(a.scope, b.scope), cmp.Compare(a.listener, b.listener), cmp.Compare(a.source, b.source))
	})

	rest := l.others
	l.others = 0

	for _, d := range all[min(len(all), refusedReports):] {
		rest += d.n
	}

	all = all[:min(len(all), refusedReports)]
	if rest > 0 {
		all = append(all, droppedLines{n: rest})
	}

	return all
}

// flush gives what the minute before now dropped, once, when no line came since to give it.
func (l *refusedLimiter) flush(now time.Time) []droppedLines {
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Truncate(time.Minute).Equal(l.window) {
		return nil
	}

	return l.take()
}

// logDropped logs what a minute dropped, a line for each client.
func logDropped(log *slog.Logger, all []droppedLines) {
	for _, d := range all {
		fields := []any{"log_version", LogVersion, "dropped", d.n}

		if d.scope != "" {
			fields = append(fields, "scope", d.scope)
		} else if d.source != "" {
			fields = append(fields, "listener", d.listener, "source", d.source)
		}

		log.Warn("refused lines dropped", fields...)
	}
}

// logRefused logs a request's refusal, within the limits, as the scope's if it's one's.
func (g *Gate) logRefused(entry *slog.Logger, r *http.Request, scope string, code Code, fields ...any) {
	who := refusedClient{scope: scope}
	if scope == "" {
		who = refusedClient{listener: g.listener.Name, source: sourceKey(source(r))}
	} else {
		entry = entry.With("scope", scope)
	}

	write, before := g.metrics.refusedLogged(who, code, time.Now())
	logDropped(g.log, before)

	if write {
		entry.Warn("refused", fields...)
	}
}
