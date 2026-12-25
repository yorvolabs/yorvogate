package main

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/gate"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

// How long one scope's containers may take to check, and how long after a check that failed the next one
// may be made. Variables, for tests.
var (
	egressTimeout = time.Minute
	egressAgain   = 30 * time.Second
)

// egressFree is a scope that may have no way out: its owner label.
type egressFree struct{ listener, scope, key, value string }

// egressReport warns, once for each scope that has just become egress-free, of its running containers
// on a network that isn't internal: they keep their way out until they're disconnected or recreated. It
// asks Docker, so it runs apart: a Docker that hangs holds up nothing else. One check runs at a time,
// and one that failed is made again.
type egressReport struct {
	docker *gate.Docker
	log    *slog.Logger
	// The scopes that are egress-free now, the last scan's
	next chan []egressFree
}

func newEgressReport(docker *gate.Docker, log *slog.Logger) *egressReport {
	return &egressReport{docker: docker, log: log, next: make(chan []egressFree, 1)}
}

// scanned takes the scopes that are egress-free as a scan found them; it never waits. Only the main
// loop calls it.
func (e *egressReport) scanned(c *config.Config, registry *scope.Registry) {
	var now []egressFree

	for _, l := range c.Listeners {
		if l.Mode != config.Scoped {
			continue
		}

		store := registry.Store(l.Name)
		names, _, err := store.Scopes()
		if err != nil {
			continue
		}

		for _, name := range names {
			if s, err := store.Get(name); err == nil && (s.Egress == "none" || l.Containers.Egress == "none") {
				now = append(now, egressFree{l.Name, name, s.Owner.Key, s.Owner.Value})
			}
		}
	}

	// In place of one not taken yet
	select {
	case <-e.next:
	default:
	}

	e.next <- now
}

// run checks what scanned gives, until the context ends. What was checked, and what was said, are its
// own.
func (e *egressReport) run(ctx context.Context) {
	// What was said of each scope that isn't checked yet, so a check made again doesn't repeat it
	said := map[egressFree]map[string]bool{}
	checked := map[egressFree]bool{}
	failed := map[egressFree]time.Time{}

	for {
		var now []egressFree

		select {
		case <-ctx.Done():
			return
		case now = <-e.next:
		}

		// One that isn't egress-free any more is checked again if it becomes so
		gone := func(s egressFree) bool { return !slices.Contains(now, s) }
		maps.DeleteFunc(checked, func(s egressFree, _ bool) bool { return gone(s) })
		maps.DeleteFunc(failed, func(s egressFree, _ time.Time) bool { return gone(s) })
		maps.DeleteFunc(said, func(s egressFree, _ map[string]bool) bool { return gone(s) })

		for _, s := range now {
			if checked[s] || time.Since(failed[s]) < egressAgain {
				continue
			}

			if said[s] == nil {
				said[s] = map[string]bool{}
			}

			once := func(what, warning string, fields ...any) {
				if !said[s][what] {
					said[s][what] = true
					e.log.Warn("egress: none", append([]any{"listener", s.listener, "scope", s.scope, "warning", warning}, fields...)...)
				}
			}

			asking, cancel := context.WithTimeout(ctx, egressTimeout)
			leaks, err := gate.EgressLeaks(asking, e.docker, config.Lowest.String(), s.key, s.value)

			cancel()

			if ctx.Err() != nil {
				return
			}

			for _, leak := range leaks {
				once(leak, "a running container is on a network that isn't internal, and keeps its way out until it's disconnected or recreated", "container", leak)
			}

			if err != nil {
				once("error", "its running containers couldn't be checked, which is tried again: "+err.Error())

				failed[s] = time.Now()

				continue
			}

			checked[s] = true
			delete(said, s)
		}
	}
}
