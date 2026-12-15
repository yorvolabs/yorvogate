package gate

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/yorvolabs/yorvogate/internal/scope"
)

const (
	// removalGrace is how long a removal waits after the expiry for the scope's requests in flight to
	// end: a create Docker had accepted then has an object to find, and a stream that ignores its end
	// is cut.
	removalGrace = 30 * time.Second
	// removalBackoff is the longest wait between a removal's passes.
	removalBackoff = 60 * time.Second
)

// removalRetry is the first wait between a removal's passes; each next is twice the last, up to
// removalBackoff. A variable, for the tests.
var removalRetry = time.Second

// removalKinds are what a removal removes, in this order: containers first, so the networks and
// volumes they held are free.
var removalKinds = []string{"container", "network", "volume"}

// Removals remove expired scopes' containers, networks and volumes, where the scope's file asks for
// it (on_expiry: remove) and its listener allows it (expiry_removal). One removal per scope,
// whichever listeners serve it. Nothing a client sent is replayed: each object is listed by the
// scope's owner label and checked again before YorvoGate's own Docker client removes it.
type Removals struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu   sync.Mutex
	runs map[string]*removal
	// Closed at each change of a removal's phase, then made again (the scope status waits on it)
	next chan struct{}
}

// removal is one scope's: its phase (expired: waiting for its requests; removing; retrying;
// removed; stopped), and what was left at its last pass.
type removal struct {
	listener string
	phase    string
	left     int
}

// NewRemovals are the process's removals, ended with ctx.
func NewRemovals(ctx context.Context) *Removals {
	ctx, cancel := context.WithCancel(ctx)

	return &Removals{ctx: ctx, cancel: cancel, runs: map[string]*removal{}, next: make(chan struct{})}
}

// UseRemovals has the gate's scopes removed at their expiry where they ask for it, and its scope
// status tell how their removals go.
func (g *Gate) UseRemovals(r *Removals) {
	g.removals = r
}

// Wait waits for the removals to end, after ctx is done.
func (r *Removals) Wait() {
	r.wg.Wait()
}

// Progress is a scope's removal: its phase and what was left at its last pass; false when there's
// none.
func (r *Removals) Progress(name string) (phase string, left int, changed <-chan struct{}, ok bool) {
	if r == nil {
		return "", 0, nil, false
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	x, ok := r.runs[name]
	if !ok {
		return "", 0, r.next, false
	}

	return x.phase, x.left, r.next, true
}

func (r *Removals) set(x *removal, phase string, left int) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if x.phase == phase && x.left == left {
		return
	}

	x.phase, x.left = phase, left
	close(r.next)
	r.next = make(chan struct{})
}

// StartRemovals starts a removal for each of the listener's expired scopes that asks for one and has
// none. It forgets the ended removals of scopes the listener no longer has (their files were removed,
// or refused), and the stopped ones that may go on again.
func (g *Gate) StartRemovals() {
	r := g.removals
	if r == nil || g.scopes == nil {
		return
	}

	names, _, err := g.scopes.Scopes()
	if err != nil {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	for name, x := range r.runs {
		if x.listener != g.listener.Name || (x.phase != "removed" && x.phase != "stopped") {
			continue
		}

		// A stopped removal that may go on again starts again below, as a restart would start it
		if _, err := g.scopes.Get(name); err != nil {
			delete(r.runs, name)
		} else if _, due := g.removable(name); due && x.phase == "stopped" {
			delete(r.runs, name)
		}
	}

	for _, name := range names {
		if _, ok := r.runs[name]; ok {
			continue
		}

		if _, ok := g.removable(name); !ok {
			continue
		}

		x := &removal{listener: g.listener.Name, phase: "expired"}
		r.runs[name] = x

		r.wg.Go(func() { g.remove(name, x) })
	}
}

// removable is the scope, while its removal may go on: its listener still allows it, and its file
// still asks for it and has it expired.
func (g *Gate) removable(name string) (*scope.Scope, bool) {
	view, ok := g.now()
	if !ok || !view.listener.ExpiryRemoval {
		return nil, false
	}

	s, err := view.scopes.Get(name)
	if err != nil || !s.Removes() || !s.Expired(clock()) {
		return nil, false
	}

	return s, true
}

// remove removes a scope's objects: once its requests in flight have ended (removalGrace after its
// expiry at most), pass after pass until none is left, waiting longer between them (a network
// another scope's container still uses stays, and is tried again). It stops when the removal may no
// longer go on.
func (g *Gate) remove(name string, x *removal) {
	r := g.removals
	log := g.log.With("scope", name)

	for {
		s, ok := g.removable(name)
		if !ok {
			r.set(x, "stopped", x.left)

			return
		}

		if g.requests.of(name) == 0 || !clock().Before(s.Expires().Add(removalGrace)) {
			break
		}

		if !r.sleep(100 * time.Millisecond) {
			return
		}
	}

	wait := removalRetry

	for {
		err := g.registry.StartRemoval(name)
		if err == nil {
			r.set(x, "removing", x.left)

			var removed map[string]int

			removed, err = g.pass(name, x)
			if errors.Is(err, errStopped) {
				r.set(x, "stopped", x.left)

				return
			}

			if err == nil && x.left == 0 {
				r.set(x, "removed", 0)
				log.Info("scope removed", "containers", removed["container"], "networks", removed["network"], "volumes", removed["volume"])

				return
			}
		}

		r.set(x, "retrying", x.left)

		fields := []any{"left", x.left, "retry_in", wait.String()}
		if err != nil {
			fields = append(fields, "error", err.Error())
		}

		log.Warn("scope removal", fields...)

		if !r.sleep(wait) {
			return
		}

		wait = min(2*wait, removalBackoff)
	}
}

// errStopped is a pass that stopped because the removal may no longer go on.
var errStopped = errors.New("the removal may no longer go on")

// pass removes what's the scope's, kind by kind, then lists again: what's left is x.left.
func (g *Gate) pass(name string, x *removal) (map[string]int, error) {
	s, ok := g.removable(name)
	if !ok {
		return nil, errStopped
	}

	version, err := g.removalVersion()
	if err != nil {
		return nil, err
	}

	removed, failed := map[string]int{}, 0

	for _, kind := range removalKinds {
		var found []listed

		// Only what names each: a scope chooses how large its labels are
		err := g.docker.labeled(g.removals.ctx, version, kind, s.Owner.Key, s.Owner.Value, nil, func(o listed) {
			if removableBy(s, kind, o) {
				found = append(found, listed{ID: o.ID, Name: o.Name})
			}
		})
		if err != nil {
			return removed, err
		}

		for _, o := range found {
			// Checked again before each: a reload may have stopped the removal, or changed whose it is
			if s, ok = g.removable(name); !ok {
				return removed, errStopped
			}

			// With the labels it has now
			labels, there, err := g.docker.labels(g.removals.ctx, version, kind, o.ID)
			if o.Labels = labels; err == nil && (!there || !removableBy(s, kind, o)) {
				continue
			}

			if err == nil {
				err = g.docker.remove(g.removals.ctx, version, kind, o.ID)
			}

			if err != nil {
				failed++
				g.metrics.add("yorvogate_expiry_removals_total", labelsOf("kind", kind, "result", "failed"), 1)
				g.log.Warn("not removed", "scope", name, "kind", kind, "id", o.ID, "name", o.Name, "by", "expiry", "error", err.Error())

				continue
			}

			removed[kind]++
			g.metrics.add("yorvogate_expiry_removals_total", labelsOf("kind", kind, "result", "removed"), 1)
			g.log.Info("removed", "scope", name, "kind", kind, "id", o.ID, "name", o.Name, "by", "expiry")
		}
	}

	// Listed again: a create that raced the expiry, or what failed, is left
	left := 0

	for _, kind := range removalKinds {
		err := g.docker.labeled(g.removals.ctx, version, kind, s.Owner.Key, s.Owner.Value, nil, func(o listed) {
			if removableBy(s, kind, o) {
				left++
			}
		})
		if err != nil {
			return removed, err
		}
	}

	g.removals.set(x, x.phase, left)

	return removed, nil
}

// removableBy tells whether a removal of the scope's may remove an object: one the scope itself
// could have removed (owned), that carries no other scope's owner label, and whose name is the
// scope's. Narrower than owned, never wider.
func removableBy(s *scope.Scope, kind string, o listed) bool {
	named := s.Names(o.Name)
	if kind == "container" {
		named = s.NamesContainer(o.Name)
	}

	return (&scoped{scope: s}).owned(&object{ID: resolvedID(o.ID), Name: o.Name, Labels: o.Labels}) && named
}

// removalVersion is the API version a removal asks Docker with: the newest both serve.
func (g *Gate) removalVersion() (string, error) {
	view, _ := g.now()

	daemon, err := g.defaults.current(view.config)
	if err != nil {
		return "", err
	}

	lowest, highest := view.config.Versions()
	if daemon.apiMax == "" {
		return lowest.String(), nil
	}

	return clamp(daemon.apiMax, highest), nil
}

// sleep waits, false when the removals end first.
func (r *Removals) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-t.C:
		return true
	case <-r.ctx.Done():
		return false
	}
}
