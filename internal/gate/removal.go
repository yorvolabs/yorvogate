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
	// removalStops is how many of a scope's containers are stopped at once, and removalStop how long
	// each has to stop by itself, as "docker stop" gives it.
	removalStops = 8
	removalStop  = 10 * time.Second
)

// removalRetry is the first wait between a removal's passes; each next is twice the last, up to
// removalBackoff. A variable, for the tests.
var removalRetry = time.Second

// removalStopGrace is how long all of a scope's containers have to stop by themselves, from its removal's
// first pass on: a container stopped later is killed at once. A scope chooses how many it has, so a
// time for each would let it run on past its expiry. A variable, for the tests.
var removalStopGrace = 30 * time.Second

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
// removed; stopped), and what was left at its last pass (notCounted until one has ended).
type removal struct {
	listener string
	phase    string
	left     int
	// When its containers' time to stop by themselves ends; zero until its first pass. Its own goroutine's
	kill time.Time
}

// notCounted is what's left while it isn't known.
const notCounted = -1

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

// Progress is a scope's removal: its phase and what was left at its last pass (notCounted until one
// has ended); false when there's none.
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

	r.setLocked(x, phase, left)
}

// setLocked is set, with r.mu held.
func (r *Removals) setLocked(x *removal, phase string, left int) {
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
		} else if !due && x.phase == "removed" && g.startedBefore(name) && !g.registry.Unread(x.listener) {
			// Another file by now, which the record keeps expired
			r.setLocked(x, "stopped", 0)
			g.logStopped(name)
		}
	}

	for _, name := range names {
		if _, ok := r.runs[name]; ok {
			continue
		}

		if _, ok := g.removable(name); !ok {
			// A removal had started, and its record met another file of the scope's: one given a later
			// expiry, or removed and made again while YorvoGate didn't look
			if g.startedBefore(name) {
				r.runs[name] = &removal{listener: g.listener.Name, phase: "stopped"}
				g.logStopped(name)
			}

			continue
		}

		x := &removal{listener: g.listener.Name, phase: "expired", left: notCounted}
		r.runs[name] = x

		r.wg.Go(func() { g.remove(name, x) })
	}
}

// startedBefore tells whether a loaded scope's removal had started, by the state file's record.
func (g *Gate) startedBefore(name string) bool {
	_, err := g.scopes.Get(name)

	return err == nil && g.registry.Removing(name)
}

// stopped ends a removal that may no longer go on, and says so if it had started.
func (g *Gate) stopped(name string, x *removal) {
	g.removals.set(x, "stopped", x.left)

	if g.startedBefore(name) {
		g.logStopped(name)
	}
}

// logStopped says that a removal that had started doesn't go on, and what to do.
func (g *Gate) logStopped(name string) {
	if g.registry.Unread(g.listener.Name) {
		g.log.Warn("scope removal stopped", "scope", name, "reason", "its scopes folder can't be read now: nothing more is removed until it can")

		return
	}

	g.log.Warn("scope removal stopped", "scope", name, "reason", "a removal of this scope had started, and its file doesn't ask for it now (its expires hasn't passed, or on_expiry isn't remove): nothing more is removed, and the scope stays expired. For a new scope of this name, remove the file, wait until the scope's status is unknown, then write it again")
}

// removable is the scope, while its removal may go on: its listener still allows it, and its file
// still asks for it and has an expiry that has passed. The state file's record that a removal started
// isn't enough: it keeps the scope expired whatever its file says, and the file may be another scope's
// by now, with objects that were never to be removed.
func (g *Gate) removable(name string) (*scope.Scope, bool) {
	view, ok := g.now()
	if !ok || !view.listener.ExpiryRemoval {
		return nil, false
	}

	// What its file says now isn't known: it may have a later expiry, or be gone
	if view.registry.Unread(view.listener.Name) {
		return nil, false
	}

	s, err := view.scopes.Get(name)
	if err != nil || !s.Removes() || s.Expires().IsZero() || clock().Before(s.Expires()) {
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
			g.stopped(name, x)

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
	total := map[string]int{}
	waitingFor := ""

	for {
		// Before the pass: one made after it began isn't one it was sure to find
		unsettled := g.upstream.creating.unsettled(name)

		err := g.registry.StartRemoval(name)
		if err == nil {
			r.set(x, "removing", x.left)

			// Once: a pass that tries again gives them no more time
			if x.kill.IsZero() {
				x.kill = clock().Add(removalStopGrace)
			}

			var removed map[string]int

			removed, err = g.pass(name, x)
			for kind, n := range removed {
				total[kind] += n
			}

			if errors.Is(err, errStopped) {
				g.stopped(name, x)

				return
			}

			if err == nil && x.left == 0 && unsettled == "" {
				r.set(x, "removed", 0)
				log.Info("scope removed", "containers", total["container"], "networks", total["network"], "volumes", total["volume"])

				return
			}

			// Nothing's left, but a create may still make something: not removed yet
			if err == nil && x.left == 0 {
				if unsettled != waitingFor {
					log.Info("scope removal waits", "reason", unsettled)

					waitingFor = unsettled
				}

				if !r.settles(g.upstream.creating, name, wait) {
					return
				}

				wait = min(2*wait, removalBackoff)

				continue
			}
		}

		r.set(x, "retrying", x.left)

		fields := []any{"retry_in", wait.String()}
		if x.left != notCounted {
			fields = append(fields, "left", x.left)
		}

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

	removed := map[string]int{}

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

		// Networks and volumes one at a time, once every container of the pass is done with
		atOnce := 1
		if kind == "container" {
			atOnce = removalStops
		}

		if removed[kind], err = g.removeFound(name, version, kind, found, x.kill, atOnce); err != nil {
			return removed, err
		}
	}

	if now, ok := g.removable(name); ok {
		s = now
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

// removeFound removes the objects found of a kind, at most so many at once, and tells how many it did.
// One that fails is logged, and the others go on. Once the removal may no longer go on, or the process
// ends, no other is started, and those being removed are waited for.
func (g *Gate) removeFound(name, version, kind string, found []listed, kill time.Time, atOnce int) (int, error) {
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		removed int
		ended   error
	)

	for range min(atOnce, len(found)) {
		wg.Go(func() {
			for {
				mu.Lock()

				if ended != nil || len(found) == 0 {
					mu.Unlock()

					return
				}

				o := found[0]
				found = found[1:]

				mu.Unlock()

				done, err := g.removeOne(name, version, kind, o, kill)

				mu.Lock()

				if done {
					removed++
				}

				if err != nil && ended == nil {
					ended = err
				}

				mu.Unlock()
			}
		})
	}

	wg.Wait()

	return removed, ended
}

// removeOne removes an object that was listed, and tells whether it did: checked again first, since a
// reload may have stopped the removal (errStopped), or changed whose it is. A container has until kill,
// and removalStop at most, to stop by itself. Its error is one no other object is to be tried after.
func (g *Gate) removeOne(name, version, kind string, o listed, kill time.Time) (bool, error) {
	ctx := g.removals.ctx
	if ctx.Err() != nil {
		return false, ctx.Err()
	}

	s, ok := g.removable(name)
	if !ok {
		return false, errStopped
	}

	// With the labels it has now
	labels, there, err := g.docker.labels(ctx, version, kind, o.ID)
	if o.Labels = labels; err == nil && (!there || !removableBy(s, kind, o)) {
		return false, nil
	}

	if err == nil {
		err = g.docker.remove(ctx, version, kind, o.ID, max(0, min(removalStop, kill.Sub(clock()))))
	}

	if err != nil {
		g.metrics.add("yorvogate_expiry_removals_total", labelsOf("kind", kind, "result", "failed"), 1)
		g.log.Warn("not removed", "scope", name, "kind", kind, "id", o.ID, "name", o.Name, "by", "expiry", "error", err.Error())

		return false, nil
	}

	g.metrics.add("yorvogate_expiry_removals_total", labelsOf("kind", kind, "result", "removed"), 1)
	g.log.Info("removed", "scope", name, "kind", kind, "id", o.ID, "name", o.Name, "by", "expiry")

	return true, nil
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

// settles waits until none of a scope's creates may still make an object, or for d; false when the
// removals end first.
func (r *Removals) settles(c *creating, name string, d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end) && c.unsettled(name) != ""; {
		if !r.sleep(min(100*time.Millisecond, time.Until(end))) {
			return false
		}
	}

	return true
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
