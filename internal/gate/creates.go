package gate

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// CreatesSettle is how long a create that ended without Docker's answer may still make its object: one
// Docker dropped, or one an earlier process sent before it stopped. Until then no scope is said to be
// removed. A variable, for the tests.
var CreatesSettle = removalGrace

// creating are the scopes' creates (of a container, a network or a volume) that Docker hasn't answered. A
// removal says a scope is removed only once there's none, so what one makes late is found.
//
// Docker finishes a create whose client went, so a create sent isn't cancelled with its client: it goes
// on until Docker answers, and holds its scope's request slot (limits.requests) until then.
type creating struct {
	started time.Time
	settle  time.Duration

	// Ends the creates whose clients went, when the process stops
	ctx    context.Context
	cancel context.CancelFunc

	mu sync.Mutex
	n  map[string]int
	// When a scope's create last ended without Docker's answer
	lost map[string]time.Time
	all  *inflight
}

func newCreating() *creating {
	ctx, cancel := context.WithCancel(context.Background())

	return &creating{started: time.Now(), settle: CreatesSettle, ctx: ctx, cancel: cancel, n: map[string]int{}, lost: map[string]time.Time{}, all: newInflight()}
}

// begin counts a scope's create in, and gives what counts it out: answered or not.
func (c *creating) begin(scope string) func(answered bool) {
	done := c.all.begin()

	c.mu.Lock()
	c.n[scope]++
	c.mu.Unlock()

	return func(answered bool) {
		c.mu.Lock()
		if c.n[scope]--; c.n[scope] == 0 {
			delete(c.n, scope)
		}

		for name, at := range c.lost {
			if time.Since(at) > c.settle {
				delete(c.lost, name)
			}
		}

		if !answered {
			c.lost[scope] = time.Now()
		}
		c.mu.Unlock()

		done()
	}
}

// unsettled is why a create of the scope's may still make an object; "" when none may.
func (c *creating) unsettled(scope string) string {
	c.mu.Lock()
	defer c.mu.Unlock()

	if n := c.n[scope]; n > 0 {
		return fmt.Sprintf("Docker hasn't answered %d of the scope's creates", n)
	}

	if at, ok := c.lost[scope]; ok && time.Since(at) < c.settle {
		return fmt.Sprintf("Docker ended a create of the scope's without an answer less than %v ago", c.settle)
	}

	if time.Since(c.started) < c.settle {
		return fmt.Sprintf("YorvoGate started less than %v ago, and a create sent before may still end", c.settle)
	}

	return ""
}

// createKey carries, in a forwarded create's context, whose it is.
type createKey struct{}

type create struct {
	scope string
	// Why it may no longer be sent (its scope expired since it was decided on), asked once it's counted
	refused func() *refusal
}

// createTransport sends scopes' creates to Docker as creating counts them, and any other request as it is.
type createTransport struct {
	http.RoundTripper

	creating *creating
}

func (t createTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c, ok := r.Context().Value(createKey{}).(create)
	if !ok {
		return t.RoundTripper.RoundTrip(r)
	}

	// Counted, then its expiry looked at again: a removal, which counts after the expiry, either finds
	// this one or this one finds the expiry
	end := t.creating.begin(c.scope)

	if refused := c.refused(); refused != nil {
		end(true)

		return nil, refused
	}

	release := heldOf(r.Context()).keep()

	// Docker's side ends with the process, not with the client
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	unhook := context.AfterFunc(t.creating.ctx, cancel)

	type answered struct {
		res *http.Response
		err error
	}

	got := make(chan answered, 1)

	go func() {
		res, err := t.RoundTripper.RoundTrip(r.WithContext(ctx))

		// Its headers say it's made, or that it isn't
		end(err == nil)
		release()

		got <- answered{res, err}
	}()

	finish := func() {
		unhook()
		cancel()
	}

	select {
	case a := <-got:
		if a.err != nil {
			finish()

			return nil, a.err
		}

		// The rest of the answer ends with the client, as any other's does
		left := context.AfterFunc(r.Context(), cancel)
		a.res.Body = endedBody{a.res.Body, func() { left(); finish() }}

		return a.res, nil
	case <-r.Context().Done():
		go func() {
			if a := <-got; a.err == nil {
				_ = a.res.Body.Close()
			}

			finish()
		}()

		return nil, r.Context().Err()
	}
}

// endedBody is an answer's body, told of its close.
type endedBody struct {
	io.ReadCloser

	closed func()
}

func (b endedBody) Close() error {
	err := b.ReadCloser.Close()
	b.closed()

	return err
}

// Drain waits until Docker has answered every create of the scopes', or the context ends, then ends those
// it hasn't: the process stops.
func (u *Upstream) Drain(ctx context.Context) {
	_ = u.creating.all.wait(ctx)
	u.creating.cancel()
}
