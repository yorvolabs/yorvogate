package gate

import (
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// bodyReadTimeout bounds how long YorvoGate waits for the whole of a request body it checks (a
	// small JSON value): long enough for a slow link, short enough that a trickled body can't hold a
	// connection open indefinitely (slowloris).
	bodyReadTimeout atomicDuration
	// unreadTimeout bounds how long the rest of a body nobody will read holds its connection: a
	// request's that's refused, before it proved a scope too. The server reads such a rest before it
	// sends an answer, and on its own waits for it without an end.
	unreadTimeout atomicDuration
)

func init() {
	bodyReadTimeout.set(30 * time.Second)
	unreadTimeout.set(3 * time.Second)
}

// atomicDuration is a duration a test may change while requests are still ending.
type atomicDuration struct{ n atomic.Int64 }

func (d *atomicDuration) get() time.Duration  { return time.Duration(d.n.Load()) }
func (d *atomicDuration) set(v time.Duration) { d.n.Store(int64(v)) }

// arriving is a request's body while it comes over its connection. It always has a read deadline
// until it has ended, unless it's forwarded as it comes (forwarded). At its end the deadline goes: the
// server then reads on to notice a client that leaves, and a deadline passing would look like one, and
// cut an answer that takes long (a wait, logs, a pull).
type arriving struct {
	io.ReadCloser
	deadline func(time.Time) error
	// Held to set a deadline, so none is set once the body has ended
	mu    sync.Mutex
	ended bool
	// When it ends at the latest, once it's unwanted
	until atomic.Pointer[time.Time]
}

// arrives gives a request's body its deadline, before anything else is done with the request.
func arrives(w http.ResponseWriter, r *http.Request) *arriving {
	a := &arriving{ReadCloser: r.Body, deadline: http.NewResponseController(w).SetReadDeadline}

	if r.Body == nil || r.Body == http.NoBody {
		a.ended = true

		return a
	}

	r.Body = a
	a.within(unreadTimeout.get())

	return a
}

func (a *arriving) Read(p []byte) (int, error) {
	// Its reader gives each read a deadline of its own (newStalled)
	if until := a.until.Load(); until != nil {
		a.by(*until)
	}

	n, err := a.ReadCloser.Read(p)
	if err != nil {
		a.mu.Lock()
		a.ended = true

		// One that failed keeps its deadline: the server gives up on the rest at once
		if err == io.EOF {
			_ = a.deadline(time.Time{})
		}

		a.mu.Unlock()

		if err != io.EOF && a.until.Load() != nil {
			// It didn't stop arriving: it isn't wanted any more
			err = http.ErrBodyReadAfterClose
		}
	}

	return n, err
}

// unwanted is for a body whose rest nobody wants (Docker answered before it had it all): it all ends
// soon, however it's read. The server waits for a read under way before it writes an answer. It isn't
// ended at once: the connection to Docker goes with it, and Docker's answer may not be all read.
func (a *arriving) unwanted() {
	until := time.Now().Add(unreadTimeout.get())
	a.until.Store(&until)
	a.by(until)
}

// by gives what's left of the body until a time to arrive, or none.
func (a *arriving) by(at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.ended {
		_ = a.deadline(at)
	}
}

// within gives what's left of the body so long to arrive.
func (a *arriving) within(d time.Duration) { a.by(time.Now().Add(d)) }

// forwarded lets the body take as long as it does: a trusted client's.
func (a *arriving) forwarded() { a.by(time.Time{}) }
