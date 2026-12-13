package gate

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
	"time"
)

// A list is read one entry at a time, and an entry is held until it's decided on and its client has
// read it. An answer a rule changes (an inspection, info) is held whole, as long. Small ones cost
// little however many are open. A large one needs its scope's only slot: so a scope holds one at once,
// whatever it asks Docker for and however much it leaves unread, and it waits for itself alone.
//
// One slot, not an amount of memory to share: how large an entry is isn't known until it's read, and
// several lists could each hold a part of what's left, none of them able to end.

// largeEntry is the most bytes of an entry, or of an answer, that are held without the slot (it's 1–2
// KiB, usually).
const largeEntry = 64 << 10

// largeWait is how long a request waits for its scope's slot; lookupWait, for the one its lookups need
// (below), less than a lookup has in all (Docker's client's timeout), so that it's told why.
var largeWait, lookupWait = 30 * time.Second, 20 * time.Second

// What a decision looks up is held while it decides: an object's labels are as large as its scope made
// them, and one scope may have many requests decided at once. So a large one needs a slot too, from a
// decision's first until it has decided, since what it found first is kept while it looks up the next.
// It's another slot than the one above, which a client may hold for as long as it doesn't read: this
// one no client can hold. A request that has both took that one first (a network's inspection, whose
// containers are looked up), so two never wait for each other.

// largeSlots are a listener's scopes' slots, by the scope's name: one that's here is taken, and its
// channel is closed once it's given back.
type largeSlots struct {
	mu    sync.Mutex
	taken map[string]chan struct{}
	// How long one is waited for, and what a request that waited in vain is told
	wait func() time.Duration
	busy string
}

func newLargeSlots() *largeSlots {
	return &largeSlots{
		taken: map[string]chan struct{}{}, wait: func() time.Duration { return largeWait },
		busy: "another request of this scope's holds over %d bytes of what Docker answered, and only one does at once: read that answer to its end, or close it",
	}
}

func newLookupSlots() *largeSlots {
	return &largeSlots{
		taken: map[string]chan struct{}{}, wait: func() time.Duration { return lookupWait },
		busy: "other requests of this scope's are decided on with objects Docker describes in over %d bytes, and only one is at once: try again",
	}
}

// of is a scope's slot, the one that asks: whose the entry is isn't known before it's read.
func (l *largeSlots) of(scope string) *largeSlot { return &largeSlot{slots: l, scope: scope} }

// largeSlot is a scope's slot. A nil one is always free: for the gate's own lists, which no client
// keeps waiting and which mustn't wait for one (a removal at a scope's expiry, the operator's status).
//
// It's one request's, which reads one thing at a time: what it reads while it holds the slot (info's
// counts, for an answer it holds) needs no other, or it would wait for itself.
type largeSlot struct {
	slots *largeSlots
	scope string
	held  bool
	// Gives it back, when it's kept (keep)
	give func()
}

// keep takes the slot for what the request does until drop.
func (l *largeSlot) keep(ctx context.Context) error {
	if l == nil || l.held {
		return nil
	}

	give, err := l.take(ctx)
	l.give = give

	return err
}

// drop gives back a slot that's kept.
func (l *largeSlot) drop() {
	if l != nil && l.give != nil {
		l.give()
		l.give = nil
	}
}

// lookupKey carries a scope's request's slot for its lookups, in its decision's context.
type lookupKey struct{}

// take waits for the slot, and returns how to give it back (once; more is nothing).
func (l *largeSlot) take(ctx context.Context) (func(), error) {
	if l == nil || l.held {
		return func() {}, nil
	}

	late := time.NewTimer(l.slots.wait())
	defer late.Stop()

	for {
		l.slots.mu.Lock()

		taken := l.slots.taken[l.scope]
		if taken == nil {
			mine := make(chan struct{})
			l.slots.taken[l.scope] = mine
			l.slots.mu.Unlock()

			l.held = true

			return sync.OnceFunc(func() {
				l.held = false

				l.slots.mu.Lock()
				delete(l.slots.taken, l.scope)
				l.slots.mu.Unlock()
				close(mine)
			}), nil
		}

		l.slots.mu.Unlock()

		select {
		case <-taken:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-late.C:
			r := refuse(http.StatusTooManyRequests, CodeScopeLargeEntry, nowhere, nothingAllowed,
				l.slots.busy, largeEntry)
			r.retryAfter = 1

			return nil, r
		}
	}
}

// answerRule is the change a rule makes to one object's answer, and the slot a large one is held with.
type answerRule struct {
	change func([]byte) ([]byte, error)
	large  *largeSlot
}

// apply reads an answer whole, within maxAnswer, and gives it changed, its length known. A large one
// takes the slot before more of it is read, and gives it back once it's closed: read by its client, or
// not to be.
func (a answerRule) apply(ctx context.Context, docker io.ReadCloser) (*heldAnswer, error) {
	defer docker.Close()

	var body bytes.Buffer
	if _, err := io.CopyN(&body, docker, largeEntry+1); err != nil && err != io.EOF {
		return nil, err
	}

	answer := &heldAnswer{give: func() {}}

	// However this ends without an answer, a fault in the rule included
	defer func() {
		if answer.Reader == nil {
			answer.give()
		}
	}()

	if body.Len() > largeEntry {
		give, err := a.large.take(ctx)
		if err != nil {
			return nil, err
		}

		answer.give = give
	}

	changed, err := a.rest(&body, docker)
	if err != nil {
		return nil, err
	}

	answer.Reader = bytes.NewReader(changed)

	return answer, nil
}

// rest reads the rest of an answer, and changes it.
func (a answerRule) rest(body *bytes.Buffer, docker io.Reader) ([]byte, error) {
	if _, err := body.ReadFrom(io.LimitReader(docker, maxAnswer+1-int64(body.Len()))); err != nil {
		return nil, err
	}

	if int64(body.Len()) > maxAnswer {
		return nil, answerTooLarge("over %d bytes", maxAnswer)
	}

	return a.change(body.Bytes())
}

// heldAnswer is an answer held until its client has read it.
type heldAnswer struct {
	*bytes.Reader
	give func()
}

func (h *heldAnswer) Close() error {
	h.give()

	return nil
}
