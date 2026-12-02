package gate

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"time"
)

// An ask is a request a person may approve: one that breaks its listener's policy, and keeps within
// what the listener makes approvable. It's for that request only, by its key (requestKey): what the
// gate would forward, byte for byte. An approval runs it once.
type ask struct {
	ID       string
	Listener string
	Scope    string
	Endpoint string
	Key      string
	// The listener's policy it was asked under (config.Listener.PolicyDigest)
	Policy  string
	Effects Effects
	Asked   time.Time
	// Until when it may be answered, or (approved) used
	Expires time.Time
	State   string
	// Who decided: the admin socket's peer, and what they wrote of themselves (an annotation only)
	PeerUID *uint32
	By      string
	Decided time.Time
	// The first time a person was shown it, and by whom
	Shown        time.Time
	ShownPeerUID *uint32

	// Closed when it's decided
	decided chan struct{}
}

// An ask's states.
const (
	askPending  = "pending"
	askApproved = "approved"
	askDenied   = "denied"
	askUsed     = "used"
	askExpired  = "expired"
)

// maxAsks is how many asks the gate keeps, every listener's and scope's together.
const maxAsks = 256

var (
	errTooManyAsks = errors.New("too many asks")
	errNoAsk       = errors.New("no such ask")
	errAnswered    = errors.New("the ask was answered already, or expired")
)

// Approvals are the process's asks, every listener's: in memory only. A restart forgets them, so
// their requests are refused, and asked again.
type Approvals struct {
	mu    sync.Mutex
	byID  map[string]*ask
	byKey map[string]*ask
	now   func() time.Time
	// Told of each change of an ask (logged and counted)
	changed func(a ask, event string, fields ...any)
	// Told of each new ask, under the lock: it mustn't wait (a webhook's post, in the background)
	posted func(a ask)
	// The keys' secret: random, made at start and never written, so a key (logged, and shown on
	// the admin socket) can't be recomputed from what's guessable of a request, its registry
	// credentials included
	secret []byte
}

// NewApprovals is an empty set of asks.
func NewApprovals() *Approvals {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)

	return &Approvals{byID: map[string]*ask{}, byKey: map[string]*ask{}, now: time.Now, changed: func(ask, string, ...any) {}, secret: secret}
}

// Notify has each change of an ask told (an event: asked, shown, approved, denied, used, expired,
// too-many).
func (a *Approvals) Notify(changed func(a ask, event string, fields ...any)) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.changed = changed
}

// expire marks what's past its lifetime expired, and forgets what's been over for a lifetime.
func (a *Approvals) expire() {
	now := a.now()

	for id, x := range a.byID {
		if (x.State == askPending || x.State == askApproved) && !now.Before(x.Expires) {
			a.end(x, askExpired)
			a.changed(*x, "expired")
		}

		if x.State != askPending && x.State != askApproved && now.Sub(x.Expires) > time.Hour {
			delete(a.byID, id)

			if a.byKey[x.Key] == x {
				delete(a.byKey, x.Key)
			}
		}
	}
}

// asked returns the ask of a request: the one of its key, if one is pending, approved or denied, or a
// new one. A scope has at most pending asks waiting, and the gate maxAsks.
func (a *Approvals) asked(listener, scope, endpoint, key, policy string, effects Effects, lifetime time.Duration, pending int) (ask, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.expire()

	if x, ok := a.byKey[key]; ok && x.State != askUsed && x.State != askExpired {
		return *x, nil
	}

	waiting, live := 0, 0
	for _, x := range a.byID {
		if x.State == askPending || x.State == askApproved {
			live++

			if x.Listener == listener && x.Scope == scope && x.State == askPending {
				waiting++
			}
		}
	}

	if waiting >= pending || live >= maxAsks {
		a.changed(ask{Listener: listener, Scope: scope, Endpoint: endpoint, Key: key}, "too-many")

		return ask{}, errTooManyAsks
	}

	now := a.now()
	x := &ask{
		ID: newAskID(), Listener: listener, Scope: scope, Endpoint: endpoint, Key: key, Policy: policy, Effects: effects,
		Asked: now, Expires: now.Add(lifetime), State: askPending, decided: make(chan struct{}),
	}
	a.byID[x.ID], a.byKey[key] = x, x
	a.changed(*x, "asked")

	if a.posted != nil {
		a.posted(*x)
	}

	return *x, nil
}

// end moves an ask to a state; one leaving pending wakes the request waiting on it.
func (a *Approvals) end(x *ask, state string) {
	if x.State == askPending {
		close(x.decided)
	}

	x.State = state
}

// wait waits until an ask is decided, the hold is over, or the request ends: its state then.
func (a *Approvals) wait(ctx context.Context, id string, hold time.Duration) ask {
	a.mu.Lock()
	x, ok := a.byID[id]
	a.mu.Unlock()

	if !ok {
		return ask{State: askExpired}
	}

	timer := time.NewTimer(hold)
	defer timer.Stop()

	select {
	case <-x.decided:
	case <-timer.C:
	case <-ctx.Done():
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	a.expire()

	return *x
}

// use takes the approval of a key, once: true for the one request it runs. An approval is used before
// the request is forwarded, so a request Docker then fails is asked again.
func (a *Approvals) use(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.expire()

	x, ok := a.byKey[key]
	if !ok || x.State != askApproved {
		return false
	}

	x.State = askUsed
	a.changed(*x, "used")

	return true
}

// decide approves or denies a pending ask, for the admin socket's peer (by is their annotation).
func (a *Approvals) decide(id string, approve bool, peer *uint32, by string, lifetime func(listener string) time.Duration) (ask, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.expire()

	x, ok := a.byID[id]
	if !ok {
		return ask{}, errNoAsk
	}

	if x.State != askPending {
		return *x, errAnswered
	}

	now := a.now()
	x.PeerUID, x.By, x.Decided = peer, by, now

	if approve {
		a.end(x, askApproved)
		// An approval lasts its lifetime from when it's given
		x.Expires = now.Add(lifetime(x.Listener))
		a.changed(*x, "approved")
	} else {
		a.end(x, askDenied)
		a.changed(*x, "denied")
	}

	return *x, nil
}

// show returns an ask for a person, noting the first time one is shown it.
func (a *Approvals) show(id string, peer *uint32) (ask, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.expire()

	x, ok := a.byID[id]
	if !ok {
		return ask{}, false
	}

	a.shown(x, peer)

	return *x, true
}

func (a *Approvals) shown(x *ask, peer *uint32) {
	if x.Shown.IsZero() && x.State == askPending {
		x.Shown, x.ShownPeerUID = a.now(), peer
		a.changed(*x, "shown")
	}
}

// list returns the asks still pending or approved, oldest first, noting those shown for the first time.
func (a *Approvals) list(peer *uint32) []ask {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.expire()

	var asks []ask
	for _, x := range a.byID {
		if x.State == askPending || x.State == askApproved {
			a.shown(x, peer)
			asks = append(asks, *x)
		}
	}

	slices.SortFunc(asks, func(p, q ask) int { return p.Asked.Compare(q.Asked) })

	return asks
}

// retainAll forgets the pending and approved asks of listeners not in policies, and of those asked
// under another policy than the listener's now (a reload changed it): their requests are asked again.
func (a *Approvals) retainAll(policies map[string]string) {
	a.mu.Lock()
	defer a.mu.Unlock()

	for _, x := range a.byID {
		if policy, ok := policies[x.Listener]; (!ok || x.Policy != policy) && (x.State == askPending || x.State == askApproved) {
			a.end(x, askExpired)
			a.changed(*x, "expired", "why", "policy-changed")
		}
	}
}

// pendingCount is how many asks wait for an answer, every listener's.
func (a *Approvals) pendingCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.expire()

	n := 0
	for _, x := range a.byID {
		if x.State == askPending {
			n++
		}
	}

	return n
}

// newAskID is an ask's ID: 128 random bits, in lowercase base32.
func newAskID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])

	return lowerBase32.EncodeToString(b[:])
}

var lowerBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// keyTag is the key's domain: a key of another kind, or another version of this one, never equals it.
const keyTag = "yorvogate-approval-key/1\x00"

// requestKey is a request's key: the HMAC-SHA-256, under the process's secret, of what the gate would
// forward, and for whom, under which policy. Each field is given with its length, so no two
// splittings of the same bytes are the same key.
func requestKey(secret []byte, listener, policy, scope, method, endpoint, path, query string, body []byte) string {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(keyTag))

	for _, f := range [][]byte{[]byte(listener), []byte(policy), []byte(scope), []byte(method), []byte(endpoint), []byte(path), []byte(query), body} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		h.Write(n[:])
		h.Write(f)
	}

	return hex.EncodeToString(h.Sum(nil))
}
