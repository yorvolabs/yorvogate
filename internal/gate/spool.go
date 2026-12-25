package gate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
)

// The spool is where image archives are kept while they're checked, shared by every scope of every
// listener: in one folder, within one budget of bytes, each scope one load at a time. Bytes are taken
// of the budget as they come, never for what's announced. Once its archive is in, a load waits its turn
// to be checked and forwarded, a few at a time (spool.loads): an upload, however slow, holds no turn.
//
// One load may have the whole budget while no other needs it. When another scope's doesn't fit, the
// upload of the scope that holds over half of it ends (told to retry), so none can keep it full.
//
// Its limits (spool.limit, spool.loads) are each request's configuration's, so a reload changes
// them in place: loads in flight keep their turn and their bytes, and new ones wait, or are told to
// retry, until what's held is under the new limits.
type Spool struct {
	dir    string
	scopes *loadLimiter

	mu       sync.Mutex
	reserved int64
	// The loads whose archive is still coming
	uploading map[*reservation]struct{}
	// Loads holding a turn, and what's closed (and replaced) each time a turn or bytes are given back, for
	// those waiting
	active int
	freed  chan struct{}
}

// Variables, for tests.
var (
	// loadWait is how long a load waits for its scope's other one to end, before it's read.
	loadWait = 30 * time.Second
	// loadStall is how long an upload may go silent.
	loadStall = 60 * time.Second
	// loadCheck is how long checking an archive may take, whatever it holds.
	loadCheck = 10 * time.Minute
	// turnWait is how long a load whose archive is in waits for its turn: the client has sent it all, so
	// longer than one that has sent nothing.
	turnWait = 10 * time.Minute
	// makeRoom is how long a load waits for the bytes of an upload ended for it.
	makeRoom = 5 * time.Second
	// An upload brings loadLeast bytes at least in each loadWindow, or it's ended: a byte now and then
	// isn't silence, and holds what came before it.
	loadWindow       = 60 * time.Second
	loadLeast  int64 = 1 << 20
)

// Tests' hooks, called when a load starts spooling (spooling), when its file is gone
// and its bytes and turn are given back (unspooled: an answer reaches the client before its handler's
// cleanup ends), and with what a load holds of the budget each time it takes more (reserved, under
// the spool's lock: it must not block). Atomic: a test sets them while handlers run.
var (
	spoolingHook  atomic.Pointer[func(string)]
	unspooledHook atomic.Pointer[func(string)]
	reservedHook  atomic.Pointer[func(string, int64)]
)

func onSpool(scope string) {
	if f := spoolingHook.Load(); f != nil {
		(*f)(scope)
	}
}

func onUnspool(scope string) {
	if f := unspooledHook.Load(); f != nil {
		(*f)(scope)
	}
}

func onReserve(scope string, held int64) {
	if f := reservedHook.Load(); f != nil {
		(*f)(scope, held)
	}
}

// spoolPrefix names an archive's file in the spool, so one left by a crash can be told and removed.
const spoolPrefix = "yorvogate-load-"

// NewSpool makes a configuration's spool. A process has one, made at its start, which every listener
// shares, so its bounds hold across listeners (and, once the configuration can be reloaded, across
// reloads: a reload must update its limits in place, never make another).
func NewSpool(c *config.Config) *Spool {
	return &Spool{dir: c.Spool.Dir, scopes: newLoadLimiter(), uploading: map[*reservation]struct{}{}, freed: make(chan struct{})}
}

// Used is what loads in flight hold: bytes, and turns.
func (s *Spool) Used() (int64, int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.reserved, s.active
}

// needsSpool is whether a configuration has a scoped listener, whose scopes may load images.
func needsSpool(c *config.Config) bool {
	for _, l := range c.Listeners {
		if l.Mode == config.Scoped {
			return true
		}
	}

	return false
}

// PrepareSpool makes the spool's folder (only its owner's), removes what a previous run left in it,
// and checks it can be written. serve refuses to start without it, as check does.
func PrepareSpool(c *config.Config) error {
	if !needsSpool(c) {
		return nil
	}

	dir := c.Spool.Dir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return spoolError(dir, err)
	}

	if left, err := filepath.Glob(filepath.Join(dir, spoolPrefix+"*")); err == nil {
		for _, f := range left {
			_ = os.Remove(f)
		}
	}

	f, err := os.CreateTemp(dir, spoolPrefix+"check-*")
	if err != nil {
		return spoolError(dir, err)
	}

	_ = f.Close()

	return os.Remove(f.Name())
}

// CheckSpool checks, without changing anything, that serve could make and write the spool's folder:
// it exists and can be written, or its nearest existing parent can.
func CheckSpool(c *config.Config) error {
	if !needsSpool(c) {
		return nil
	}

	dir := c.Spool.Dir
	for path := dir; ; path = filepath.Dir(path) {
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) && path != "/" {
			continue
		}

		if err != nil {
			return spoolError(dir, err)
		}

		if !info.IsDir() {
			return spoolError(dir, fmt.Errorf("%s isn't a folder", path))
		}

		if err := syscall.Access(path, 2 /* W_OK */); err != nil {
			return spoolError(dir, fmt.Errorf("%s can't be written: %w", path, err))
		}

		return nil
	}
}

func spoolError(dir string, err error) error {
	return fmt.Errorf("spool.dir %s: %w (image loads are kept there while they're checked: mount a volume there, or set spool.dir)", dir, err)
}

// changed wakes those waiting for a turn or for bytes. Held s.mu.
func (s *Spool) changed() {
	close(s.freed)
	s.freed = make(chan struct{})
}

func loadBusy() error {
	r := refuse(http.StatusServiceUnavailable, CodeLoadBusy, nowhere, nothingAllowed, "image.load: too many image loads at once: retry")
	r.retryAfter = 5

	return r
}

// alone waits until the scope has no other load, at most loadWait (or until the client goes). It gives
// the function that lets its next one start.
func (s *Spool) alone(ctx context.Context, scope string) (func(), error) {
	timer := time.NewTimer(loadWait)
	defer timer.Stop()

	release, err := s.scopes.acquireBy(ctx, timer.C, scope)
	if err != nil {
		return nil, loadBusy()
	}

	return release, nil
}

// turn waits for a free turn of loads (the request's spool.loads), at most turnWait (or until the
// client goes). It gives the function that ends the turn.
func (s *Spool) turn(ctx context.Context, loads int) (func(), error) {
	timer := time.NewTimer(turnWait)
	defer timer.Stop()

	for {
		s.mu.Lock()

		if s.active < loads {
			s.active++
			s.mu.Unlock()

			break
		}

		freed := s.freed
		s.mu.Unlock()

		select {
		case <-freed:
		case <-timer.C:
			return nil, loadBusy()
		case <-ctx.Done():
			return nil, loadBusy()
		}
	}

	return func() {
		s.mu.Lock()
		s.active--
		s.changed()
		s.mu.Unlock()
	}, nil
}

// reservation is one load's share of the spool's budget.
type reservation struct {
	spool *Spool
	scope string
	held  int64
	// The request's spool.limit
	limit int64
	// Ends its upload's read (set while it's uploading), and whether it was ended to make room
	end   func()
	ended bool
}

// uploads marks the load's archive as coming, read by a stream end ends: until uploaded, the load may
// be ended to make room for another scope's.
func (r *reservation) uploads(end func()) {
	r.spool.mu.Lock()
	defer r.spool.mu.Unlock()

	r.end = end
	r.spool.uploading[r] = struct{}{}
}

// uploaded marks the archive as all in, or given up. It tells whether the upload was ended to make
// room, also when its last byte came first: the bytes are another load's by then.
func (r *reservation) uploaded() error {
	r.spool.mu.Lock()
	defer r.spool.mu.Unlock()

	delete(r.spool.uploading, r)

	if r.ended {
		return spoolFull("image.load: the image spool is full, and this load held over half of it: retry")
	}

	return nil
}

func spoolFull(reason string) error {
	full := refuse(http.StatusServiceUnavailable, CodeLoadSpoolFull, nowhere, nothingAllowed, "%s", reason)
	full.retryAfter = 10

	return full
}

// reserve takes n more bytes of the budget for the load, or says why it can't: the archive would never
// fit (it holds the whole budget alone), or the spool is full now (retry), and no other scope's upload
// holds over half of it. Such a one is ended, and its bytes waited for.
func (r *reservation) reserve(n int64) error {
	var expired <-chan time.Time

	for {
		freed, err := r.take(n)
		if freed == nil {
			return err
		}

		if expired == nil {
			timer := time.NewTimer(makeRoom)
			defer timer.Stop()

			expired = timer.C
		}

		select {
		case <-freed:
		case <-expired:
			return err
		}
	}
}

// take is reserve without its wait: when an upload was ended to make room, it gives what's closed once
// bytes are given back, and the refusal if they aren't in time.
func (r *reservation) take(n int64) (<-chan struct{}, error) {
	s := r.spool
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.reserved+n <= r.limit {
		s.reserved += n
		r.held += n
		onReserve(r.scope, r.held)

		return nil, nil
	}

	if r.held+n > r.limit || s.reserved == r.held {
		return nil, refuse(http.StatusRequestEntityTooLarge, CodeLoadTooLarge, at(inBody, ""), allowAtMost(r.limit, "bytes"), "image.load: the archive is larger than the image spool (spool.limit, %d bytes)", r.limit)
	}

	full := spoolFull("image.load: the image spool is full: retry")

	// Its own upload was ended for another's: it doesn't end one in turn
	if r.ended {
		return nil, full
	}

	for other := range s.uploading {
		if other.scope != r.scope && other.held > r.limit/2 {
			if !other.ended {
				other.ended = true
				other.end()
			}

			return s.freed, full
		}
	}

	return nil, full
}

// release gives the load's bytes back.
func (r *reservation) release() {
	s := r.spool
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.uploading, r)
	s.reserved -= r.held
	r.held = 0
	s.changed()
}

// spoolFile makes an archive's file in the spool.
func (s *Spool) spoolFile() (*os.File, error) {
	return os.CreateTemp(s.dir, spoolPrefix+"*")
}

// stalled reads a stream, failing once no byte has come for loadStall: each read is given a
// deadline on the connection (deadline), or, where the connection can't take one, the stream is
// closed when the time passes.
type stalled struct {
	// Set once it has failed the read for a stall
	tripped atomic.Bool

	// Set to end the read under way, and every later one
	ended atomic.Bool

	r        io.Reader
	deadline func(time.Time) error
	timer    *time.Timer
	fired    chan struct{}
	closer   func() error
}

var (
	errStalled = errors.New("the archive stopped arriving")
	errEnded   = errors.New("the read was ended")
)

// end ends the read under way, and every later one.
func (s *stalled) end() {
	s.ended.Store(true)

	if s.deadline != nil {
		_ = s.deadline(time.Now())
	} else {
		// Not waited for: closing may wait for the read
		go func() { _ = s.closer() }()
	}
}

func newStalled(r io.Reader, closer func() error, deadline func(time.Time) error) *stalled {
	s := &stalled{r: r, deadline: deadline, fired: make(chan struct{}), closer: closer}

	if deadline == nil || deadline(time.Now().Add(loadStall)) != nil {
		s.deadline = nil
		s.timer = time.AfterFunc(loadStall, func() { close(s.fired); _ = closer() })
	}

	return s
}

// Read reads on, giving the next byte loadStall to come.
func (s *stalled) Read(p []byte) (int, error) {
	if s.deadline != nil {
		_ = s.deadline(time.Now().Add(loadStall))
	}

	// After the deadline is set: end sets its own after this
	if s.ended.Load() {
		return 0, errEnded
	}

	n, err := s.r.Read(p)

	if err != nil && s.ended.Load() {
		return n, errEnded
	}

	if s.timer != nil {
		select {
		case <-s.fired:
			s.tripped.Store(true)

			return n, errStalled
		default:
		}

		if n > 0 {
			s.timer.Reset(loadStall)
		}
	}

	if err != nil && errors.Is(err, os.ErrDeadlineExceeded) {
		s.tripped.Store(true)

		return n, errStalled
	}

	return n, err
}

// stalledKey holds, in a forwarded request's context, its body's stall timeout: Docker's error is
// then told from the body's stopping.
type stalledKey struct{}

// stalledBody is a request body forwarded as it comes, failing once it stops arriving.
type stalledBody struct {
	*stalled
	io.Closer
}

// stop ends the timeout: the connection's deadline goes, for what's left of the request.
func (s *stalled) stop() {
	if s.timer != nil {
		s.timer.Stop()
	}

	if s.deadline != nil {
		_ = s.deadline(time.Time{})
	}
}

// controllerKey holds the request's http.ResponseController in its context, for read deadlines.
type controllerKey struct{}

// readDeadline is how a request's connection is given a read deadline, or nil.
func readDeadline(ctx context.Context) func(time.Time) error {
	if rc, ok := ctx.Value(controllerKey{}).(*http.ResponseController); ok {
		return rc.SetReadDeadline
	}

	return nil
}
