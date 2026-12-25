package gate

import (
	"context"
	"errors"
	"fmt"
	stdlog "log"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
)

// NewServer serves a listener's requests, with the limits every listener has. A unix connection's
// peer user is read once, as it's accepted, for its requests to be decided on. What the server says itself
// (a handler's panic, a TLS handshake that failed) goes to log, each on one line (nil: Go's own log).
func NewServer(h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{
		ErrorLog:          serverLog(log),
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			// The connection's slots, which its first authenticated request makes a scope's (limits.go)
			if limited := unwrapLimited(c); limited != nil {
				ctx = context.WithValue(ctx, limitedKey{}, limited)
			}

			if uid, ok := peerUID(c); ok {
				return context.WithValue(ctx, peerKey{}, uid)
			}

			return ctx
		},
	}
}

// serverLog is a server's own log, written to log.
func serverLog(log *slog.Logger) *stdlog.Logger {
	if log == nil {
		return nil
	}

	return stdlog.New(serverLines{log}, "", 0)
}

type serverLines struct{ log *slog.Logger }

func (s serverLines) Write(line []byte) (int, error) {
	said := strings.TrimSpace(string(line))
	if !strings.Contains(said, "panic serving") {
		s.log.Info(said)

		return len(line), nil
	}

	// Its stack line by line: a list has more room in the log than one text
	first, stack, _ := strings.Cut(said, "\n")
	s.log.Error(first, "stack", strings.Split(strings.ReplaceAll(stack, "\t", ""), "\n"))

	return len(line), nil
}

// peerKey carries, in the context of a request that came over a unix connection, its peer's user ID.
type peerKey struct{}

// peerOf is the user ID of the peer of a request's connection, when it came over a unix socket.
func peerOf(ctx context.Context) (uint32, bool) {
	uid, ok := ctx.Value(peerKey{}).(uint32)

	return uid, ok
}

// peerUID is a unix connection's peer user, as the kernel recorded it when the peer called
// connect() (SO_PEERCRED).
func peerUID(c net.Conn) (uint32, bool) {
	// Through every wrapper (a limit, the tracking of a scope's socket), however many
	for {
		w, ok := c.(interface{ wrapped() net.Conn })
		if !ok {
			break
		}

		c = w.wrapped()
	}

	unix, ok := c.(*net.UnixConn)
	if !ok {
		return 0, false
	}

	raw, err := unix.SyscallConn()
	if err != nil {
		return 0, false
	}

	var (
		cred   *syscall.Ucred
		credOK error
	)

	if err := raw.Control(func(fd uintptr) {
		cred, credOK = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || credOK != nil {
		return 0, false
	}

	return cred.Uid, true
}

// MaxConnections is how many connections a listener at an address accepts at once that are no
// scope's: all of a trusted listener's, and a token or mTLS listener's until their first request
// authenticates (then each is its scope's, under limits.connections). A scope's socket accepts its
// scope's limits.connections instead.
const MaxConnections = 256

// umask is the process's: it's set only while a socket is made.
var umask sync.Mutex

// Listen makes a unix socket that only its owner and group may connect to (0660). It's made under a
// umask that leaves it its owner's only until its group and mode are set, so no one else can
// connect in between. A stale socket at the path is replaced; any other file is left, and is an
// error.
//
// A socket another process still serves is left alone, and an error; one nobody serves is replaced. When
// the listener closes, its file goes only if it's still its own: another gate's may be there by then.
func Listen(path string, gid int) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
		if err := unserved(path); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}

		_ = os.Remove(path)
	}

	umask.Lock()
	old := syscall.Umask(0o177)
	listener, err := net.Listen("unix", path)
	syscall.Umask(old)
	umask.Unlock()

	if err != nil {
		return nil, err
	}

	listener.(*net.UnixListener).SetUnlinkOnClose(false)

	file, err := os.Lstat(path)
	if err != nil {
		_ = listener.Close()

		return nil, err
	}

	listener = &ownSocket{Listener: listener, path: path, file: file}

	if gid >= 0 {
		if err := os.Lchown(path, -1, gid); err != nil {
			_ = listener.Close()

			return nil, err
		}
	}

	if err := os.Chmod(path, 0o660); err != nil {
		_ = listener.Close()

		return nil, err
	}

	return listener, nil
}

// Group is the ID of a listener's socket_group, or -1 when it has none (the process's own).
func Group(l config.Listener) (int, error) {
	if l.SocketGroup == "" {
		return -1, nil
	}

	id := l.SocketGroup
	if _, err := strconv.Atoi(id); err != nil {
		g, err := user.LookupGroup(l.SocketGroup)
		if err != nil {
			return 0, fmt.Errorf("socket_group: %w", err)
		}

		id = g.Gid
	}

	return strconv.Atoi(id)
}

// unserved is nil when no process accepts connections on a unix socket, which only a refused connection
// says; else why the socket can't be replaced.
func unserved(path string) error {
	conn, err := net.DialTimeout("unix", path, time.Second)

	switch {
	case err == nil:
		_ = conn.Close()

		return errors.New("another process serves this socket")
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, os.ErrNotExist):
		return nil
	case errors.Is(err, os.ErrPermission):
		return errors.New("this socket is another user's, so whether a process serves it can't be told: if no YorvoGate is running, remove the file")
	default:
		return fmt.Errorf("whether another process serves this socket can't be told: %w", err)
	}
}

// ownSocket is a unix socket's listener that knows its file from another's at the same path, by its
// device and inode.
type ownSocket struct {
	net.Listener

	path string
	file os.FileInfo
	once sync.Once
}

// inPlace tells whether the file at its path is still its own.
func (l *ownSocket) inPlace() bool {
	now, err := os.Lstat(l.path)

	return err == nil && os.SameFile(l.file, now)
}

// Close closes the listener, and removes its file if it's still its own.
func (l *ownSocket) Close() error {
	// Before the socket stops: until then no other process takes its place
	l.once.Do(func() {
		if l.inPlace() {
			_ = os.Remove(l.path)
		}
	})

	return l.Listener.Close()
}

// Sockets are a socket-bound listener's: one socket per valid scope, "<scope>.sock" in its folder.
// A request on a socket is that scope's. Scan makes the sockets of new scopes, and closes those of
// scopes removed or no longer valid, connections and streams included.
type Sockets struct {
	gate *Gate
	dir  string
	gid  int
	log  *slog.Logger

	mu   sync.Mutex
	open map[string]*boundSocket
	// Why each scope file that isn't valid isn't, as last logged
	reported map[string]string
	// The scopes whose socket the last scan couldn't open, and why
	failing map[string]string
	stopped bool
	// Serve's errors (a socket that stopped accepting)
	failed chan error
}

type boundSocket struct {
	server   *http.Server
	listener *tracked
	own      *ownSocket
	// The scope's socket before this one, whose file was taken away: it accepts nothing, and its
	// connections go on
	older *boundSocket
}

// inPlace tells whether the socket's file is still there, and its own.
func (b *boundSocket) inPlace() bool { return b.own == nil || b.own.inPlace() }

// stop stops accepting: the connections stay open.
func (b *boundSocket) stop() {
	for ; b != nil; b = b.older {
		b.listener.stop()
	}
}

// withConnections is the socket, or the first older one, that has connections; nil when none has.
func (b *boundSocket) withConnections() *boundSocket {
	for b != nil && b.listener.count() == 0 {
		b = b.older
	}

	return b
}

// NewSockets prepares a socket-bound listener's sockets; Scan makes them.
func NewSockets(g *Gate, log *slog.Logger) (*Sockets, error) {
	l := g.listener
	if !l.SocketBound() {
		return nil, fmt.Errorf("listener %s has no scope_sockets", l.Name)
	}

	info, err := os.Stat(l.ScopeSockets)
	if err != nil {
		return nil, fmt.Errorf("scope_sockets: %w", err)
	}

	if !info.IsDir() {
		return nil, fmt.Errorf("scope_sockets: %s isn't a folder", l.ScopeSockets)
	}

	gid, err := Group(l)
	if err != nil {
		return nil, err
	}

	return &Sockets{
		gate: g, dir: l.ScopeSockets, gid: gid, log: log.With("listener", l.Name),
		open: map[string]*boundSocket{}, reported: map[string]string{}, failed: make(chan error, 1),
	}, nil
}

// Failed gives an error when a socket stops accepting connections for any reason but being closed.
func (s *Sockets) Failed() <-chan error {
	return s.failed
}

// Scan brings the sockets in line with the scope folder: a socket for each valid scope, none for
// any other.
func (s *Sockets) Scan() error {
	names, invalid, err := s.gate.scopes.Scopes()
	if err != nil {
		return err
	}

	// An expired scope's socket is closed as a removed one's, and not opened again until its file
	// gives a later time
	valid, expired := make(map[string]bool, len(names)), map[string]bool{}
	for _, name := range names {
		if s, err := s.gate.scopes.Get(name); err == nil && s.Expired(clock()) {
			expired[name] = true

			continue
		}

		valid[name] = true
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for name, socket := range s.open {
		if valid[name] {
			continue
		}

		socket.close()
		delete(s.open, name)

		if err, ok := invalid[name]; ok {
			s.log.Warn("socket closed: its scope isn't valid", "scope", name, "reason", err.Error())
		} else if expired[name] {
			s.log.Info("socket closed: its scope expired", "scope", name)
		} else {
			s.log.Info("socket closed: its scope was removed", "scope", name)
		}
	}

	// Stopping: none is opened
	if s.stopped {
		return nil
	}

	var failed []error

	s.failing = map[string]string{}

	for _, name := range names {
		if expired[name] {
			continue
		}

		if socket, ok := s.open[name]; ok {
			if socket.inPlace() {
				continue
			}

			// Said once, however many scans it takes
			if !socket.listener.isClosed() {
				s.log.Warn("the socket's file was removed or replaced: it's opened again", "scope", name)
				socket.listener.stop()
			}
		}

		if err := s.serve(name); err != nil {
			// Tried again at the next scan
			failed = append(failed, fmt.Errorf("scope %s's socket: %w", name, err))
			s.failing[name] = err.Error()
		}
	}

	for name, err := range invalid {
		if s.reported[name] != err.Error() {
			s.log.Warn("scope file isn't valid", "scope", name, "reason", err.Error())
			s.reported[name] = err.Error()
		}
	}

	for name := range s.reported {
		if _, ok := invalid[name]; !ok {
			delete(s.reported, name)
		}
	}

	// For the scope status, from the next Publish on
	s.gate.registry.SocketsFailed(s.gate.listener.Name, maps.Clone(s.failing))

	return errors.Join(failed...)
}

// Failing is the listener's name, and its scopes whose socket the last scan couldn't open.
func (s *Sockets) Failing() (string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.gate.listener.Name, slices.Sorted(maps.Keys(s.failing))
}

// StartRemovals starts the removals due of the listener's expired scopes (see Gate.StartRemovals).
func (s *Sockets) StartRemovals() {
	s.gate.StartRemovals()
}

// serve opens a scope's socket.
func (s *Sockets) serve(name string) error {
	path := filepath.Join(s.dir, name+".sock")

	listener, err := Listen(path, s.gid)
	if err != nil {
		return err
	}

	// The scope's connections, as many as its listener's limits.connections in effect now
	t := newTracked(limitListenerBy(listener, func() int {
		if g, ok := s.gate.now(); ok {
			return g.listener.ScopeConnections()
		}

		return 0
	}))
	server := NewServer(s.gate, s.log)
	server.BaseContext = func(net.Listener) context.Context {
		return context.WithValue(t.ctx, boundKey{}, name)
	}

	own, _ := listener.(*ownSocket)
	s.open[name] = &boundSocket{server: server, listener: t, own: own, older: s.open[name].withConnections()}

	go func() {
		if err := server.Serve(t); !errors.Is(err, http.ErrServerClosed) && !t.isClosed() {
			select {
			case s.failed <- fmt.Errorf("scope %s's socket: %w", name, err):
			default:
			}
		}
	}()

	s.log.Info("socket opened", "scope", name, "socket", path)

	return nil
}

// Drain stops accepting at once (every socket's file goes), waits until the listener's requests and
// streams have ended or the context ends, then closes what's still open, its streams logged with why.
func (s *Sockets) Drain(ctx context.Context, why string) {
	s.mu.Lock()
	s.stopped = true

	for _, socket := range s.open {
		// Closing its listener removes its file: a client fails at once, rather than waiting; and
		// its keep-alive connections take no new request
		socket.stop()

		for b := socket; b != nil; b = b.older {
			go func() { _ = b.server.Shutdown(ctx) }()
		}
	}
	s.mu.Unlock()

	_ = s.gate.Idle(ctx)
	s.gate.Closing(why)

	// Those a scan didn't close meanwhile, their scopes gone or expired
	s.mu.Lock()
	open := s.open
	s.open = map[string]*boundSocket{}
	s.mu.Unlock()

	for _, socket := range open {
		socket.close()
	}

	settle(s.gate)
}

// settle waits a little for the listener's handlers, their connections closed, to log their end.
func settle(g *Gate) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_ = g.Idle(ctx)
}

// close stops a socket at once: its file goes, and every connection on it (streams included) is
// closed.
func (b *boundSocket) close() {
	for ; b != nil; b = b.older {
		_ = b.server.Close()
		b.listener.closeAll()
	}
}

// Tracked is a listener that knows the connections it accepted, upgraded ones (streams) included,
// and can close them all.
type Tracked struct{ *tracked }

// Track tracks a listener's connections.
func Track(l net.Listener) *Tracked {
	return &Tracked{newTracked(l)}
}

// Context is what the server's requests' contexts come from (http.Server.BaseContext): it ends when
// the connections are closed, and with it every request, streams included.
func (t *Tracked) Context(net.Listener) context.Context {
	return t.ctx
}

// Drain stops accepting at once, waits until the gate's requests and streams have ended or the
// context ends, then closes every connection, its streams logged with why ("shutdown", "reload").
// The server's own Shutdown or Close is the caller's.
func (t *Tracked) Drain(ctx context.Context, g *Gate, why string) {
	t.stop()
	_ = g.Idle(ctx)
	g.Closing(why)
	t.closeAll()
	settle(g)
}

// tracked is a listener that knows its connections, including those an upgrade took from the HTTP
// server (attach, exec, BuildKit's dial-stdio), so closing a socket closes them too.
//
// Closing them ends its requests' contexts too: a stream's other half, Docker's, is closed only when
// its request's context ends (a client that sends nothing more, as an exec without stdin, would
// otherwise leave it open until Docker's side ends).
type tracked struct {
	net.Listener

	mu     sync.Mutex
	conns  map[*trackedConn]struct{}
	closed bool

	ctx    context.Context
	cancel context.CancelFunc
}

func newTracked(l net.Listener) *tracked {
	ctx, cancel := context.WithCancel(context.Background())

	return &tracked{Listener: l, conns: map[*trackedConn]struct{}{}, ctx: ctx, cancel: cancel}
}

func (t *tracked) Accept() (net.Conn, error) {
	c, err := t.Listener.Accept()
	if err != nil {
		return nil, err
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if t.closed {
		_ = c.Close()

		return nil, net.ErrClosed
	}

	tc := &trackedConn{Conn: c, listener: t}
	t.conns[tc] = struct{}{}

	return tc, nil
}

// Closed says whether it was closed on purpose (a Serve that ends then hasn't failed).
func (t *Tracked) Closed() bool { return t.isClosed() }

// stop stops accepting: the connections it accepted stay open.
func (t *tracked) stop() {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()

	_ = t.Listener.Close()
}

func (t *tracked) isClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	return t.closed
}

// count is how many connections it has open.
func (t *tracked) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()

	return len(t.conns)
}

func (t *tracked) closeAll() {
	t.mu.Lock()
	t.closed = true
	conns := t.conns
	t.conns = map[*trackedConn]struct{}{}
	t.mu.Unlock()

	_ = t.Listener.Close()

	for c := range conns {
		_ = c.Conn.Close()
	}

	t.cancel()
}

type trackedConn struct {
	net.Conn

	listener *tracked
	once     sync.Once
}

func (c *trackedConn) wrapped() net.Conn { return c.Conn }

func (c *trackedConn) Close() error {
	err := c.Conn.Close()

	c.once.Do(func() {
		c.listener.mu.Lock()
		delete(c.listener.conns, c)
		c.listener.mu.Unlock()
	})

	return err
}
