package gate

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// A socket another process serves isn't taken from it; one nobody serves is; and a listener that closes
// leaves another's file at its path alone.
func TestASocketIsOnlyItsOwnersToRemove(t *testing.T) {
	dir, err := os.MkdirTemp("", "yg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	path := filepath.Join(dir, "a.sock")

	first, err := Listen(path, -1)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Listen(path, -1); err == nil || !strings.Contains(err.Error(), "another process serves this socket") {
		t.Fatalf("a socket in use: %v", err)
	}

	// Its file taken away, and another's at its path
	_ = os.Remove(path)

	second, err := Listen(path, -1)
	if err != nil {
		t.Fatal(err)
	}

	_ = first.Close()

	if conn, err := net.Dial("unix", path); err != nil {
		t.Errorf("the second's file went with the first: %v", err)
	} else {
		_ = conn.Close()
	}

	_ = second.Close()

	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("its own file is still there: %v", err)
	}

	// Left by a process that died
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()

	third, err := Listen(path, -1)
	if err != nil {
		t.Fatalf("a stale socket: %v", err)
	}

	_ = third.Close()
}

// A scope's socket whose file goes is made again at the next scan. The connections on the one before go
// on, until the scope goes.
func TestASocketsFileIsMadeAgain(t *testing.T) {
	d := startDocker(t)
	s, scopes, dir := boundGate(t, d, "")
	path := filepath.Join(dir, "jane.sock")

	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	reader := bufio.NewReader(conn)
	ping := func() error {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write([]byte("GET /v1.56/_ping HTTP/1.1\r\nHost: docker\r\n\r\n"))

		res, err := http.ReadResponse(reader, nil)
		if err == nil {
			_ = res.Body.Close()
		}

		return err
	}

	if err := ping(); err != nil {
		t.Fatal(err)
	}

	// Twice: the older ones are kept while they have connections
	for range 2 {
		_ = os.Remove(path)

		if err := rescan(s); err != nil {
			t.Fatal(err)
		}

		if status, _, err := on(t, path, "GET", "/v1.56/_ping", "", nil); err != nil || status != http.StatusOK {
			t.Errorf("the socket made again: %d %v", status, err)
		}

		if err := ping(); err != nil {
			t.Errorf("a connection from before: %v", err)
		}
	}

	_ = os.Remove(filepath.Join(scopes, "jane.json"))

	if err := rescan(s); err != nil {
		t.Fatal(err)
	}

	if err := ping(); err == nil {
		t.Error("a connection from before outlives its scope")
	}
}

// Header names a client invents are kept and logged within bounds, however many it sends.
func TestInventedHeaderNamesAreBounded(t *testing.T) {
	d := startDocker(t)
	log, lines := checkedLog(t)
	server := gateLogging(t, d, "sites", log)
	n := 0

	for range 10 {
		as := map[string]string{}
		for k, v := range asJane {
			as[k] = v
		}

		for range 30 {
			as[fmt.Sprintf("X-Made-Up-%d", n)] = "x"
			n++
		}

		if status, answer := send(t, server, "GET", "/v1.56/_ping", "", as); status != http.StatusOK {
			t.Fatalf("%d %s", status, answer)
		}
	}

	allowed := lines.waitFor(t, func(l map[string]any) bool { return l["msg"] == "allowed" })
	named, _ := allowed["headers_not_forwarded"].([]any)
	more, _ := allowed["headers_not_forwarded_more"].(float64)

	if len(named) != maxHeadersNamed || more < 10 {
		t.Errorf("named %d, and %v more", len(named), more)
	}

	dropped := server.Config.Handler.(*Gate).dropped
	if len(dropped.seen) != maxHeadersWarned {
		t.Errorf("%d names kept of %d", len(dropped.seen), n)
	}

	if dropped.add("X-One-More") != nameKnown {
		t.Error("another name is warned of past the bound")
	}
}

// The platform is asked without a lock: one request's slow answer doesn't hold another past its own
// client.
func TestAsksOfThePlatformDontQueue(t *testing.T) {
	dir, err := os.MkdirTemp("", "yg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	listener, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}

	release, asked := make(chan struct{}), make(chan struct{}, 4)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked <- struct{}{}

		<-release

		_, _ = w.Write([]byte(`{"Os": "linux", "Arch": "amd64"}`))
	})}

	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	docker := NewDocker(listener.Addr().String())
	first := make(chan error, 1)

	go func() {
		_, err := docker.Platform(context.Background(), "1.56")
		first <- err
	}()

	<-asked

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	started := time.Now()
	if _, err := docker.Platform(ctx, "1.56"); err == nil || time.Since(started) > 5*time.Second {
		t.Errorf("a client that went waited %v: %v", time.Since(started), err)
	}

	close(release)

	if err := <-first; err != nil {
		t.Errorf("the first: %v", err)
	}

	if got, err := docker.Platform(ctx, "1.56"); got != "linux/amd64" || err != nil {
		t.Errorf("kept: %q %v", got, err)
	}
}

// A limit raised while connections wait lets them in, though none was freed.
func TestARaisedLimitWakesWaiters(t *testing.T) {
	var limit atomic.Int64

	limit.Store(1)

	s := newSlots(func() int { return int(limit.Load()) })
	if !s.wait(nil) {
		t.Fatal("no slot")
	}

	got := make(chan bool, 1)
	done := make(chan struct{})

	go func() { got <- s.wait(done) }()

	time.Sleep(50 * time.Millisecond)
	limit.Store(2)

	select {
	case ok := <-got:
		if !ok {
			t.Error("gave up")
		}
	case <-time.After(5 * time.Second):
		close(done)
		t.Fatal("still waiting")
	}
}

// What a closed listener asked Docker over is closed with it.
func TestAReleasedDockerKeepsNoConnection(t *testing.T) {
	dir, err := os.MkdirTemp("", "yg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	listener, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}

	closed := make(chan struct{}, 4)
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) }),
		ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateClosed {
				closed <- struct{}{}
			}
		},
	}

	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	docker := NewDocker(listener.Addr().String())
	if _, err := docker.Network(context.Background(), "1.56", "x"); err != nil {
		t.Fatal(err)
	}

	docker.Release()

	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("its connection stays open")
	}
}

// Nothing is removed for a scope that expired while its folder can't be read: its file may say something
// else by now. Once it can be, the removal goes on.
func TestNoRemovalWhileTheFolderCantBeRead(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	g, dir, _ := removalGate(t, d, true, ag17Scopes(time.Now().Add(2*time.Second)))
	away := dir + ".away"

	if err := os.Rename(dir, away); err != nil {
		t.Fatal(err)
	}

	for until := time.Now().Add(4 * time.Second); time.Now().Before(until); time.Sleep(100 * time.Millisecond) {
		if err := g.registry.Reload(); err == nil {
			t.Fatal("the folder is there")
		}

		g.StartRemovals()
	}

	if s, err := g.scopes.Get("ag17"); err != nil || !s.Expired(clock()) {
		t.Errorf("not expired: %v", err)
	}

	d.mu.Lock()
	changes := len(d.changes)
	d.mu.Unlock()

	if changes != 0 {
		t.Errorf("removed: %v", d.changes)
	}

	if err := os.Rename(away, dir); err != nil {
		t.Fatal(err)
	}

	scan(t, g)
	waitPhase(t, g, "ag17", "removed")
}

// A removal that finished stays finished while its folder can't be read.
func TestARemovedScopeStaysSoWhileTheFolderCantBeRead(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	g, dir, _ := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Hour)))
	waitPhase(t, g, "ag17", "removed")

	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}

	if err := g.registry.Reload(); err == nil {
		t.Fatal("the folder is there")
	}

	g.StartRemovals()

	if phase, _, _, _ := g.removals.Progress("ag17"); phase != "removed" {
		t.Errorf("unread: %q", phase)
	}

	_ = os.Rename(dir+".away", dir)
	scan(t, g)

	if phase, _, _, _ := g.removals.Progress("ag17"); phase != "removed" {
		t.Errorf("read again: %q", phase)
	}
}

// A socket that can't be connected to for want of permission isn't said to be served.
func TestAnotherUsersSocketIsSaidToBe(t *testing.T) {
	if os.Getuid() == 0 {
		// Root connects to any: the same as another user, on a thread of its own that ends with the test
		runtime.LockOSThread()

		if _, _, e := syscall.RawSyscall(syscall.SYS_SETRESUID, ^uintptr(0), 65532, ^uintptr(0)); e != 0 {
			t.Fatal(e)
		}

		defer func() {
			if _, _, e := syscall.RawSyscall(syscall.SYS_SETRESUID, ^uintptr(0), 0, ^uintptr(0)); e == 0 {
				runtime.UnlockOSThread()
			}
		}()
	}

	dir, err := os.MkdirTemp("", "yg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	path := filepath.Join(dir, "a.sock")

	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()
	_ = os.Chmod(path, 0)

	if _, err := Listen(path, -1); err == nil || !strings.Contains(err.Error(), "this socket is another user's") {
		t.Errorf("%v", err)
	}

	if _, err := os.Lstat(path); err != nil {
		t.Errorf("its file: %v", err)
	}
}
