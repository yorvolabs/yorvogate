package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/gate"
)

// dockerBut is fakeDocker, but for the requests answer takes (it gives true).
func dockerBut(t *testing.T, dir string, answer func(w http.ResponseWriter, r *http.Request) bool) string {
	t.Helper()

	behind := fakeDocker(t, dir)
	target, _ := url.Parse("http://docker")
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", behind)
	}}

	socket := filepath.Join(dir, "front.sock")

	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !answer(w, r) {
			proxy.ServeHTTP(w, r)
		}
	})}

	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	return socket
}

func shortDir(t *testing.T) string {
	t.Helper()

	// Sockets' paths are at most 107 bytes
	dir, err := os.MkdirTemp("", "yg")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	return dir
}

const testToken = "the-token"

// siteScope is a scope's file on a token listener, its token testToken.
func siteScope(name, more string) []byte {
	return []byte(fmt.Sprintf(`{"version": 1, "token_sha256": %q, "owner": {"label": "com.docker.compose.project", "value": %q}, "prefixes": ["%s-"]%s}`, digest([]byte(testToken)), name, name, more))
}

func pingAs(t *testing.T, socket, scope string) int {
	t.Helper()

	req, _ := http.NewRequest("GET", "http://gate/v1.56/_ping", nil)
	req.Header.Set("X-YorvoGate-Scope", scope)
	req.Header.Set("X-YorvoGate-Token", testToken)

	res, err := over(socket).Do(req)
	if err != nil {
		return 0
	}
	defer res.Body.Close()

	return res.StatusCode
}

// ended waits for serve to return.
func (r *running) ended(t *testing.T, within time.Duration) {
	t.Helper()

	select {
	case err := <-r.done:
		if err != nil {
			t.Errorf("stopped with %v", err)
		}

		r.done <- nil // for the cleanup
	case <-time.After(within):
		t.Fatalf("serve didn't return in %v", within)
	}
}

// A Docker that hangs on what YorvoGate asks of egress-free scopes' containers holds up nothing: a scope
// removed is refused at the next scan, and a stop ends.
func TestAHungDockerHoldsUpNothing(t *testing.T) {
	noScans(t)

	dir := shortDir(t)
	asked, release := make(chan struct{}, 16), make(chan struct{})
	docker := dockerBut(t, dir, func(_ http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.RawQuery, "running") {
			return false
		}

		asked <- struct{}{}

		<-release

		return true
	})

	t.Cleanup(func() { close(release) })

	scopes, tenants := filepath.Join(dir, "scopes"), filepath.Join(dir, "tenants.sock")
	_ = os.Mkdir(scopes, 0o700)

	for _, name := range []string{"site", "other"} {
		_ = os.WriteFile(filepath.Join(scopes, name+".json"), siteScope(name, ""), 0o600)
	}

	r := start(t, dir, "version: 1\nupstream: unix://"+docker+"\nshutdown_grace: 300ms\nspool: {dir: "+dir+"/spool}\nlisteners:\n  - {name: tenants, address: 'unix://"+tenants+"', mode: scoped, scopes: "+scopes+", containers: {egress: none}}\n")

	select {
	case <-asked:
	case <-time.After(5 * time.Second):
		t.Fatal("Docker was never asked")
	}

	if got := pingAs(t, tenants, "other"); got != http.StatusOK {
		t.Fatalf("other: %d", got)
	}

	_ = os.Remove(filepath.Join(scopes, "other.json"))
	hup(t)

	for until := time.Now().Add(3 * time.Second); pingAs(t, tenants, "other") != http.StatusUnauthorized; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("the removed scope is still served")
		}
	}

	if got := pingAs(t, tenants, "site"); got != http.StatusOK {
		t.Errorf("site: %d", got)
	}

	r.cancel()
	r.ended(t, 3*time.Second)
}

// A check of a scope's containers that failed is made again, not at each scan, and said once; one that
// succeeded isn't made again.
func TestAFailedEgressCheckIsMadeAgain(t *testing.T) {
	defer func(d time.Duration) { egressAgain = d }(egressAgain)
	egressAgain = 200 * time.Millisecond

	dir := shortDir(t)

	var calls atomic.Int32

	docker := dockerBut(t, dir, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.RawQuery, "running") && calls.Add(1) <= 2 {
			w.WriteHeader(http.StatusInternalServerError)

			return true
		}

		return false
	})

	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	_ = os.WriteFile(filepath.Join(scopes, "site.json"), siteScope("site", `, "egress": "none"`), 0o600)

	c, err := config.Parse([]byte("version: 1\nupstream: unix://" + docker + "\nspool: {dir: " + dir + "/spool}\nlisteners:\n  - {name: tenants, address: 'unix://" + dir + "/t.sock', mode: scoped, scopes: " + scopes + "}\n"))
	if err != nil {
		t.Fatal(err)
	}

	registry := gate.Registry(c)
	if err := registry.Reload(); err != nil {
		t.Fatal(err)
	}

	log := &lines{}
	e := newEgressReport(gate.NewDocker(docker), slog.New(slog.NewJSONHandler(log, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})

	go func() {
		e.run(ctx)
		close(stopped)
	}()

	started := time.Now()

	for calls.Load() < 3 && time.Since(started) < 5*time.Second {
		e.scanned(c, registry)
		time.Sleep(5 * time.Millisecond)
	}

	if took := time.Since(started); took < 400*time.Millisecond {
		t.Errorf("3 checks in %v, want 200 ms between them", took)
	}

	// Checked: no more, however many scans
	for range 60 {
		e.scanned(c, registry)
		time.Sleep(5 * time.Millisecond)
	}

	cancel()

	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("it goes on after its context")
	}

	if n := calls.Load(); n != 3 {
		t.Errorf("%d checks, want 3", n)
	}

	if n := log.count(msg("egress: none")); n != 1 {
		t.Errorf("said %d times: %v", n, log.all())
	}
}

// While a stop waits for its streams, a scope's end when its file goes or it expires, on its socket and on
// a token listener; and no socket is opened.
func TestAScopesStreamsEndWhileStopping(t *testing.T) {
	for _, how := range []string{"removed", "expired"} {
		t.Run(how, func(t *testing.T) {
			more := ""

			if how == "removed" {
				defer func(d time.Duration) { scanInterval = d }(scanInterval)
				scanInterval = 50 * time.Millisecond
			} else {
				// At its instant, not at a scan
				noScans(t)

				more = `, "expires": "` + time.Now().Add(3*time.Second).UTC().Format(time.RFC3339) + `"`
			}

			dir := shortDir(t)
			docker := fakeDocker(t, dir)
			sockets, scopes, tokens, tenants := filepath.Join(dir, "s"), filepath.Join(dir, "scopes"), filepath.Join(dir, "tokens"), filepath.Join(dir, "tenants.sock")

			for _, d := range []string{sockets, scopes, tokens} {
				_ = os.Mkdir(d, 0o700)
			}

			tokenless := strings.Replace(string(siteScope("site", more)), `"token_sha256": "`+digest([]byte(testToken))+`", `, "", 1)
			_ = os.WriteFile(filepath.Join(scopes, "site.json"), []byte(tokenless), 0o600)
			_ = os.WriteFile(filepath.Join(tokens, "site.json"), siteScope("site", more), 0o600)

			r := start(t, dir, "version: 1\nupstream: unix://"+docker+"\nshutdown_grace: 20s\nspool: {dir: "+dir+"/spool}\nlisteners:\n  - {name: sites, scope_sockets: "+sockets+", mode: scoped, scopes: "+scopes+"}\n  - {name: tenants, address: 'unix://"+tenants+"', mode: scoped, scopes: "+tokens+"}\n")

			onSocket := dialUnix(t, filepath.Join(sockets, "site.sock"))
			_, _ = onSocket.Write([]byte("POST /v1.56/containers/site-web-1/attach?stream=1&stdin=1&stdout=1 HTTP/1.1\r\nHost: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"))
			onTokens := dialUnix(t, tenants)
			_, _ = onTokens.Write([]byte("POST /v1.56/containers/site-web-1/attach?stream=1&stdin=1&stdout=1 HTTP/1.1\r\nHost: docker\r\nX-Yorvogate-Scope: site\r\nX-Yorvogate-Token: " + testToken + "\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"))

			readers := map[net.Conn]*bufio.Reader{}

			for _, conn := range []net.Conn{onSocket, onTokens} {
				readers[conn] = bufio.NewReader(conn)
				if res, err := http.ReadResponse(readers[conn], nil); err != nil || res.StatusCode != http.StatusSwitchingProtocols {
					t.Fatalf("attach: %v %v", res, err)
				}
			}

			r.cancel()
			r.log.wait(t, 1, msg("stopping"))

			for conn, reader := range readers {
				echo(t, conn, reader)
			}

			if how == "removed" {
				_ = os.WriteFile(filepath.Join(scopes, "late.json"), []byte(strings.ReplaceAll(tokenless, "site", "late")), 0o600)
				_ = os.Remove(filepath.Join(scopes, "site.json"))
				_ = os.Remove(filepath.Join(tokens, "site.json"))
			}

			for conn, reader := range readers {
				if !closedWithin(conn, reader, 6*time.Second) {
					t.Error("a stream outlives its scope")
				}
			}

			r.ended(t, 6*time.Second)

			if left, _ := os.ReadDir(sockets); len(left) != 0 {
				t.Errorf("sockets left or opened: %v", left)
			}

			if n := r.log.count(func(l map[string]any) bool { return l["msg"] == "socket opened" && l["scope"] == "late" }); n != 0 {
				t.Error("a socket was opened while stopping")
			}
		})
	}
}

// When Docker has nothing more to send, what the client still sends reaches it.
func TestAStreamsHalfCloseIsPassedOn(t *testing.T) {
	dir := shortDir(t)
	got := make(chan string, 1)
	docker := dockerBut(t, dir, func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/half/attach") {
			return false
		}

		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)

			return true
		}

		_, _ = rw.WriteString("HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\nbye")
		_ = rw.Flush()
		_ = conn.(*net.UnixConn).CloseWrite()
		all, _ := io.ReadAll(rw)
		got <- string(all)
		_ = conn.Close()

		return true
	})

	ops := filepath.Join(dir, "ops.sock")
	start(t, dir, "version: 1\nupstream: unix://"+docker+"\nlisteners:\n  - {name: ops, address: 'unix://"+ops+"', mode: trusted, allow: {containers: write}}\n")

	conn := dialUnix(t, ops)
	_, _ = conn.Write([]byte("POST /v1.56/containers/half/attach?stream=1 HTTP/1.1\r\nHost: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"))
	reader := bufio.NewReader(conn)

	if res, err := http.ReadResponse(reader, nil); err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("attach: %v %v", res, err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	if said, err := io.ReadAll(reader); err != nil || string(said) != "bye" {
		t.Fatalf("read %q: %v", said, err)
	}

	time.Sleep(100 * time.Millisecond)

	if _, err := conn.Write([]byte("late")); err != nil {
		t.Fatalf("the client can't send any more: %v", err)
	}

	_ = conn.(*net.UnixConn).CloseWrite()

	select {
	case all := <-got:
		if all != "late" {
			t.Errorf("Docker got %q", all)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Docker's side didn't end")
	}
}

func deeper(n int) {
	if n == 0 {
		panic("a test's")
	}

	deeper(n - 1)
}

// A handler's panic is one line of the log, an error, with its stack in it.
func TestAPanicIsOneLine(t *testing.T) {
	var out bytes.Buffer

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	server := gate.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { deeper(40) }), slog.New(gate.SafeLog(slog.NewJSONHandler(&out, nil))))

	go func() { _ = server.Serve(listener) }()

	if res, err := http.Get("http://" + listener.Addr().String()); err == nil {
		_ = res.Body.Close()
	}

	_ = server.Shutdown(context.Background())

	if text := out.String(); strings.Count(text, "\n") != 1 || !strings.Contains(text, `"level":"ERROR"`) || !strings.Contains(text, "a test's") || strings.Count(text, "yorvogate.deeper(") < 20 {
		t.Errorf("%q", text)
	}
}
