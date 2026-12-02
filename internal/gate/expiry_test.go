package gate

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// expiring is a scope file of jane's that expires at a time, tokenless or with jane's token.
func expiring(expires time.Time, withToken bool) string {
	file := strings.Replace(tokenlessJane, `"owner"`, `"expires": "`+expires.UTC().Format(time.RFC3339)+`", "owner"`, 1)
	if withToken {
		file = strings.Replace(tokenScope("jane", token), `"owner"`, `"expires": "`+expires.UTC().Format(time.RFC3339)+`", "owner"`, 1)
	}

	return file
}

// atExpiry sets the gate's clock to a time, for the rest of the test.
func atExpiry(t *testing.T, at time.Time) {
	t.Helper()
	clock = func() time.Time { return at }
	t.Cleanup(func() { clock = time.Now })
}

// From the instant a scope expires, each of its requests is refused by the gate, Docker never asked;
// before it, it's served; another scope goes on.
func TestAnExpiredScopesRequestsAreRefused(t *testing.T) {
	d := startDocker(t)
	server, g, scopes := tokenGate(t, d)
	expires := time.Now().Add(time.Hour).Truncate(time.Second)
	writeScope(t, scopes, "jane", expiring(expires, true))
	revoke(t, g)

	atExpiry(t, expires.Add(-time.Nanosecond))

	if status, answer := send(t, server, "GET", "/v1.56/containers/json", "", asJane); status != http.StatusOK {
		t.Fatalf("before its expiry: %d %s", status, answer)
	}

	atExpiry(t, expires)
	before := d.count()

	for _, path := range []string{"/v1.56/containers/json", "/_ping", "/v1.56/version"} {
		status, answer := send(t, server, "GET", path, "", asJane)
		r := problemsOf(t, answer)

		if status != http.StatusForbidden || r.Code != CodeScopeExpired || !strings.Contains(r.Message, "scope jane expired at "+expires.UTC().Format(time.RFC3339)) ||
			len(r.Problems) != 1 || r.Problems[0].Allowed != nil {
			t.Errorf("%s at its expiry: %d %s", path, status, answer)
		}
	}

	if d.count() != before {
		t.Errorf("%d refused requests reached Docker", d.count()-before)
	}

	if status, answer := send(t, server, "GET", "/v1.56/containers/json", "", asBlog); status != http.StatusOK {
		t.Errorf("blog: %d %s", status, answer)
	}
}

// A scope's expiry ends its streams on a token listener at the next revocation; another scope's go on.
func TestAnExpiredScopesStreamsEnd(t *testing.T) {
	d := startDocker(t)
	server, g, scopes := tokenGate(t, d)
	expires := time.Now().Add(time.Hour).Truncate(time.Second)
	writeScope(t, scopes, "jane", expiring(expires, true))
	revoke(t, g)

	jane, janeReader := execStream(t, server, "exec-jane", asJane)
	blog, blogReader := execStream(t, server, "exec-blog", asBlog)

	atExpiry(t, expires.Add(-time.Nanosecond))
	revoke(t, g)
	echoes(t, jane, janeReader)

	atExpiry(t, expires)
	revoke(t, g)

	if !ended(t, jane, janeReader) {
		t.Error("jane's stream is still open")
	}

	echoes(t, blog, blogReader)
}

// On a listener with scope sockets, an expired scope's requests are refused on its socket at once
// (_ping included), and the next scan closes the socket and ends its streams.
func TestAnExpiredScopesSocketCloses(t *testing.T) {
	d := startDocker(t)
	s, scopes, dir := boundGate(t, d, "")
	expires := time.Now().Add(time.Hour).Truncate(time.Second)
	writeScope(t, scopes, "jane", expiring(expires, false))

	if err := rescan(s); err != nil {
		t.Fatal(err)
	}

	conn, err := net.Dial("unix", filepath.Join(dir, "jane.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte("POST /v1.56/exec/exec-jane/start HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 16\r\n\r\n{\"Detach\":false}"))
	reader := bufio.NewReader(conn)

	if res, err := http.ReadResponse(reader, nil); err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", res, err)
	}

	echoes(t, conn, reader)

	atExpiry(t, expires)

	if status, answer, err := on(t, filepath.Join(dir, "jane.sock"), "GET", "/_ping", "", nil); err != nil || status != http.StatusForbidden || problemsOf(t, answer).Code != CodeScopeExpired {
		t.Errorf("_ping at its expiry, before a scan: %d %s %v", status, answer, err)
	}

	if err := rescan(s); err != nil {
		t.Fatal(err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("the stream is still open: %v", err)
	}

	if got := sockets(t, dir); got != "blog.sock" {
		t.Errorf("sockets: %s", got)
	}

	// Its expiry moved later: its socket comes back at the next scan
	writeScope(t, scopes, "jane", expiring(expires.Add(time.Hour), false))

	if err := rescan(s); err != nil {
		t.Fatal(err)
	}

	if status, _, err := on(t, filepath.Join(dir, "jane.sock"), "GET", "/_ping", "", nil); err != nil || status != http.StatusOK {
		t.Errorf("its expiry moved later: %d %v", status, err)
	}
}
