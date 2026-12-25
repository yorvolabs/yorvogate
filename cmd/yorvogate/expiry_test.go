package main

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yorvolabs/yorvogate/internal/gate"
)

// At a scope's expiry, with no scan due for an hour, its socket closes and its stream ends at once,
// and its expiry is logged once; a scope expiring later goes on.
func TestAScopesSocketClosesAtItsExpiry(t *testing.T) {
	noScans(t)
	dir := t.TempDir()
	docker := fakeDocker(t, dir)
	scopes, sockets := filepath.Join(dir, "scopes"), filepath.Join(dir, "s")
	_ = os.Mkdir(scopes, 0o700)
	_ = os.Mkdir(sockets, 0o700)

	expires := time.Now().Truncate(time.Second).Add(3 * time.Second)
	at := expires.UTC().Format(time.RFC3339)
	_ = os.WriteFile(filepath.Join(scopes, "site.json"), []byte(`{"version": 1, "expires": "`+at+`", "on_expiry": "refuse", "owner": {"label": "com.docker.compose.project", "value": "site"}, "prefixes": ["site-"]}`), 0o600)
	// blog expires later: it isn't told of
	later := expires.Add(time.Hour).UTC().Format(time.RFC3339)
	_ = os.WriteFile(filepath.Join(scopes, "blog.json"), []byte(`{"version": 1, "expires": "`+later+`", "owner": {"label": "com.docker.compose.project", "value": "blog"}, "prefixes": ["blog-"]}`), 0o600)

	r := start(t, dir, "version: 1\nupstream: unix://"+docker+"\nlisteners:\n  - {name: sites, scope_sockets: "+sockets+", mode: scoped, scopes: "+scopes+"}\n")
	site := filepath.Join(sockets, "site.sock")

	if code, body := status(t, over(site), "/_ping"); code != http.StatusOK {
		t.Fatalf("before its expiry: %d %s", code, body)
	}

	conn, err := net.Dial("unix", site)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	reader := attach(t, conn)

	_ = conn.SetReadDeadline(expires.Add(2 * time.Second))
	_, err = reader.ReadByte()
	ended := time.Now()

	if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("the stream: %v", err)
	}

	if ended.Before(expires) || ended.After(expires.Add(time.Second)) {
		t.Errorf("the stream ended at %v, its scope expiring at %v", ended, expires)
	}

	if _, err := os.Stat(site); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("its socket: %v", err)
	}

	logged := r.log.wait(t, 1, func(m map[string]any) bool { return m["msg"] == "scope expired" })
	if logged["listener"] != "sites" || logged["scope"] != "site" || logged["expires"] != at {
		t.Errorf("logged: %v", logged)
	}

	if code, body := status(t, over(filepath.Join(sockets, "blog.sock")), "/_ping"); code != http.StatusOK {
		t.Errorf("blog: %d %s", code, body)
	}

	// Another scan, seen by the socket it opens, tells it no more
	_ = os.WriteFile(filepath.Join(scopes, "late.json"), []byte(`{"version": 1, "owner": {"label": "com.docker.compose.project", "value": "late"}, "prefixes": ["late-"]}`), 0o600)
	hup(t)

	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(sockets, "late.sock")); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatal("no scan after SIGHUP")
		}
	}

	if n := r.log.count(func(m map[string]any) bool { return m["msg"] == "scope expired" }); n != 1 {
		t.Errorf("logged %d times", n)
	}
}

// On a listener that allows it, an expired scope that asks for it has its objects removed by the
// running gate, at its start and at an expiry while it serves; a reload turning expiry_removal off refuses such a file, and its socket closes.
func TestServeRemovesAtExpiryWhereAllowed(t *testing.T) {
	defer func(d time.Duration) { gate.CreatesSettle = d }(gate.CreatesSettle)
	gate.CreatesSettle = 0

	noScans(t)
	dir := t.TempDir()
	docker := fakeDocker(t, dir)
	scopes, sockets := filepath.Join(dir, "scopes"), filepath.Join(dir, "s")
	_ = os.Mkdir(scopes, 0o700)
	_ = os.Mkdir(sockets, 0o700)

	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	// Expires while it serves, with no scan due for an hour
	shortly := time.Now().Truncate(time.Second).Add(2 * time.Second).UTC().Format(time.RFC3339)
	_ = os.WriteFile(filepath.Join(scopes, "brief.json"), []byte(`{"version": 1, "expires": "`+shortly+`", "on_expiry": "remove", "owner": {"label": "org.example.agent", "value": "brief"}, "prefixes": ["brief-"]}`), 0o600)
	_ = os.WriteFile(filepath.Join(scopes, "agent.json"), []byte(`{"version": 1, "expires": "`+past+`", "on_expiry": "remove", "owner": {"label": "org.example.agent", "value": "agent"}, "prefixes": ["agent-"]}`), 0o600)
	_ = os.WriteFile(filepath.Join(scopes, "later.json"), []byte(`{"version": 1, "expires": "`+soon+`", "on_expiry": "remove", "owner": {"label": "org.example.agent", "value": "later"}, "prefixes": ["later-"]}`), 0o600)

	config := func(allowed string) string {
		return "version: 1\nupstream: unix://" + docker + "\nstate_file: " + filepath.Join(dir, "state.json") + "\nlisteners:\n  - {name: agents, scope_sockets: " + sockets + ", mode: scoped, scopes: " + scopes + ", expiry_removal: " + allowed + "}\n"
	}

	r := start(t, dir, config("true"))

	removed := r.log.wait(t, 1, func(m map[string]any) bool { return m["msg"] == "scope removed" && m["scope"] == "agent" })
	if removed["containers"] != 0.0 {
		t.Errorf("logged: %v", removed)
	}

	r.log.wait(t, 1, func(m map[string]any) bool { return m["msg"] == "scope removed" && m["scope"] == "brief" })

	later := filepath.Join(sockets, "later.sock")
	if code, body := status(t, over(later), "/_ping"); code != http.StatusOK {
		t.Fatalf("later: %d %s", code, body)
	}

	r.write(t, config("false"))
	hup(t)

	r.log.wait(t, 1, msg("configuration reloaded"))

	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(later); errors.Is(err, os.ErrNotExist) {
			break
		} else if time.Now().After(deadline) {
			t.Fatal("later's socket is still open with expiry_removal off")
		}
	}
}
