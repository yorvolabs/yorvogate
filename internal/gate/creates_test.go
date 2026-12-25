package gate

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/route"
)

// settling makes creates that ended without an answer count for d, for the gates made from here on.
func settling(t *testing.T, d time.Duration) {
	t.Helper()

	was := CreatesSettle
	CreatesSettle = d

	t.Cleanup(func() { CreatesSettle = was })
}

const lateVolume = `{"Name": "ag17-late", "Labels": {"` + agentLabel + `": "ag17"}}`

// slowDocker is ag17's world, whose Docker takes until release to make the volume it's asked for, whatever
// becomes of who asked.
func slowDocker(t *testing.T) (d *removalDocker, asked chan context.Context, release chan struct{}) {
	t.Helper()

	d = startRemovalDocker(t, ag17World()...)
	asked, release = make(chan context.Context, 4), make(chan struct{})
	d.first = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/volumes/create") {
			return false
		}

		// Read whole: only then does Go's server notice that who asked went
		_, _ = io.Copy(io.Discard, r.Body)
		asked <- r.Context()

		<-release

		d.mu.Lock()
		d.objects = append(d.objects, kept{Kind: "volume", ID: "ag17-late", Name: "ag17-late", Labels: map[string]string{agentLabel: "ag17"}})
		d.mu.Unlock()

		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(lateVolume))

		return true
	}

	return d, asked, release
}

// asAg17 serves the gate as ag17's socket would.
func asAg17(t *testing.T, g *Gate) *httptest.Server {
	t.Helper()

	server := httptest.NewUnstartedServer(g)
	server.Config.BaseContext = func(net.Listener) context.Context {
		return context.WithValue(context.Background(), boundKey{}, "ag17")
	}
	server.Start()
	closeWithin(t, server)

	return server
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()

	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
	}
}

// createLate sends the volume's create for a client that goes once Docker has it.
func createLate(t *testing.T, server *httptest.Server, asked chan context.Context) context.Context {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ended := make(chan error, 1)

	go func() {
		req, _ := http.NewRequestWithContext(ctx, "POST", server.URL+"/v1.56/volumes/create", strings.NewReader(lateVolume))
		req.Header.Set("Content-Type", "application/json")

		res, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = res.Body.Close()
		}

		ended <- err
	}()

	var docker context.Context

	select {
	case docker = <-asked:
	case err := <-ended:
		t.Fatalf("answered before Docker was asked: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("Docker wasn't asked")
	}

	cancel()
	<-ended

	return docker
}

// A create sent just before the expiry, its client gone since, isn't cancelled: it holds its scope's slot
// until Docker answers, and what it makes is removed before the scope is said to be.
func TestALateCreateIsRemovedToo(t *testing.T) {
	d, asked, release := slowDocker(t)
	g, dir, _ := removalGate(t, d, true, map[string]string{"ag17": agentScope("ag17", agentLabel, time.Now().Add(time.Hour), "remove", "")})
	docker := createLate(t, asAg17(t, g), asked)

	time.Sleep(200 * time.Millisecond)

	if docker.Err() != nil {
		t.Error("the create was cancelled with its client")
	}

	if n := g.requests.of("ag17"); n != 1 {
		t.Errorf("%d requests held", n)
	}

	writeScope(t, dir, "ag17", agentScope("ag17", agentLabel, time.Now().Add(-time.Second), "remove", ""))
	scan(t, g)
	time.Sleep(200 * time.Millisecond)

	if phase, _, _, _ := g.removals.Progress("ag17"); phase != "expired" {
		t.Errorf("a create under way: %q", phase)
	}

	close(release)
	waitPhase(t, g, "ag17", "removed")

	if left := d.left("volume"); slices.Contains(left, "ag17-late") {
		t.Errorf("left: %v", left)
	}

	waitUntil(t, "the slot given back", func() bool { return g.requests.of("ag17") == 0 })
}

// Past the grace the scope's objects are removed all the same; only the word waits for the create.
func TestTheWordWaitsForACreateTheObjectsDont(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	g, _, lines := removalGate(t, d, true, nil)
	end := g.upstream.creating.begin("ag17")

	writeScope(t, g.listener.Scopes, "ag17", ag17Scopes(time.Now().Add(-removalGrace))["ag17"])
	scan(t, g)

	lines.waitFor(t, func(l map[string]any) bool {
		return l["msg"] == "scope removal waits" && strings.Contains(l["reason"].(string), "Docker hasn't answered 1 of the scope's creates")
	})

	if phase, left, _, _ := g.removals.Progress("ag17"); phase != "removing" || left != 0 || slices.Contains(d.left("volume"), "ag17-data") {
		t.Errorf("%s, %d left, volumes %v", phase, left, d.left("volume"))
	}

	d.mu.Lock()
	d.objects = append(d.objects, kept{Kind: "volume", ID: "ag17-late", Name: "ag17-late", Labels: map[string]string{agentLabel: "ag17"}})
	d.mu.Unlock()
	end(true)

	waitPhase(t, g, "ag17", "removed")

	if left := d.left("volume"); slices.Contains(left, "ag17-late") {
		t.Errorf("left: %v", left)
	}

	// Every pass's together
	if l := lines.waitFor(t, func(l map[string]any) bool { return l["msg"] == "scope removed" }); l["volumes"].(float64) < 2 {
		t.Errorf("logged: %v", l)
	}
}

// A create answered while a pass looks, after it listed: that pass isn't the last.
func TestACreateAnsweredDuringAPassIsFound(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	g, _, _ := removalGate(t, d, true, nil)
	end := g.upstream.creating.begin("ag17")
	lists := 0
	d.first = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/volumes") {
			return false
		}

		d.mu.Lock()
		defer d.mu.Unlock()

		d.list(w, r, "volume")

		// The pass's second look, its last
		if lists++; lists == 2 {
			d.objects = append(d.objects, kept{Kind: "volume", ID: "ag17-late", Name: "ag17-late", Labels: map[string]string{agentLabel: "ag17"}})
			end(true)
		}

		return true
	}

	writeScope(t, g.listener.Scopes, "ag17", ag17Scopes(time.Now().Add(-removalGrace))["ag17"])
	scan(t, g)
	waitPhase(t, g, "ag17", "removed")

	if left := d.left("volume"); slices.Contains(left, "ag17-late") {
		t.Errorf("left: %v", left)
	}
}

// A create decided on before the expiry and sent after it isn't: a removal may have looked already.
func TestACreateIsCheckedAgainOnceCounted(t *testing.T) {
	c := newCreating()
	sent := 0
	transport := createTransport{roundTrip(func(*http.Request) (*http.Response, error) { sent++; return nil, http.ErrServerClosed }), c}
	counted := ""

	r, _ := http.NewRequest("POST", "http://docker/volumes/create", nil)
	r = r.WithContext(context.WithValue(r.Context(), createKey{}, create{scope: "ag17", refused: func() *refusal {
		counted = c.unsettled("ag17")

		return refuse(http.StatusForbidden, CodeScopeExpired, nowhere, nothingAllowed, "expired")
	}}))

	if _, err := transport.RoundTrip(r); err == nil || err.Error() != "expired" || sent != 0 {
		t.Errorf("sent %d times: %v", sent, err)
	}

	if !strings.Contains(counted, "hasn't answered 1") || len(c.n) != 0 || len(c.lost) != 0 {
		t.Errorf("counted %q, then %v, lost %v", counted, c.n, c.lost)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The scope's expiry is looked up as its file has it when the create is sent.
func TestACreateSentAfterItsScopeExpiredIsRefused(t *testing.T) {
	d, asked, release := slowDocker(t)
	defer close(release)

	g, dir, _ := removalGate(t, d, true, map[string]string{"ag17": agentScope("ag17", agentLabel, time.Now().Add(time.Hour), "refuse", "")})
	s, _ := g.scopes.Get("ag17")
	r := httptest.NewRequest("POST", "/v1.56/volumes/create", nil)

	parsed, err := route.Parse("POST", "/v1.56/volumes/create", route.Version{}, config.Highest)
	if err != nil {
		t.Fatal(err)
	}

	out := g.forwarding(r, slog.New(slog.DiscardHandler), &scoped{scope: s, req: parsed, path: "/v1.56/volumes/create"}, []byte(lateVolume), http.Header{}, nil)

	writeScope(t, dir, "ag17", agentScope("ag17", agentLabel, time.Now().Add(-time.Second), "refuse", ""))
	scan(t, g)

	answer := httptest.NewRecorder()
	g.upstream.Forward(answer, out)

	if answer.Code != http.StatusForbidden || !strings.Contains(answer.Body.String(), "yorvogate: scope ag17 expired at") || len(asked) != 0 {
		t.Errorf("%d %s", answer.Code, answer.Body)
	}
}

// The line that takes an allowed one back is the same request's: its ID, listener and scope.
func TestNotForwardedIsTheRequestsLine(t *testing.T) {
	d, asked, release := slowDocker(t)
	defer close(release)

	g, _, lines := removalGate(t, d, true, map[string]string{"ag17": agentScope("ag17", agentLabel, time.Now().Add(time.Hour), "refuse", "")})

	was := g.upstream.proxy.Transport
	g.upstream.proxy.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		// Between the decision and the sending
		writeScope(t, g.listener.Scopes, "ag17", agentScope("ag17", agentLabel, time.Now().Add(-time.Second), "refuse", ""))
		scan(t, g)

		return was.RoundTrip(r)
	})

	status, answer := send(t, asAg17(t, g), "POST", "/v1.56/volumes/create", lateVolume, nil)
	if status != http.StatusForbidden || !strings.Contains(message(t, answer), "scope ag17 expired at") || len(asked) != 0 {
		t.Errorf("%d %s", status, answer)
	}

	create := func(msg string) map[string]any {
		return lines.waitFor(t, func(l map[string]any) bool { return l["msg"] == msg && l["path"] == "/v1.56/volumes/create" })
	}

	allowed, back := create("allowed"), create("not forwarded")
	for _, field := range []string{"request_id", "listener", "scope", "endpoint", "method"} {
		if back[field] == nil || back[field] != allowed[field] {
			t.Errorf("%s: %v, allowed's %v", field, back[field], allowed[field])
		}
	}

	if back["code"] != string(CodeScopeExpired) || back["reason"] == nil {
		t.Errorf("%v", back)
	}
}

// Docker gone without an answer: what it was asked for may be made yet, for a while.
func TestACreateWithoutAnAnswerCountsForAWhile(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	d.first = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/volumes/create") {
			panic(http.ErrAbortHandler)
		}

		return false
	}

	g, dir, lines := removalGate(t, d, true, map[string]string{"ag17": agentScope("ag17", agentLabel, time.Now().Add(time.Hour), "remove", "")})
	g.upstream.creating.settle = time.Second

	status, answer := send(t, asAg17(t, g), "POST", "/v1.56/volumes/create", lateVolume, nil)
	lost := time.Now()

	if status != http.StatusBadGateway {
		t.Fatalf("%d %s", status, answer)
	}

	writeScope(t, dir, "ag17", agentScope("ag17", agentLabel, time.Now().Add(-time.Second), "remove", ""))
	// Docker was marked down by it: its defaults read again, as the watch does
	g.defaults.Read(context.Background())
	// Past its own start's wait
	g.upstream.creating.started = lost.Add(-time.Hour)
	scan(t, g)

	lines.waitFor(t, func(l map[string]any) bool {
		return l["msg"] == "scope removal waits" && strings.Contains(l["reason"].(string), "without an answer")
	})
	waitPhase(t, g, "ag17", "removed")

	if took := time.Since(lost); took < 900*time.Millisecond {
		t.Errorf("removed %v after", took)
	}
}

// After a start, a create an earlier process sent may still end.
func TestARemovalAfterAStartWaits(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	g, _, _ := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Hour)))
	waitPhase(t, g, "ag17", "removed")

	settling(t, time.Second)

	started := time.Now()
	again, _ := restarted(t, g)
	scan(t, again)
	waitPhase(t, again, "ag17", "removing")
	waitPhase(t, again, "ag17", "removed")

	if took := time.Since(started); took < time.Second {
		t.Errorf("removed %v after the start", took)
	}
}

// A stop waits for Docker's answer to a create whose client went, for its grace at most.
func TestAStopEndsCreates(t *testing.T) {
	d, asked, release := slowDocker(t)
	g, _, _ := removalGate(t, d, true, map[string]string{"ag17": agentScope("ag17", agentLabel, time.Now().Add(time.Hour), "refuse", "")})
	docker := createLate(t, asAg17(t, g), asked)

	grace, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	started := time.Now()
	g.upstream.Drain(grace)

	if took := time.Since(started); took < 250*time.Millisecond {
		t.Errorf("it waited %v", took)
	}

	select {
	case <-docker.Done():
	case <-time.After(5 * time.Second):
		t.Error("the create goes on")
	}

	close(release)
	waitUntil(t, "none under way", func() bool { return g.upstream.creating.all.wait(grace) == nil })
	g.upstream.Drain(context.Background())
}

// A scope whose socket couldn't be opened says why, and doesn't match what's waited for until it's open.
func TestTheStatusSaysASocketCouldntBeOpened(t *testing.T) {
	defer func(d time.Duration) { statusWait = d }(statusWait)
	statusWait = 500 * time.Millisecond

	d := startDocker(t)
	scopes := t.TempDir()

	sockets, err := os.MkdirTemp("", "yg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockets)

	c, err := config.Parse([]byte("version: 1\nupstream: unix://" + d.socket + "\nlisteners:\n" +
		"  - {name: server, address: 'tcp://127.0.0.1:2375', mode: trusted, allow: {system: read}}\n" +
		"  - {name: sites, scope_sockets: " + sockets + ", mode: scoped, scopes: " + scopes + "}\n"))
	if err != nil {
		t.Fatal(err)
	}

	log, _ := checkedLog(t)
	registry, upstream := Registry(c), NewUpstream(c, log)
	server := httptest.NewServer(New(c, c.Listeners[0], upstream, registry, readDefaults(c), NewSpool(c), log))
	closeWithin(t, server)

	s, err := NewSockets(New(c, c.Listeners[1], upstream, registry, readDefaults(c), NewSpool(c), log), log)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { now, cancel := context.WithCancel(context.Background()); cancel(); s.Drain(now, "shutdown") })

	stop, stopped := make(chan struct{}), make(chan struct{})
	defer func() { close(stop); <-stopped }()

	in := filepath.Join(sockets, "kate.sock", "x")
	_ = os.MkdirAll(in, 0o700)
	digest := writeAtomically(t, scopes, "kate", strings.ReplaceAll(tokenlessBlog, "blog", "kate"))

	scanned := func() { _ = rescan(s); registry.Publish() }
	scanned()

	go func() {
		defer close(stopped)

		for {
			select {
			case <-registry.Requests():
				scanned()
			case <-stop:
				return
			}
		}
	}()

	path := "/_yorvogate/v1/scopes/kate"
	if code, a := status(t, server, path); code != 200 || a.State != "loaded" || !strings.Contains(a.SocketError, "kate.sock") {
		t.Errorf("%d %+v", code, a)
	}

	if code, a := status(t, server, path+"?sha256="+digest); code != http.StatusRequestTimeout || *a.Matched || a.SocketError == "" {
		t.Errorf("waited: %d %+v", code, a)
	}

	// Put right, with no file changed: the wait ends with it
	_ = os.RemoveAll(filepath.Dir(in))

	if code, a := status(t, server, path+"?sha256="+digest); code != 200 || !*a.Matched || a.SocketError != "" {
		t.Errorf("open: %d %+v", code, a)
	}
}

// A scope's client on its own socket isn't told why a request couldn't be decided on either.
func TestWhyIsntSaidOnAScopesSocket(t *testing.T) {
	d := startDocker(t)
	_, _, dir := boundGate(t, d, "")
	_ = os.Remove(d.socket)

	code, answer, err := on(t, filepath.Join(dir, "jane.sock"), "GET", "/v1.56/containers/jane-php-1/json", "", nil)
	if err != nil || code != http.StatusInternalServerError || message(t, answer) != "yorvogate: the request couldn't be decided on" {
		t.Errorf("%d %s %v", code, answer, err)
	}
}
