package gate

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// shortTimeouts are a body's deadlines in these tests, all shorter than what outlives them (later).
const later = 700 * time.Millisecond

func shortTimeouts(t *testing.T) {
	t.Helper()

	body, unread := bodyReadTimeout.get(), unreadTimeout.get()
	bodyReadTimeout.set(300 * time.Millisecond)
	unreadTimeout.set(100 * time.Millisecond)

	t.Cleanup(func() { bodyReadTimeout.set(body); unreadTimeout.set(unread) })
}

const janesCredentials = "X-YorvoGate-Scope: jane\r\nX-YorvoGate-Token: " + token + "\r\n"

// start sends the start of a request: its line, its headers, and what of its body is there.
func (c *peer) start(line, headers, body string) {
	c.t.Helper()

	if _, err := io.WriteString(c.conn, line+" HTTP/1.1\r\nHost: docker\r\n"+headers+"\r\n"+body); err != nil {
		c.t.Fatal(err)
	}
}

// Whatever a request is, the part of its body that never comes holds its connection, and its scope's
// request slot, only until a deadline: over a real connection, its length said or chunked.
func TestABodyThatNeverComesIsEnded(t *testing.T) {
	d := startDocker(t)

	shortTimeouts(t)
	addr, g, _ := limitedGate(t, d, "{requests: 1}", 8)

	for _, c := range []struct {
		what, line, credentials string
		status                  int
		code                    Code
	}{
		{"a body to check", "POST /v1.56/containers/create?name=jane-php-1", janesCredentials, http.StatusBadRequest, CodeBodyUnreadable},
		{"no credentials", "POST /v1.56/containers/create?name=jane-php-1", "", http.StatusUnauthorized, CodeAuthRejected},
		{"a wrong token", "POST /v1.56/containers/create?name=jane-php-1", "X-YorvoGate-Scope: jane\r\nX-YorvoGate-Token: wrong\r\n", http.StatusUnauthorized, CodeAuthRejected},
		{"no such endpoint", "POST /v1.56/nothing", janesCredentials, http.StatusForbidden, CodeUnknownEndpoint},
		{"YorvoGate's own endpoint", "POST /_yorvogate/v1/scopes/jane", "", http.StatusForbidden, CodeListenerDenies},
		{"an archive refused", "PUT /v1.56/containers/blog-php-1/archive?path=%2Ftmp", janesCredentials, http.StatusNotFound, CodeNotFound},
	} {
		for how, sent := range map[string][2]string{
			"its length said": {"Content-Length: 100\r\n", `{"Image`},
			"chunked":         {"Transfer-Encoding: chunked\r\n", "7\r\n{\"Image\r\n"},
		} {
			p := dial(t, addr)
			started := time.Now()

			p.start(c.line, "Content-Type: application/json\r\n"+c.credentials+sent[0], sent[1])

			if status, code, _ := p.answer(); status != c.status || code != string(c.code) {
				t.Errorf("%s, %s: %d %s, want %d %s", c.what, how, status, code, c.status, c.code)
			}

			if !p.closed() {
				t.Errorf("%s, %s: the connection stays open", c.what, how)
			}

			if took := time.Since(started); took > 3*time.Second {
				t.Errorf("%s, %s: ended after %v", c.what, how, took)
			}

			eventually(t, c.what+": the scope's slot given back", func() bool { return g.requests.of("jane") == 0 })
		}
	}
}

// A body that stops once it's too large, and an upload that stops once Docker has answered, are ended
// within the deadline of a body nobody reads, not the longer one they were read under.
func TestTheRestOfABodyNobodyReadsIsntWaitedFor(t *testing.T) {
	d := startDocker(t)
	d.noArchives = true

	shortTimeouts(t)
	bodyReadTimeout.set(20 * time.Second)

	addr, g, c := limitedGate(t, d, "{}", 8)
	over := int(min(c.BodyLimit, maxCreateBody)) + 8<<10

	try := func(what, line, sent string, length, want int) {
		p := dial(t, addr)
		started := time.Now()

		p.start(line, janesCredentials+fmt.Sprintf("Content-Length: %d\r\n", length), sent)

		if status, code, _ := p.answer(); status != want {
			t.Errorf("%s: %d %s, want %d", what, status, code, want)
		}

		if !p.closed() {
			t.Errorf("%s: the connection stays open", what)
		}

		if took := time.Since(started); took > 3*time.Second {
			t.Errorf("%s: ended after %v", what, took)
		}

		eventually(t, what+": the scope's slot given back", func() bool { return g.requests.of("jane") == 0 })
	}

	try("too large", "POST /v1.56/containers/create?name=jane-php-1", strings.Repeat(" ", over), over+100, http.StatusRequestEntityTooLarge)

	try("answered before it was all there", "PUT /v1.56/containers/jane-php-1/archive?path=%2Ftmp", "a tar", 100, http.StatusNotFound)
}

// Once nobody wants a body, it ends at one time, whatever deadlines its reader gives it.
func TestAnUnwantedBodyEndsAtOneTime(t *testing.T) {
	var last time.Time

	a := &arriving{ReadCloser: io.NopCloser(strings.NewReader("a tar")), deadline: func(at time.Time) error {
		last = at

		return nil
	}}

	read := newStalled(a, a.Close, a.deadline)
	before := time.Now().Add(unreadTimeout.get())

	a.unwanted()

	after := time.Now().Add(unreadTimeout.get())

	for range 3 {
		if n, err := read.Read(make([]byte, 1)); n != 1 || err != nil {
			t.Fatalf("what still comes: %d %v", n, err)
		}

		if last.Before(before) || last.After(after) {
			t.Errorf("the deadline is %v, want it between %v and %v", last, before, after)
		}
	}
}

// A connection whose request failed to authenticate is closed at once, not after the server's
// half-second linger: it holds a slot of the listener's.
func TestAConnectionThatDoesntAuthenticateIsClosedSoon(t *testing.T) {
	d := startDocker(t)
	addr, _, _ := limitedGate(t, d, "{}", 1)

	for range 3 {
		p := dial(t, addr)
		p.start("POST /v1.56/containers/create", "Content-Length: 1048576\r\n", "some")

		if status, _, _ := p.answer(); status != http.StatusUnauthorized {
			t.Fatalf("%d", status)
		}

		// It keeps its end open; the next one gets the slot
		started := time.Now()

		if status, _, _ := dial(t, addr).ask("jane", token); status != http.StatusOK {
			t.Fatalf("jane: %d", status)
		}

		if took := time.Since(started); took > 400*time.Millisecond {
			t.Errorf("the slot was free after %v", took)
		}
	}
}

// As many clients as a listener takes before they authenticate, each with a body that never comes,
// don't keep a scope out.
func TestRefusedClientsFreeTheListenersSlots(t *testing.T) {
	d := startDocker(t)

	shortTimeouts(t)
	addr, _, _ := limitedGate(t, d, "{}", MaxConnections)

	for range MaxConnections {
		dial(t, addr).start("POST /v1.56/containers/create", "Content-Length: 1\r\n", "")
	}

	started := time.Now()

	if status, code, _ := dial(t, addr).ask("jane", token); status != http.StatusOK {
		t.Errorf("jane: %d %s", status, code)
	}

	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("jane waited %v", took)
	}
}

// A body's deadline ends with the body: an answer that takes longer, or a stream, isn't cut by it.
func TestAnAnswerOutlastsItsBodysDeadline(t *testing.T) {
	d := startDocker(t)
	d.late = later

	shortTimeouts(t)

	stall := loadStall
	loadStall = 300 * time.Millisecond

	defer func() { loadStall = stall }()

	addr, _, _ := limitedGate(t, d, "{}", 8)

	for what, r := range map[string][3]string{
		"no body":             {"POST /v1.56/containers/jane-php-1/wait", "", ""},
		"a body checked":      {"POST /v1.56/volumes/create", "Content-Type: application/json\r\nContent-Length: %d\r\n", `{"Name":"jane-new","Labels":{"com.docker.compose.project":"jane"}}`},
		"an archive":          {"PUT /v1.56/containers/jane-php-1/archive?path=%2Ftmp", "Content-Type: application/x-tar\r\nContent-Length: %d\r\n", "a tar"},
		"an archive, chunked": {"PUT /v1.56/containers/jane-php-1/archive?path=%2Ftmp", "Content-Type: application/x-tar\r\nTransfer-Encoding: chunked\r\n", "5\r\na tar\r\n0\r\n\r\n"},
	} {
		headers := r[1]
		if strings.Contains(headers, "%d") {
			headers = fmt.Sprintf(headers, len(r[2]))
		}

		p := dial(t, addr)
		p.start(r[0], janesCredentials+headers, r[2])

		if status, code, _ := p.answer(); status != http.StatusOK {
			t.Errorf("%s: %d %s", what, status, code)

			continue
		}

		// And the connection serves another
		if status, code, _ := p.ask("jane", token); status != http.StatusOK {
			t.Errorf("%s, the next request: %d %s", what, status, code)
		}
	}

	// A stream, silent for longer than any deadline
	p := dial(t, addr)
	p.start("POST /v1.56/containers/jane-php-1/attach?stream=1&stdin=1", janesCredentials+"Connection: Upgrade\r\nUpgrade: tcp\r\n", "")

	if res, err := http.ReadResponse(p.read, nil); err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("the stream: %v %v", res, err)
	}

	time.Sleep(later)
	p.echoes("hello")
}

// echoes writes to a stream, and reads it back.
func (c *peer) echoes(text string) {
	c.t.Helper()

	_, _ = io.WriteString(c.conn, text)
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	got := make([]byte, len(text))
	if _, err := io.ReadFull(c.read, got); err != nil || string(got) != text {
		c.t.Errorf("the stream: %q %v", got, err)
	}
}

// A trusted client's body takes as long as it does.
func TestATrustedBodyTakesItsTime(t *testing.T) {
	d := startDocker(t)

	shortTimeouts(t)
	server := gate(t, d, "server")

	p := dial(t, strings.TrimPrefix(server.URL, "http://"))
	p.start("POST /v1.56/exec/abc/start", "Content-Type: application/json\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 16\r\n", `{"Deta`)
	time.Sleep(later)

	_, _ = io.WriteString(p.conn, `ch":false}`)

	if res, err := http.ReadResponse(p.read, nil); err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("the stream: %v %v", res, err)
	}

	p.echoes("hello")

	if got := d.last().body; got != `{"Detach":false}` {
		t.Errorf("Docker got the body %q", got)
	}
}

// What tells of an answer to come isn't Docker's answer: the body it waits for is still wanted.
func TestAnAnswerBeginsWithItsOwnStatus(t *testing.T) {
	for _, code := range []int{http.StatusContinue, http.StatusProcessing, http.StatusEarlyHints, http.StatusSwitchingProtocols, http.StatusOK, http.StatusNotFound} {
		begun := 0
		a := &answerTimer{ResponseWriter: httptest.NewRecorder(), begins: func() { begun++ }}

		a.WriteHeader(code)

		if want := map[bool]int{true: 1}[code == http.StatusSwitchingProtocols || code >= 200]; begun != want || a.answered.IsZero() != (want == 0) {
			t.Errorf("%d: begun %d times", code, begun)
		}
	}
}

// A deadline set as the body ends doesn't outlast it.
func TestNoDeadlineOutlastsABody(t *testing.T) {
	for range 2000 {
		var last time.Time

		a := &arriving{ReadCloser: io.NopCloser(strings.NewReader("")), deadline: func(at time.Time) error {
			last = at

			return nil
		}}

		done := make(chan struct{})

		go func() { a.unwanted(); close(done) }()

		_, _ = a.Read(make([]byte, 1))
		<-done

		if !last.IsZero() {
			t.Fatalf("the deadline is %v", last)
		}
	}
}
