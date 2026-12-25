package gate

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// upgrade sends a request that asks for a protocol, and gives its answer.
func upgrade(t *testing.T, server *httptest.Server, method, path, body, protocol string, headers map[string]string) (*http.Response, net.Conn) {
	t.Helper()

	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	request := method + " " + path + " HTTP/1.1\r\nHost: docker\r\nConnection: Upgrade\r\nUpgrade: " + protocol + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n"
	for k, v := range headers {
		request += k + ": " + v + "\r\n"
	}

	_, _ = conn.Write([]byte(request + "\r\n" + body))
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))

	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}

	return res, conn
}

// A scope's stream upgrades to what Docker switches it to, and Docker isn't asked for anything else.
func TestAnUpgradeIsToWhatDockerSwitchesTo(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	for _, c := range []struct{ method, path, body, to string }{
		{"POST", "/v1.56/containers/jane-php-1/attach?stream=1", "", "tcp"},
		{"GET", "/v1.56/containers/jane-php-1/attach/ws?stream=1", "", "websocket"},
		{"POST", "/v1.56/exec/exec-jane/start", `{"Detach":false}`, "tcp"},
	} {
		for _, asked := range []string{"tcp", "TCP", "websocket", "WebSocket", "h2c", "tcp, h2c", "tcp/1"} {
			before := d.count()
			res, _ := upgrade(t, server, c.method, c.path, c.body, asked, asJane)

			if strings.EqualFold(asked, c.to) {
				if res.StatusCode != http.StatusSwitchingProtocols {
					t.Errorf("%s to %s: %d", c.path, asked, res.StatusCode)
				}

				continue
			}

			buf := make([]byte, 4096)
			n, _ := res.Body.Read(buf)

			if answer := string(buf[:n]); res.StatusCode != http.StatusBadRequest || !strings.Contains(answer, `"code":"stream.upgrade-only"`) || !strings.Contains(answer, `"`+c.to+`"`) || d.count() != before {
				t.Errorf("%s to %s: %d %s", c.path, asked, res.StatusCode, answer)
			}
		}
	}
}

// On a trusted listener, whose requests aren't held to it, a protocol Docker didn't switch to is the
// client's fault, never Docker not answering.
func TestAnotherProtocolIsntDockerFailing(t *testing.T) {
	d := startDocker(t)
	log, lines := checkedLog(t)
	server := gateLogging(t, d, "server", log)

	res, _ := upgrade(t, server, "POST", "/v1.56/containers/abc/attach?stream=1", "", "h2c", nil)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("%d", res.StatusCode)
	}

	lines.waitFor(t, func(l map[string]any) bool {
		return l["msg"] == "Docker's answer not passed on" && l["code"] == "stream.upgrade-only"
	})

	for _, l := range lines.Lines() {
		if strings.Contains(l, "Docker didn't answer") {
			t.Errorf("logged: %s", l)
		}
	}
}

// Docker not answering is logged with whose request it was; a client that goes first isn't Docker's
// failing.
func TestWhoseRequestDockerDidntAnswer(t *testing.T) {
	d := startDocker(t)
	d.mu.Lock()
	d.hold = make(chan struct{})
	d.mu.Unlock()

	log, lines := checkedLog(t)
	server := gateLogging(t, d, "sites", log)

	request := "GET /v1.56/containers/json HTTP/1.1\r\nHost: docker\r\n"
	for k, v := range asJane {
		request += k + ": " + v + "\r\n"
	}

	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	_, _ = conn.Write([]byte(request + "\r\n"))

	held := func(n int32) {
		for start := time.Now(); d.holding.Load() != n; time.Sleep(5 * time.Millisecond) {
			if time.Since(start) > 5*time.Second {
				t.Fatalf("%d requests held, not %d", d.holding.Load(), n)
			}
		}
	}

	held(1)
	_ = conn.Close()
	held(0)

	// Whatever the gate says of the first request, it says before it answers another
	d.mu.Lock()
	d.hold = nil
	d.mu.Unlock()

	if status, _ := send(t, server, "GET", "/v1.56/containers/json", "", asJane); status != http.StatusOK {
		t.Fatalf("%d", status)
	}

	time.Sleep(50 * time.Millisecond)

	for _, l := range lines.Lines() {
		if strings.Contains(l, "Docker didn't answer") {
			t.Errorf("a client that went: %s", l)
		}
	}

	d.answers("cut")
	d.mu.Lock()
	d.answerWriter = nil
	d.down = true
	d.mu.Unlock()

	_, _ = send(t, server, "GET", "/v1.56/version", "", asJane)

	line := lines.waitFor(t, func(l map[string]any) bool { return l["msg"] == "Docker didn't answer" })
	if line["scope"] != "jane" || line["endpoint"] != "system.version" || line["listener"] != "sites" || line["error"] == "" {
		t.Errorf("%v", line)
	}
}
