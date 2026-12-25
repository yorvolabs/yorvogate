package gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/yorvolabs/yorvogate/internal/config"
)

// janesFile writes jane's scope file again, with another token when one is given and any other change,
// and reads it as a scan does.
func janesFile(t *testing.T, server *httptest.Server, c *config.Config, with string, change func(string) string) {
	t.Helper()

	if with == "" {
		with = token
	}

	sum := sha256.Sum256([]byte(with))
	content := strings.Replace(scopeFile, "%s", hex.EncodeToString(sum[:]), 1)

	if change != nil {
		changed := change(content)
		if changed == content {
			t.Fatal("the scope's file didn't change")
		}

		content = changed
	}

	writeScope(t, c.Listeners[0].Scopes, "jane", content)
	reread(t, server)
}

func reread(t *testing.T, server *httptest.Server) {
	t.Helper()

	if err := server.Config.Handler.(*Gate).registry.Reload(); err != nil {
		t.Fatal(err)
	}
}

// An approval is its scope's file's: a scope removed and made again under the same name, with another
// credential, doesn't have it, and neither does the same file put back.
func TestAnApprovalEndsWithItsScopesFile(t *testing.T) {
	const newToken = "another-token-of-at-least-32-bytes-0123456789"

	for name, back := range map[string]string{"another credential": newToken, "the same file": token} {
		t.Run(name, func(t *testing.T) {
			d := startDocker(t)
			a := NewApprovals()
			c := askingConfig(t, d, widely, noHold)
			server, lines := askingGate(t, d, c, "ask", a)
			registry := server.Config.Handler.(*Gate).registry
			body := encode(withNetAdmin())

			id := asked(t, server, "POST", createJane, body, asJane)
			approve(t, a, id)

			if err := os.Remove(filepath.Join(c.Listeners[0].Scopes, "jane.json")); err != nil {
				t.Fatal(err)
			}

			reread(t, server)
			a.RetainScopes(registry)

			line := lines.waitFor(t, func(l map[string]any) bool { return l["event"] == "expired" && l["approval_id"] == id })
			if line["why"] != "scope-changed" {
				t.Errorf("why %v", line["why"])
			}

			janesFile(t, server, c, back, nil)
			a.RetainScopes(registry)

			before := d.count()
			as := map[string]string{ScopeHeader: "jane", TokenHeader: back}

			if again := asked(t, server, "POST", createJane, body, as); again == id || d.count() != before {
				t.Errorf("the old scope's approval was used (%d forwarded)", d.count()-before)
			}
		})
	}
}

// Between the scope files' reading and the approvals' learning of it, nothing is used or asked.
func TestNothingIsAskedUnderAnotherFile(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	c := askingConfig(t, d, widely, noHold)
	server, _ := askingGate(t, d, c, "ask", a)
	body := encode(withNetAdmin())

	approve(t, a, asked(t, server, "POST", createJane, body, asJane))
	janesFile(t, server, c, "", func(s string) string { return s + "\n" })

	before := d.count()
	status, answer := send(t, server, "POST", createJane, body, asJane)

	if got := refusalOf(t, answer); status != http.StatusForbidden || got.Approval != nil || got.Code == CodeApprovalPending || d.count() != before {
		t.Errorf("%d %s", status, answer)
	}
}

// A held request is decided on what's in effect once it's answered: with its scope's file changed (a
// shared network taken away, its token replaced), its listener's policy changed, or Docker's defaults
// unsafe by then, it isn't run, though it was approved.
func TestAHeldRequestRunsUnderWhatsInEffect(t *testing.T) {
	// Whether the approvals have learned of the change or not
	for _, told := range []bool{false, true} {
		for name, change := range map[string]func(t *testing.T, d *docker, server *httptest.Server, c *config.Config, live *Live, a *Approvals){
			"a shared network taken away": func(t *testing.T, _ *docker, server *httptest.Server, c *config.Config, _ *Live, a *Approvals) {
				janesFile(t, server, c, "", func(s string) string { return strings.Replace(s, `, "quire-egress": {}`, "", 1) })
				if told {
					a.RetainScopes(server.Config.Handler.(*Gate).registry)
				}
			},
			"its token replaced": func(t *testing.T, _ *docker, server *httptest.Server, c *config.Config, _ *Live, a *Approvals) {
				janesFile(t, server, c, "another-token-of-at-least-32-bytes-0123456789", nil)
				if told {
					a.RetainScopes(server.Config.Handler.(*Gate).registry)
				}
			},
			"the policy narrowed": func(t *testing.T, d *docker, _ *httptest.Server, _ *config.Config, live *Live, a *Approvals) {
				next := askingConfig(t, d, `{max_pids: 4096}`, someHold)
				live.Swap(next, "")
				if told {
					a.Retain(next)
				}
			},
			"the policy changed elsewhere": func(t *testing.T, d *docker, _ *httptest.Server, _ *config.Config, live *Live, a *Approvals) {
				// What was asked is still approvable, but wasn't asked under this policy
				next := askingConfig(t, d, `{capabilities: [NET_ADMIN]}`, someHold)
				live.Swap(next, "")
				if told {
					a.Retain(next)
				}
			},
			"Docker's defaults unsafe": func(_ *testing.T, d *docker, server *httptest.Server, _ *config.Config, _ *Live, _ *Approvals) {
				d.mu.Lock()
				d.info = map[string]any{"SecurityOptions": []string{"name=apparmor,profile=default", "name=seccomp,profile=unconfined", "name=cgroupns"}, "DefaultRuntime": "runc"}
				d.mu.Unlock()
				server.Config.Handler.(*Gate).defaults.Read(context.Background())
			},
		} {
			t.Run(fmt.Sprintf("%s/told %v", name, told), func(t *testing.T) {
				d := startDocker(t)
				a := NewApprovals()
				c := askingConfig(t, d, widely, someHold)
				server, _ := askingGate(t, d, c, "ask", a)
				live := NewLive(c, "")
				server.Config.Handler.(*Gate).Follow(live)

				before := d.count()
				done := make(chan string, 1)

				go func() {
					_, answer := send(t, server, "POST", createJane, encode(withNetAdmin()), asJane)
					done <- answer
				}()

				id := waitForAsk(t, a)
				change(t, d, server, c, live, a)

				// Ended already, when the approvals were told: it can't be approved
				_, _ = a.decide(id, true, &operator, "", func(string) time.Duration { return time.Minute })

				got := refusalOf(t, <-done)
				if got.Code == "" || d.count() != before {
					t.Errorf("%+v (%d forwarded)", got, d.count()-before)
				}

				if want := CodeDefaultsUnsafe; (name == "Docker's defaults unsafe") != (got.Code == want) {
					t.Errorf("code %s", got.Code)
				}
			})
		}
	}
}

// A request whose body ends after a reload is asked nothing under the policy it began under.
func TestABodyTrickledAcrossAReload(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	c := askingConfig(t, d, widely, noHold)
	server, _ := askingGate(t, d, c, "ask", a)
	live := NewLive(c, "")
	server.Config.Handler.(*Gate).Follow(live)

	body := encode(withNetAdmin())
	first := asked(t, server, "POST", createJane, body, asJane)
	approve(t, a, first)

	reader, writer := io.Pipe()
	req, _ := http.NewRequest("POST", server.URL+createJane, reader)

	for k, v := range asJane {
		req.Header.Set(k, v)
	}

	req.Header.Set("Content-Type", "application/json")

	done := make(chan string, 1)

	go func() {
		res, err := server.Client().Do(req)
		if err != nil {
			done <- err.Error()

			return
		}
		defer res.Body.Close()

		answer, _ := io.ReadAll(res.Body)
		done <- string(answer)
	}()

	_, _ = writer.Write([]byte(body[:10]))

	// The request has begun: it's in flight in its scope
	time.Sleep(200 * time.Millisecond)

	next := askingConfig(t, d, `{max_pids: 4096}`, noHold)
	live.Swap(next, "")
	a.Retain(next)

	before := d.count()
	_, _ = writer.Write([]byte(body[10:]))
	_ = writer.Close()

	if got := refusalOf(t, <-done); got.Approval != nil || got.Code == "" || d.count() != before {
		t.Errorf("%+v (%d forwarded)", got, d.count()-before)
	}

	if n := a.pendingCount(); n != 0 {
		t.Errorf("%d asks under a policy that's gone", n)
	}
}

// Only the users the configuration lists see and answer asks, on every route, and root alone when it
// lists none: the others who may connect have the monitoring.
func TestWhoMayApprove(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	c := askingConfig(t, d, widely, noHold)
	server, lines := askingGate(t, d, c, "ask", a)
	id := asked(t, server, "POST", createJane, encode(withNetAdmin()), asJane)

	unset, other := *c, *c
	unset.Admin = &config.Admin{Address: c.Admin.Address}
	other.Admin = &config.Admin{Address: c.Admin.Address, ApproverUIDs: []uint32{1000, 1002}}
	live := NewLive(c, "")
	handler := Admin(live, NewMetrics(false), nil, nil, nil, a)

	for _, x := range []struct {
		config *config.Config
		uid    uint32
		may    bool
	}{
		{&unset, 0, true}, {&unset, 1000, false}, {&unset, 1001, false},
		{&other, 1000, true}, {&other, 1002, true}, {&other, 1001, false}, {&other, 0, false},
	} {
		live.Swap(x.config, "")
		admin := httptest.NewServer(asPeer(handler, x.uid))

		// An answer that isn't one, so nothing is decided
		for _, r := range [][3]string{{"GET", "/approvals", ""}, {"GET", "/approvals/" + id, ""}, {"POST", "/approvals/" + id, `{"decision": "maybe"}`}} {
			status, answer := send(t, admin, r[0], r[1], r[2], nil)
			if (status != http.StatusForbidden) != x.may || !x.may && (strings.Contains(answer, "jane") || !strings.Contains(answer, "admin.approver_uids")) {
				t.Errorf("uid %d with %v: %s %s: %d %s", x.uid, x.config.Admin.ApproverUIDs, r[0], r[1], status, answer)
			}
		}

		if !x.may {
			if status, _ := send(t, admin, "POST", "/approvals/"+id, `{"decision": "approve"}`, nil); status != http.StatusForbidden {
				t.Errorf("uid %d approved: %d", x.uid, status)
			}

			if status, _ := send(t, admin, "GET", "/healthz", "", nil); status != http.StatusOK {
				t.Errorf("uid %d: healthz %d", x.uid, status)
			}
		}

		admin.Close()
	}

	if x, _ := a.show(id, nil); x.State != askPending {
		t.Errorf("the ask is %s", x.State)
	}

	_ = lines
}

// A few scopes don't take every ask: past half, a scope that has one gets no other, and one that has
// none does.
func TestAsksAreShared(t *testing.T) {
	a := NewApprovals()
	a.policies = map[string]string{"l": "p"}
	a.files = map[string]map[string]string{"l": {}}

	add := func(scope, key string) error {
		a.files["l"][scope] = "f"
		_, err := a.asked("l", scope, "container.create", key, "p", "f", Effects{}, time.Minute, 16)

		return err
	}

	for s := range maxAsks / 2 / 16 {
		for k := range 16 {
			if err := add(fmt.Sprint("s", s), fmt.Sprint(s, "/", k)); err != nil {
				t.Fatal(err)
			}
		}
	}

	if err := add("one", "one/1"); err != nil {
		t.Errorf("a scope with none: %v", err)
	}

	if err := add("one", "one/2"); err == nil {
		t.Error("a scope with one got another past half")
	}

	// The total still holds
	for i := range maxAsks {
		_ = add(fmt.Sprint("t", i), fmt.Sprint("t", i))
	}

	if n := a.pendingCount(); n != maxAsks {
		t.Errorf("%d asks, want %d", n, maxAsks)
	}
}

// An approval isn't used once its policy or its scope's file isn't the one in effect, also before it's
// ended for that.
func TestAnApprovalIsUsedOnlyWhileLive(t *testing.T) {
	for name, change := range map[string]func(a *Approvals){
		"nothing":        func(*Approvals) {},
		"its policy":     func(a *Approvals) { a.policies["l"] = "q" },
		"its file":       func(a *Approvals) { a.files["l"]["s"] = "g" },
		"its scope gone": func(a *Approvals) { delete(a.files["l"], "s") },
		"its listener":   func(a *Approvals) { delete(a.policies, "l") },
	} {
		a := NewApprovals()
		a.policies = map[string]string{"l": "p"}
		a.files = map[string]map[string]string{"l": {"s": "f"}}

		x, err := a.asked("l", "s", "container.create", "k", "p", "f", Effects{}, time.Minute, 4)
		if err != nil {
			t.Fatal(err)
		}

		approve(t, a, x.ID)
		change(a)

		if used := a.use("k"); used != (name == "nothing") {
			t.Errorf("%s changed: used %v", name, used)
		}
	}
}

// What's over is kept for a while, but no more than maxEnded of a scope's.
func TestEndedAsksAreBounded(t *testing.T) {
	a := NewApprovals()
	a.policies = map[string]string{"l": "p"}
	a.files = map[string]map[string]string{"l": {"s": "f"}}

	for i := range 100 {
		x, err := a.asked("l", "s", "container.create", fmt.Sprint(i), "p", "f", Effects{}, time.Minute, 4)
		if err != nil {
			t.Fatal(err)
		}

		approve(t, a, x.ID)

		if !a.use(fmt.Sprint(i)) {
			t.Fatal("not used")
		}
	}

	if n := len(a.byID); n > maxEnded+1 {
		t.Errorf("%d asks kept", n)
	}
}

// A denial lasts as long as its ask, then the same request is asked again.
func TestADenialEndsWithItsAsk(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	now := time.Now()
	a.now = func() time.Time { return now }

	server, _ := askingGate(t, d, askingConfig(t, d, widely, `{hold: 0s, lifetime: 1m}`), "ask", a)
	body := encode(withNetAdmin())
	id := asked(t, server, "POST", createJane, body, asJane)

	if _, err := a.decide(id, false, &operator, "", func(string) time.Duration { return time.Minute }); err != nil {
		t.Fatal(err)
	}

	now = now.Add(59 * time.Second)

	if _, answer := send(t, server, "POST", createJane, body, asJane); refusalOf(t, answer).Code != CodeApprovalDenied {
		t.Errorf("before it expires: %s", answer)
	}

	now = now.Add(time.Second)

	if again := asked(t, server, "POST", createJane, body, asJane); again == id {
		t.Error("the denied ask came back")
	}
}

// A scope's socket that can't be opened, or a state file that can't be written, is told by readiness
// and the metrics, and leaves the gate ready: no scope is named unless scopes may be.
func TestDegradedStaysReady(t *testing.T) {
	d := startDocker(t)
	s, scopes, sockets := boundGate(t, d, "")

	// A folder with something in it is where kate's socket would be
	if err := os.MkdirAll(filepath.Join(sockets, "kate.sock", "x"), 0o700); err != nil {
		t.Fatal(err)
	}

	writeScope(t, scopes, "kate", strings.ReplaceAll(tokenlessBlog, "blog", "kate"))

	if err := rescan(s); err == nil {
		t.Fatal("kate's socket opened")
	}

	listener, failing := s.Failing()
	if listener != "sites" || len(failing) != 1 || failing[0] != "kate" {
		t.Fatalf("%s: %v", listener, failing)
	}

	for _, names := range []bool{false, true} {
		c := *s.gate.config
		c.Admin = &config.Admin{ScopeLabels: names}
		c.Spool.Dir = t.TempDir()
		live := NewLive(&c, "")
		admin := httptest.NewServer(Admin(live, NewMetrics(names), s.gate.defaults, s.gate.registry, s.gate.spool, nil))
		t.Cleanup(admin.Close)

		read := func() (Readiness, string) {
			status, body := send(t, admin, "GET", "/readyz", "", nil)
			doc, err := jsonschema.UnmarshalJSON(strings.NewReader(body))

			if err != nil || readinessSchema.Validate(doc) != nil {
				t.Errorf("not the schema's: %s", body)
			}

			var r Readiness
			if _ = json.Unmarshal([]byte(body), &r); status != http.StatusOK || !r.Ready {
				t.Errorf("not ready: %d %s", status, body)
			}

			_, metrics := send(t, admin, "GET", "/metrics", "", nil)

			return r, metrics
		}

		if r, metrics := read(); r.Degraded != nil || !strings.Contains(metrics, "\nyorvogate_state_file_ok 1\n") || !strings.Contains(metrics, `yorvogate_scope_sockets_failed{listener="sites"} 0`) {
			t.Errorf("nothing wrong: %+v", r)
		}

		live.Scanned(fmt.Errorf("/var/lib/secret-place/state.json: denied"), map[string][]string{listener: failing})

		r, metrics := read()
		said := r.Degraded["scope_sockets"] + r.Degraded["state_file"]

		if len(r.Degraded) != 2 || !strings.Contains(said, "sites: 1 ") || strings.Contains(said, "kate") != names || strings.Contains(said, "/") {
			t.Errorf("names %v: %v", names, r.Degraded)
		}

		if !strings.Contains(metrics, "\nyorvogate_state_file_ok 0\n") || !strings.Contains(metrics, `yorvogate_scope_sockets_failed{listener="sites"} 1`) {
			t.Error("the metrics don't say so")
		}
	}

	// Put right, the next scan opens it
	_ = os.RemoveAll(filepath.Join(sockets, "kate.sock"))

	if err := rescan(s); err != nil {
		t.Fatal(err)
	}

	if _, failing := s.Failing(); len(failing) != 0 {
		t.Errorf("still failing: %v", failing)
	}
}

// A caller that goes says nothing of Docker, whose answer is everyone's for a second.
func TestACallerThatGoesDoesntFailThePing(t *testing.T) {
	d := startDocker(t)
	log, _ := checkedLog(t)
	_, defaults := gateAndDefaults(t, d, "sites", log)

	gone, cancel := context.WithCancel(context.Background())
	cancel()

	var p pinger
	if err := p.check(gone, defaults.docker); err != nil {
		t.Errorf("its own: %v", err)
	}

	if err := p.check(context.Background(), defaults.docker); err != nil {
		t.Errorf("the next one's: %v", err)
	}
}

// Connections that send nothing, or half a request, don't keep the admin listener's others out.
func TestSilentAdminConnectionsAreClosed(t *testing.T) {
	t.Parallel()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	server := NewAdminServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }), nil)
	if server.WriteTimeout == 0 || server.WriteTimeout > 30*time.Second {
		t.Errorf("write timeout %s", server.WriteTimeout)
	}

	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	for name, sent := range map[string]string{
		"nothing":        "",
		"half a header":  "GET /healthz HTTP/1.1\r\nHost: x",
		"half a body":    "POST /approvals/x HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{",
		"then no second": "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			conn, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			_, _ = conn.Write([]byte(sent))
			_ = conn.SetReadDeadline(time.Now().Add(12 * time.Second))

			if _, err := io.Copy(io.Discard, conn); err != nil {
				t.Errorf("still open: %v", err)
			}
		})
	}
}
