package gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/yorvolabs/yorvogate/internal/config"
)

const jakeToken = "jakes-long-random-token-0123456789abcd"

var asJake = map[string]string{"X-YorvoGate-Scope": "jake", "X-YorvoGate-Token": jakeToken}

// askingConfig is a configuration with two listeners that ask (ask and ask2), over the same scopes
// (jane's and jake's), with approvals as given.
func askingConfig(t testing.TB, d *docker, approvable, approvals string) *config.Config {
	t.Helper()
	scopes := t.TempDir()

	sum := sha256.Sum256([]byte(token))
	if err := os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(strings.Replace(scopeFile, "%s", hex.EncodeToString(sum[:]), 1)), 0o600); err != nil {
		t.Fatal(err)
	}

	jake := sha256.Sum256([]byte(jakeToken))
	if err := os.WriteFile(filepath.Join(scopes, "jake.json"), []byte(`{"version": 1, "token_sha256": "`+hex.EncodeToString(jake[:])+`", "owner": {"label": "com.docker.compose.project", "value": "jake"}, "prefixes": ["jake-", "jake_"]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	listener := func(name, port string) string {
		return `
  - name: ` + name + `
    address: tcp://127.0.0.1:` + port + `
    mode: scoped
    scopes: ` + scopes + `
    containers:
      capabilities: [NET_BIND_SERVICE, CHOWN]
      drop_all_capabilities: true
      no_new_privileges: true
      ulimits: [nofile]
      max_memory: 1073741824
      max_pids: 512
      protected_images: [quire-sites/]
    approvable: ` + approvable + `
    approvals: ` + approvals
	}

	c, err := config.Parse([]byte(`
version: 1
upstream: unix://` + d.socket + `
spool: {dir: ` + t.TempDir() + `}
admin: {address: "unix://` + filepath.Join(t.TempDir(), "admin.sock") + `", approver_uids: [1000]}
listeners:` + listener("ask", "2390") + listener("ask2", "2391") + "\n"))
	if err != nil {
		t.Fatal(err)
	}

	return c
}

const (
	widely   = `{capabilities: [NET_ADMIN, NET_RAW], max_memory: 4294967296, max_pids: 4096, registries: [ghcr.io]}`
	noHold   = `{hold: 0s}`
	someHold = `{hold: 10s}`
)

// askingGate serves a listener of c in front of d, asking with a, logging to a checked log.
func askingGate(t testing.TB, d *docker, c *config.Config, listener string, a *Approvals) (*httptest.Server, *logChecker) {
	t.Helper()
	log, lines := checkedLog(t)
	a.LogApprovals(log, NewMetrics(false))

	registry := Registry(c)
	if err := registry.Reload(); err != nil {
		t.Fatal(err)
	}

	a.Retain(c)
	a.RetainScopes(registry)

	for _, l := range c.Listeners {
		if l.Name == listener {
			g := New(c, l, NewUpstream(c, log), registry, readDefaults(c), NewSpool(c), log)
			g.UseApprovals(a)

			server := httptest.NewServer(g)
			closeWithin(t, server)

			return server, lines
		}
	}

	t.Fatalf("no listener %s", listener)

	return nil, nil
}

type askRefusal struct {
	Message  string
	Code     Code
	Problems []struct{ Code Code }
	Approval *approvalAnswer
}

func refusalOf(t *testing.T, answer string) askRefusal {
	t.Helper()

	var a askRefusal
	if err := json.Unmarshal([]byte(answer), &a); err != nil {
		t.Fatalf("not a refusal: %q", answer)
	}

	return a
}

// withNetAdmin is Compose's container, adding NET_ADMIN.
func withNetAdmin() map[string]any {
	return set(compose(), "HostConfig.CapAdd", []any{"NET_BIND_SERVICE", "NET_ADMIN"})
}

// jakeWithNetAdmin is a container of jake's, hardened, on no network, adding NET_ADMIN.
func jakeWithNetAdmin() string {
	return encode(map[string]any{
		"Image":  "alpine:3.22",
		"Labels": map[string]any{"com.docker.compose.project": "jake"},
		"HostConfig": map[string]any{
			"NetworkMode": "none", "CapDrop": []any{"ALL"}, "CapAdd": []any{"NET_ADMIN"}, "SecurityOpt": []any{"no-new-privileges:true"},
			"Memory": 536870912, "PidsLimit": 256,
		},
	})
}

const createJane = "/v1.56/containers/create?name=jane-php-1"

var operator = uint32(1000)

func approve(t *testing.T, a *Approvals, id string) {
	t.Helper()

	if _, err := a.decide(id, true, &operator, "test", func(string) time.Duration { return 10 * time.Minute }); err != nil {
		t.Fatal(err)
	}
}

// asked sends a request the listener asks of a person, and returns its ask's id.
func asked(t *testing.T, server *httptest.Server, method, path, body string, as map[string]string) string {
	t.Helper()

	status, answer := send(t, server, method, path, body, as)
	a := refusalOf(t, answer)

	if status != http.StatusForbidden || a.Code != CodeApprovalPending || a.Approval == nil || a.Approval.State != askPending || len(a.Approval.ID) != 26 {
		t.Fatalf("not asked: %d %s", status, answer)
	}

	return a.Approval.ID
}

// The floor: a request with anything a person may never approve is refused as it always was, and
// nothing is asked, however widely the listener makes things approvable.
func TestTheFloorNeverAsks(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	server, _ := askingGate(t, d, askingConfig(t, d, widely, noHold), "ask", a)

	cases := map[string]map[string]any{
		"privileged":                  set(compose(), "HostConfig.Privileged", true),
		"the host's PID namespace":    set(compose(), "HostConfig.PidMode", "host"),
		"the host's network":          set(set(compose(), "HostConfig.NetworkMode", "host"), "NetworkingConfig", nil),
		"a host path":                 set(compose(), "HostConfig.Binds", []any{"/:/host"}),
		"a device":                    set(compose(), "HostConfig.Devices", []any{map[string]any{"PathOnHost": "/dev/sda", "PathInContainer": "/dev/sda"}}),
		"seccomp unconfined":          set(compose(), "HostConfig.SecurityOpt", []any{"no-new-privileges:true", "seccomp=unconfined"}),
		"no memory limit":             set(compose(), "HostConfig.Memory", nil),
		"memory beyond approvable":    set(compose(), "HostConfig.Memory", 8589934592),
		"pids beyond approvable":      set(compose(), "HostConfig.PidsLimit", 8192),
		"not dropping all":            set(withNetAdmin(), "HostConfig.CapDrop", nil),
		"half: NET_ADMIN, privileged": set(withNetAdmin(), "HostConfig.Privileged", true),
		"half: memory, a host path":   set(set(compose(), "HostConfig.Memory", 2147483648), "HostConfig.Binds", []any{"/etc:/etc"}),
	}

	// Every capability that isn't approvable here: the allowlist's complement, those of the allowlist
	// the listener didn't make approvable, and one no kernel has yet
	for _, c := range []string{
		"CHOWN_X", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP", "IPC_OWNER",
		"SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_TIME", "SYS_TTY_CONFIG",
		"MKNOD", "LEASE", "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM",
		"BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF", "CHECKPOINT_RESTORE", "ALL",
		"SYS_NICE", "SYS_RESOURCE", "IPC_LOCK", "NET_BROADCAST", "LINUX_IMMUTABLE",
		"NOT_YET_A_CAPABILITY",
	} {
		cases["the capability "+c] = set(compose(), "HostConfig.CapAdd", []any{c})
		cases["NET_ADMIN with "+c] = set(compose(), "HostConfig.CapAdd", []any{"NET_ADMIN", c})
	}

	before := d.count()

	for name, body := range cases {
		status, answer := send(t, server, "POST", createJane, encode(body), asJane)
		got := refusalOf(t, answer)

		if status < 400 || strings.HasPrefix(string(got.Code), "approval.") || got.Approval != nil || strings.Contains(answer, `"approval"`) {
			t.Errorf("%s: %d %s", name, status, answer)
		}
	}

	if d.count() != before {
		t.Errorf("%d reached Docker", d.count()-before)
	}

	if n := a.pendingCount(); n != 0 {
		t.Errorf("%d asked", n)
	}

	// Never another endpoint than a create, an update and a pull: an exec privileged isn't asked
	if status, answer := send(t, server, "POST", "/v1.56/containers/jane-php-1/exec", `{"Cmd": ["sh"], "Privileged": true}`, asJane); status != http.StatusForbidden || refusalOf(t, answer).Code == CodeApprovalPending {
		t.Errorf("exec: %d %s", status, answer)
	}

	// And the approvals' endpoints are nowhere but on the admin socket
	for _, path := range []string{"/approvals", "/v1.56/approvals", "/_yorvogate/approvals"} {
		if status, answer := send(t, server, "GET", path, "", asJane); status < 400 || strings.Contains(answer, `"approvals"`) {
			t.Errorf("%s: %d %s", path, status, answer)
		}
	}
}

// Approved, a request runs once: the one asked, as asked.
func TestAnApprovalRunsTheRequestOnce(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	server, lines := askingGate(t, d, askingConfig(t, d, widely, noHold), "ask", a)
	body := encode(withNetAdmin())

	before := d.count()
	id := asked(t, server, "POST", createJane, body, asJane)

	if d.count() != before {
		t.Fatal("an ask reached Docker")
	}

	// Asked again before it's answered: the same ask
	if again := asked(t, server, "POST", createJane, body, asJane); again != id {
		t.Errorf("a second ask %s for the same request (%s)", again, id)
	}

	approve(t, a, id)

	status, answer := send(t, server, "POST", createJane, body, asJane)
	if status != http.StatusOK {
		t.Fatalf("approved: %d %s", status, answer)
	}

	if got := d.last(); !strings.Contains(got.body, `"NET_ADMIN"`) || got.path != "/v1.56/containers/create" {
		t.Errorf("forwarded: %+v", got)
	}

	lines.waitFor(t, func(l map[string]any) bool { return l["msg"] == "allowed" && l["approval_key"] != nil })
	lines.waitFor(t, func(l map[string]any) bool {
		return l["msg"] == "approval" && l["event"] == "used" && l["approval_id"] == id
	})
	lines.waitFor(t, func(l map[string]any) bool {
		return l["msg"] == "approval" && l["event"] == "approved" && l["peer_uid"] == float64(operator) && l["approver_note"] == "test"
	})

	// Once: the same request again is a new ask
	forwarded := d.count()
	if again := asked(t, server, "POST", createJane, body, asJane); again == id {
		t.Error("the used approval's ask came back")
	}

	if d.count() != forwarded {
		t.Error("a used approval ran twice")
	}
}

// An approval is for its request only: another byte, parameter, path, scope, listener or policy is
// another ask, and nothing runs.
func TestAnApprovalIsForItsRequestOnly(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	c := askingConfig(t, d, widely, noHold)
	server, _ := askingGate(t, d, c, "ask", a)
	other, _ := askingGate(t, d, c, "ask2", a)
	body := encode(withNetAdmin())

	approve(t, a, asked(t, server, "POST", createJane, body, asJane))

	jakes := jakeWithNetAdmin()

	for name, c := range map[string]struct {
		server     *httptest.Server
		path, body string
		as         map[string]string
	}{
		"an environment's byte": {server, createJane, strings.Replace(body, "jane.example", "jane.exampl3", 1), asJane},
		"the name":              {server, "/v1.56/containers/create?name=jane-php-2", body, asJane},
		"the API version":       {server, "/v1.55/containers/create?name=jane-php-1", body, asJane},
		"the listener":          {other, createJane, body, asJane},
		"the scope":             {server, "/v1.56/containers/create?name=jake-php-1", jakes, asJake},
	} {
		before := d.count()
		status, answer := send(t, c.server, "POST", c.path, c.body, c.as)

		if status != http.StatusForbidden || refusalOf(t, answer).Code != CodeApprovalPending || d.count() != before {
			t.Errorf("%s: %d %s", name, status, answer)
		}
	}

	// The policy: a reload that changes it expires what was asked and approved under the old one
	changed := askingConfig(t, d, `{capabilities: [NET_ADMIN]}`, noHold)
	a.Retain(changed)

	reloaded, _ := askingGate(t, d, changed, "ask", a)
	before := d.count()

	if status, answer := send(t, reloaded, "POST", createJane, body, asJane); status != http.StatusForbidden || refusalOf(t, answer).Code != CodeApprovalPending || d.count() != before {
		t.Errorf("another policy: %d %s", status, answer)
	}
}

// The key: each field is given with its length, so no two splittings of the same bytes are the same
// key, and every field counts.
func TestRequestKeysDontCollide(t *testing.T) {
	secret := NewApprovals().secret

	fields := []string{"ask", "policy", "jane", "file", "POST", "container.create", "/v1.56/containers/create", "name=jane-php-1"}
	key := func(f []string, body string) string {
		return requestKey(secret, f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], []byte(body))
	}

	base := key(fields, "{}")
	seen := map[string]string{base: "base"}

	for i := range fields {
		changed := slices.Clone(fields)
		changed[i] += "x"

		if k := key(changed, "{}"); seen[k] != "" {
			t.Errorf("field %d: the same key as %s", i, seen[k])
		} else {
			seen[k] = "field"
		}

		// The same bytes, split another way between this field and the next
		if i+1 < len(fields) {
			split := slices.Clone(fields)
			split[i], split[i+1] = fields[i]+fields[i+1][:1], fields[i+1][1:]

			if key(split, "{}") == base {
				t.Errorf("fields %d and %d: a splitting collides", i, i+1)
			}
		}
	}

	if key(fields, "{} ") == base {
		t.Error("the body doesn't count")
	}

	split := slices.Clone(fields)
	split[7] += "{"

	if key(split, "}") == key(fields, "{}") {
		t.Error("the query and the body: a splitting collides")
	}
}

// Fifty identical requests racing on one approval: one runs.
func TestRacingRequestsUseAnApprovalOnce(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	server, _ := askingGate(t, d, askingConfig(t, d, widely, `{hold: 0s, pending: 16}`), "ask", a)
	body := encode(withNetAdmin())

	approve(t, a, asked(t, server, "POST", createJane, body, asJane))

	before := d.count()

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		runs int
	)

	for range 50 {
		wg.Go(func() {
			status, _ := send(t, server, "POST", createJane, body, asJane)
			if status == http.StatusOK {
				mu.Lock()
				runs++
				mu.Unlock()
			}
		})
	}

	wg.Wait()

	if runs != 1 || d.count()-before != 1 {
		t.Errorf("%d ran, %d reached Docker", runs, d.count()-before)
	}
}

// An ask and an approval last their lifetime: an ask answered later, or an approval used later, is
// refused, and its request asked again.
func TestAsksAndApprovalsExpire(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	now := time.Now()
	a.now = func() time.Time { return now }

	server, lines := askingGate(t, d, askingConfig(t, d, widely, `{hold: 0s, lifetime: 1m}`), "ask", a)
	body := encode(withNetAdmin())

	id := asked(t, server, "POST", createJane, body, asJane)
	now = now.Add(time.Minute)

	if _, err := a.decide(id, true, &operator, "", func(string) time.Duration { return time.Minute }); err == nil {
		t.Error("an expired ask was approved")
	}

	lines.waitFor(t, func(l map[string]any) bool {
		return l["msg"] == "approval" && l["event"] == "expired" && l["approval_id"] == id
	})

	again := asked(t, server, "POST", createJane, body, asJane)
	if again == id {
		t.Fatal("the expired ask came back")
	}

	// Approved, then not used within its lifetime from the approval
	if _, err := a.decide(again, true, &operator, "", func(string) time.Duration { return time.Minute }); err != nil {
		t.Fatal(err)
	}

	now = now.Add(time.Minute)
	before := d.count()

	if third := asked(t, server, "POST", createJane, body, asJane); third == again || d.count() != before {
		t.Error("an expired approval ran")
	}
}

// A denied request is denied until its ask expires.
func TestADeniedRequestStaysDenied(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	server, _ := askingGate(t, d, askingConfig(t, d, widely, noHold), "ask", a)
	body := encode(withNetAdmin())

	id := asked(t, server, "POST", createJane, body, asJane)
	if _, err := a.decide(id, false, &operator, "no", func(string) time.Duration { return time.Minute }); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		status, answer := send(t, server, "POST", createJane, body, asJane)
		if got := refusalOf(t, answer); status != http.StatusForbidden || got.Code != CodeApprovalDenied || got.Approval == nil || got.Approval.ID != id || got.Approval.State != askDenied {
			t.Errorf("%d %s", status, answer)
		}
	}

	// Answered once: not again
	if _, err := a.decide(id, true, &operator, "", func(string) time.Duration { return time.Minute }); err == nil {
		t.Error("a denied ask was approved")
	}
}

// A scope has at most pending asks waiting; past them, it's told to wait, and another scope isn't.
func TestAScopesAsksAreBounded(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	server, _ := askingGate(t, d, askingConfig(t, d, widely, `{hold: 0s, pending: 2}`), "ask", a)

	for i, name := range []string{"jane-a-1", "jane-b-1"} {
		if id := asked(t, server, "POST", "/v1.56/containers/create?name="+name, encode(withNetAdmin()), asJane); id == "" {
			t.Fatal(i)
		}
	}

	req, _ := http.NewRequest("POST", server.URL+"/v1.56/containers/create?name=jane-c-1", strings.NewReader(encode(withNetAdmin())))
	for k, v := range asJane {
		req.Header.Set(k, v)
	}

	res, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}

	var got askRefusal
	_ = json.NewDecoder(res.Body).Decode(&got)
	res.Body.Close()

	if res.StatusCode != http.StatusTooManyRequests || got.Code != CodeApprovalTooMany || res.Header.Get("Retry-After") == "" || got.Approval != nil {
		t.Errorf("past the bound: %d %+v", res.StatusCode, got)
	}

	// Jake's asks are his own
	asked(t, server, "POST", "/v1.56/containers/create?name=jake-a-1", jakeWithNetAdmin(), asJake)
}

// A request held for an answer runs when it's approved in time; held, it's decided again first.
func TestAHeldRequestRunsWhenApproved(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	server, _ := askingGate(t, d, askingConfig(t, d, widely, someHold), "ask", a)

	done := make(chan int, 1)

	go func() {
		status, _ := send(t, server, "POST", createJane, encode(withNetAdmin()), asJane)
		done <- status
	}()

	id := waitForAsk(t, a)
	approve(t, a, id)

	if status := <-done; status != http.StatusOK {
		t.Errorf("approved while held: %d", status)
	}

	if !strings.Contains(d.last().body, `"NET_ADMIN"`) {
		t.Errorf("forwarded: %s", d.last().body)
	}
}

// What a held request would forward changes while it waits (another container has the name of the
// namespace it joins): approved, it isn't run, but asked again.
func TestAHeldRequestIsDecidedAgain(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	server, _ := askingGate(t, d, askingConfig(t, d, widely, someHold), "ask", a)

	first := "1111000000000000000000000000000000000000000000000000000000000011"
	d.mu.Lock()
	d.extra = []fakeObject{{first, "jane-db-1", jane}}
	d.mu.Unlock()

	body := encode(set(withNetAdmin(), "HostConfig.PidMode", "container:jane-db-1"))
	done := make(chan string, 1)
	before := d.count()

	go func() {
		_, answer := send(t, server, "POST", createJane, body, asJane)
		done <- answer
	}()

	id := waitForAsk(t, a)

	// Another container now has its name
	d.mu.Lock()
	d.extra = []fakeObject{{"2222000000000000000000000000000000000000000000000000000000000022", "jane-db-1", jane}}
	d.mu.Unlock()

	approve(t, a, id)

	got := refusalOf(t, <-done)
	if got.Code != CodeApprovalPending || got.Approval == nil || got.Approval.ID == id || d.count() != before {
		t.Errorf("changed while held: %+v (%d forwarded)", got, d.count()-before)
	}
}

// Docker's default runtime changes while a request waits, to another the listener allows: what was
// approved named the first, so it isn't run, but asked again with the one in effect.
func TestAHeldRequestTakesDockersDefaultsNow(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	c := askingConfig(t, d, widely, `{hold: 1s}`)

	for i := range c.Listeners {
		c.Listeners[i].Containers.Runtimes = []string{"runsc"}
	}

	server, _ := askingGate(t, d, c, "ask", a)
	body := encode(withNetAdmin())
	before := d.count()
	done := make(chan string, 1)

	go func() {
		_, answer := send(t, server, "POST", createJane, body, asJane)
		done <- answer
	}()

	first := waitForAsk(t, a)

	d.mu.Lock()
	d.info = map[string]any{"SecurityOptions": []string{"name=apparmor,profile=default", "name=seccomp,profile=builtin", "name=cgroupns"}, "DefaultRuntime": "runsc"}
	d.mu.Unlock()
	server.Config.Handler.(*Gate).defaults.Read(context.Background())

	approve(t, a, first)

	got := refusalOf(t, <-done)
	if got.Code != CodeApprovalPending || got.Approval == nil || got.Approval.ID == first || d.count() != before {
		t.Fatalf("%+v (%d forwarded)", got, d.count()-before)
	}

	approve(t, a, got.Approval.ID)

	if status, answer := send(t, server, "POST", createJane, body, asJane); status != http.StatusOK || !strings.Contains(d.last().body, `"Runtime":"runsc"`) {
		t.Errorf("approved again: %d %s, forwarded %s", status, answer, d.last().body)
	}
}

// A request held without an answer is refused when the hold ends, and asked; a client that goes
// leaves the ask, and frees its request's slot.
func TestAHoldEnds(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	server, _ := askingGate(t, d, askingConfig(t, d, widely, `{hold: 200ms}`), "ask", a)

	started := time.Now()
	id := asked(t, server, "POST", createJane, encode(withNetAdmin()), asJane)

	if time.Since(started) < 200*time.Millisecond {
		t.Error("not held")
	}

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "POST", server.URL+"/v1.56/containers/create?name=jane-php-9", strings.NewReader(encode(withNetAdmin())))

	for k, v := range asJane {
		req.Header.Set(k, v)
	}

	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	if _, err := server.Client().Do(req); err == nil {
		t.Error("a request whose client went was answered")
	}

	if n := a.pendingCount(); n != 2 {
		t.Errorf("%d asks, want 2 (%s and the one whose client went)", n, id)
	}
}

func waitForAsk(t *testing.T, a *Approvals) string {
	t.Helper()

	for range 500 {
		if list := a.list(nil); len(list) == 1 {
			return list[0].ID
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("never asked")

	return ""
}

// Each kind of effect is said, from what would be forwarded, for each endpoint that's asked.
func TestEveryEffectIsSaid(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	server, _ := askingGate(t, d, askingConfig(t, d, widely, `{hold: 0s, pending: 8}`), "ask", a)

	asked(t, server, "POST", createJane, encode(set(set(withNetAdmin(), "HostConfig.Memory", 2147483648), "HostConfig.PidsLimit", 1024)), asJane)
	asked(t, server, "POST", "/v1.56/containers/jane-php-1/update", `{"Memory": 2147483648, "PidsLimit": 2048}`, asJane)
	asked(t, server, "POST", "/v1.56/images/create?fromImage=ghcr.io/jane/tool&tag=1.0", "", asJane)

	kinds := map[string]bool{}
	byEndpoint := map[string]ask{}

	for _, x := range a.list(nil) {
		byEndpoint[x.Endpoint] = x

		for _, e := range x.Effects.Asks {
			kinds[e.Kind] = true
		}
	}

	for _, k := range effectKinds {
		if !kinds[k] {
			t.Errorf("%s: never said", k)
		}
	}

	for endpoint, want := range map[string]string{
		"container.create": "Creates the container jane-php-1 of scope jane (image quire-sites/jane/php-prod@sha256:" + strings.Repeat("2", 64) + "), with the capability NET_ADMIN, a memory limit of 2147483648 bytes, a process limit of 1024. No host access; 1 mounts of its own; networks jane_default, quire-link-jane.",
		"container.update": "Updates the container jane-php-1 of scope jane to a memory limit of 2147483648 bytes, a process limit of 2048. No host access.",
		"image.create":     "Pulls the image ghcr.io/jane/tool:1.0 for scope jane: a pull from the registry ghcr.io.",
	} {
		if got := byEndpoint[endpoint].Effects.Summary; got != want {
			t.Errorf("%s:\n got %s\nwant %s", endpoint, got, want)
		}
	}

	if e := byEndpoint["container.create"].Effects; e.Asks[0].Field != "HostConfig.CapAdd[1]" || e.Asks[0].Value != "NET_ADMIN" || e.Context.HostAccess {
		t.Errorf("create's effects: %+v", e)
	}
}

// What a person is shown never holds a request's environment, command, entrypoint, labels or
// registry credentials: not in an ask, the admin socket's answers, or the log.
func TestAnAskHoldsNoSecrets(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	server, lines := askingGate(t, d, askingConfig(t, d, widely, `{hold: 0s, pending: 8}`), "ask", a)

	const canary = "c4n4ry-s3cr3t"

	body := withNetAdmin()
	body["Env"] = []any{"PASSWORD=" + canary + "-env"}
	body["Cmd"] = []any{"sh", "-c", canary + "-cmd"}
	body["Entrypoint"] = []any{canary + "-entrypoint"}
	body["Labels"] = map[string]any{"com.docker.compose.project": "jane", "secret": canary + "-label"}
	id := asked(t, server, "POST", createJane, encode(body), asJane)

	asked(t, server, "POST", "/v1.56/images/create?fromImage=ghcr.io/jane/tool", "", map[string]string{
		"X-YorvoGate-Scope": "jane", "X-YorvoGate-Token": token, "X-Registry-Auth": canary + "-auth",
	})

	admin := httptest.NewServer(asPeer(Admin(NewLive(askingConfig(t, d, widely, noHold), ""), NewMetrics(false), nil, nil, nil, a), 1000))
	t.Cleanup(admin.Close)

	_, list := send(t, admin, "GET", "/approvals", "", nil)
	_, one := send(t, admin, "GET", "/approvals/"+id, "", nil)

	for _, text := range append([]string{list, one}, lines.Lines()...) {
		if strings.Contains(text, canary) {
			t.Errorf("a secret: %s", text)
		}
	}
}

// asPeer serves h as if each request came over a unix socket from uid.
func asPeer(h http.Handler, uid uint32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, uid)))
	})
}

// The admin socket lists, shows and answers asks, naming who answered as the kernel named them; a
// request with no peer user (not over a unix socket) can't answer.
func TestTheAdminSocketAnswersAsks(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	c := askingConfig(t, d, widely, noHold)
	server, lines := askingGate(t, d, c, "ask", a)
	id := asked(t, server, "POST", createJane, encode(withNetAdmin()), asJane)

	handler := Admin(NewLive(c, ""), NewMetrics(false), nil, nil, nil, a)
	admin := httptest.NewServer(asPeer(handler, 1000))
	nobody := httptest.NewServer(handler)
	t.Cleanup(admin.Close)
	t.Cleanup(nobody.Close)

	status, list := send(t, admin, "GET", "/approvals", "", nil)
	if status != http.StatusOK || !strings.Contains(list, `"id":"`+id+`"`) || !strings.Contains(list, `"approval_version":1`) {
		t.Fatalf("list: %d %s", status, list)
	}

	// Shown: logged once, with who was shown it
	lines.waitFor(t, func(l map[string]any) bool {
		return l["msg"] == "approval" && l["event"] == "shown" && l["approval_id"] == id && l["peer_uid"] == float64(1000)
	})

	status, shown := send(t, admin, "GET", "/approvals/"+id, "", nil)
	checkApproval(t, shown)

	if status != http.StatusOK {
		t.Fatalf("show: %d %s", status, shown)
	}

	for name, c := range map[string]struct {
		server *httptest.Server
		path   string
		body   string
		status int
	}{
		"no peer":        {nobody, "/approvals/" + id, `{"decision": "approve"}`, http.StatusForbidden},
		"no such ask":    {admin, "/approvals/aaaaaaaaaaaaaaaaaaaaaaaaaa", `{"decision": "approve"}`, http.StatusNotFound},
		"not a decision": {admin, "/approvals/" + id, `{"decision": "maybe"}`, http.StatusBadRequest},
		"another key":    {admin, "/approvals/" + id, `{"decision": "approve", "scope": "jane"}`, http.StatusBadRequest},
		"a long by":      {admin, "/approvals/" + id, `{"decision": "approve", "by": "` + strings.Repeat("x", 129) + `"}`, http.StatusBadRequest},
		"not JSON":       {admin, "/approvals/" + id, `approve`, http.StatusBadRequest},
	} {
		if status, answer := send(t, c.server, "POST", c.path, c.body, nil); status != c.status {
			t.Errorf("%s: %d %s", name, status, answer)
		}
	}

	status, decided := send(t, admin, "POST", "/approvals/"+id, `{"decision": "approve", "by": "Ana\nforged line"}`, nil)
	checkApproval(t, decided)

	if status != http.StatusOK || !strings.Contains(decided, `"state":"approved"`) || !strings.Contains(decided, `"peer_uid":1000`) || !strings.Contains(decided, `"by":"Anaforged line"`) {
		t.Fatalf("approve: %d %s", status, decided)
	}

	if status, again := send(t, admin, "POST", "/approvals/"+id, `{"decision": "deny"}`, nil); status != http.StatusConflict {
		t.Errorf("answered twice: %d %s", status, again)
	}

	// Without approvals (a TCP admin listener), there are no such endpoints
	plain := httptest.NewServer(asPeer(Admin(NewLive(c, ""), NewMetrics(false), nil, nil, nil, nil), 1000))
	t.Cleanup(plain.Close)

	if status, _ := send(t, plain, "GET", "/approvals", "", nil); status != http.StatusNotFound {
		t.Errorf("approvals without them: %d", status)
	}
}

func checkApproval(t *testing.T, answer string) {
	t.Helper()

	doc, err := jsonUnmarshalAny(answer)
	if err != nil {
		t.Fatal(err)
	}

	if err := approvalSchema.Validate(doc); err != nil {
		t.Errorf("not the approval schema's: %v\n%s", err, answer)
	}
}

var approvalSchema = func() *jsonschema.Schema {
	s, err := jsonschema.NewCompiler().Compile("../../schemas/yorvogate-approval.v1.schema.json")
	if err != nil {
		panic(err)
	}

	return s
}()

func jsonUnmarshalAny(s string) (any, error) {
	return jsonschema.UnmarshalJSON(strings.NewReader(s))
}

// A key is keyed by the process's secret: the same request in two gate processes has two keys, and
// neither is the plain SHA-256 of what's guessable of it (a log reader can't test credentials).
func TestRequestKeysAreTheProcesss(t *testing.T) {
	first, second := NewApprovals(), NewApprovals()
	fields := []string{"ask", "policy", "jane", "file", "POST", "image.create", "/v1.56/images/create", "fromImage=ghcr.io%2Fjane%2Ftool\x00c2VjcmV0"}
	key := func(a *Approvals) string {
		return requestKey(a.secret, fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6], fields[7], nil)
	}

	if len(first.secret) != 32 || key(first) == key(second) {
		t.Errorf("two processes, one key: %s", key(first))
	}

	if once, again := key(first), key(first); once != again {
		t.Error("one process, two keys")
	}

	if key(&Approvals{}) == key(first) {
		t.Error("the secret doesn't count")
	}

	// Two gates' asks of the same request, in two processes, have two keys
	d := startDocker(t)
	c := askingConfig(t, d, widely, noHold)
	one, _ := askingGate(t, d, c, "ask", first)
	two, _ := askingGate(t, d, c, "ask", second)
	asked(t, one, "POST", createJane, encode(withNetAdmin()), asJane)
	asked(t, two, "POST", createJane, encode(withNetAdmin()), asJane)

	if k1, k2 := first.list(nil)[0].Key, second.list(nil)[0].Key; k1 == k2 || len(k1) != 64 {
		t.Errorf("keys: %s %s", k1, k2)
	}
}

// A container with a capability the listener makes approvable (approved, or given by the
// orchestrator) is its scope's to start and exec in: the capability stays in its own namespaces. One
// that isn't approvable still isn't.
func TestAContainerWithAnApprovableCapabilityIsReachedInto(t *testing.T) {
	d := startDocker(t)
	server, _ := askingGate(t, d, askingConfig(t, d, widely, noHold), "ask", NewApprovals())

	d.setHostConfig(janePHP, map[string]any{"CapAdd": []string{"NET_ADMIN", "CAP_NET_RAW"}})

	if status, answer := send(t, server, "POST", "/v1.56/containers/jane-php-1/start", "", asJane); status != http.StatusOK {
		t.Errorf("approvable: %d %s", status, answer)
	}

	d.setHostConfig(janePHP, map[string]any{"CapAdd": []string{"NET_ADMIN", "SYS_ADMIN"}})

	status, answer := send(t, server, "POST", "/v1.56/containers/jane-php-1/start", "", asJane)
	if status != http.StatusForbidden || !strings.Contains(string(answer), "the capability SYS_ADMIN") || strings.Contains(string(answer), "NET_ADMIN") {
		t.Errorf("not approvable: %d %s", status, answer)
	}
}
