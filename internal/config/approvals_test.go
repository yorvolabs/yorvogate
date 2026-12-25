package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Every capability Linux names (capability.h, 6.x), and one that isn't: only the allowlist's may be
// approvable, so a capability the list doesn't name, or a later kernel adds, never is.
var linuxCapabilities = []string{
	"CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP",
	"LINUX_IMMUTABLE", "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER",
	"SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE",
	"SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP",
	"MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF",
	"CHECKPOINT_RESTORE", "NOT_YET_A_CAPABILITY", "ALL",
}

func asking(listener string) string {
	return `
version: 1
upstream: unix:///var/run/docker.sock
admin: {address: "unix:///run/yorvogate/admin.sock"}
listeners:
  - name: sandbox
    address: unix:///run/yorvogate/sandbox.sock
    mode: scoped
    scopes: /etc/yorvogate/agents
    containers: {capabilities: [CHOWN], max_memory: 1073741824, max_pids: 256}
    pulls: {registries: [ghcr.io]}
` + listener
}

func TestOnlyTheAllowlistIsApprovable(t *testing.T) {
	for _, c := range linuxCapabilities {
		_, err := Parse([]byte(asking("    approvable: {capabilities: [" + c + "]}\n")))

		_, allowed := ApprovableCapabilities[c]
		if allowed != (err == nil) {
			t.Errorf("%s: %v", c, err)
		}

		if !allowed && (err == nil || !strings.Contains(err.Error(), "can never be approved")) {
			t.Errorf("%s: %v", c, err)
		}
	}

	// Each has its reason
	for c, why := range ApprovableCapabilities {
		if why == "" {
			t.Errorf("%s: no reason", c)
		}
	}
}

func TestApprovableIsWiderThanThePolicy(t *testing.T) {
	for name, c := range map[string]struct{ listener, want string }{
		"a capability allowed already": {"    approvable: {capabilities: [NET_ADMIN]}\n    containers: {capabilities: [NET_ADMIN]}\n", "allowed already"},
		"memory not above":             {"    approvable: {max_memory: 1073741824}\n", "above containers.max_memory"},
		"memory below":                 {"    approvable: {max_memory: 1048576000}\n", "above containers.max_memory"},
		"pids not above":               {"    approvable: {max_pids: 256}\n", "above containers.max_pids"},
		"a registry allowed already":   {"    approvable: {registries: [GHCR.io]}\n", "allowed already"},
		"a registry that isn't a host": {"    approvable: {registries: [\"https://x\"]}\n", "registry's host"},
		"nothing approvable":           {"    approvable: {}\n", "at least one"},
		"approvals without approvable": {"    approvals: {hold: 10s}\n", "only with approvable"},
		"a hold too long":              {"    approvable: {capabilities: [NET_ADMIN]}\n    approvals: {hold: 61s}\n", "approvals.hold"},
		"a negative hold":              {"    approvable: {capabilities: [NET_ADMIN]}\n    approvals: {hold: -1s}\n", "approvals.hold"},
		"a lifetime too short":         {"    approvable: {capabilities: [NET_ADMIN]}\n    approvals: {lifetime: 59s}\n", "approvals.lifetime"},
		"a lifetime too long":          {"    approvable: {capabilities: [NET_ADMIN]}\n    approvals: {lifetime: 61m}\n", "approvals.lifetime"},
		"too many pending":             {"    approvable: {capabilities: [NET_ADMIN]}\n    approvals: {pending: 17}\n", "approvals.pending"},
		"a negative pending":           {"    approvable: {capabilities: [NET_ADMIN]}\n    approvals: {pending: -1}\n", "approvals.pending"},
	} {
		content := asking(c.listener)
		// A listener key given twice is the second's: replace the fixture's own
		if strings.Contains(c.listener, "containers:") {
			content = strings.Replace(content, "    containers: {capabilities: [CHOWN], max_memory: 1073741824, max_pids: 256}\n", "", 1)
		}

		if _, err := Parse([]byte(content)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Without the listener's own limit, an approvable one has nothing to be above
	noLimit := strings.Replace(asking("    approvable: {max_pids: 4096}\n"), ", max_pids: 256", "", 1)
	if _, err := Parse([]byte(noLimit)); err == nil || !strings.Contains(err.Error(), "which it needs") {
		t.Errorf("no max_pids: %v", err)
	}
}

func TestApprovalsNeedAUnixAdmin(t *testing.T) {
	listener := "    approvable: {capabilities: [NET_ADMIN]}\n"

	for name, admin := range map[string]string{
		"none":         "",
		"loopback TCP": `admin: {address: "tcp://127.0.0.1:9100"}` + "\n",
	} {
		content := strings.Replace(asking(listener), `admin: {address: "unix:///run/yorvogate/admin.sock"}`+"\n", admin, 1)
		if _, err := Parse([]byte(content)); err == nil || !strings.Contains(err.Error(), "admin.address must be unix") {
			t.Errorf("%s: %v", name, err)
		}
	}

	trusted := asking("") + `  - name: server
    address: unix:///run/yorvogate/server.sock
    mode: trusted
    allow: {system: read}
    approvable: {capabilities: [NET_ADMIN]}
`
	if _, err := Parse([]byte(trusted)); err == nil || !strings.Contains(err.Error(), "only a scoped listener") {
		t.Errorf("trusted: %v", err)
	}
}

func TestApprovalsDefaultsAndWidening(t *testing.T) {
	c, err := Parse([]byte(asking("    approvable: {capabilities: [NET_ADMIN], max_memory: 4294967296, max_pids: 4096, registries: [docker.io]}\n")))
	if err != nil {
		t.Fatal(err)
	}

	l := c.Listeners[0]
	if !l.Asks() || l.Hold() != DefaultHold || l.Lifetime() != DefaultLifetime || l.Pending() != DefaultPending {
		t.Errorf("defaults: %v %v %v %v", l.Asks(), l.Hold(), l.Lifetime(), l.Pending())
	}

	containers, pulls := l.Widened()
	if containers.MaxMemory != 4294967296 || containers.MaxPids != 4096 || strings.Join(containers.Capabilities, ",") != "CHOWN,NET_ADMIN" {
		t.Errorf("widened containers: %+v", containers)
	}

	if !pulls.Allows("ghcr.io") || !pulls.Allows("docker.io") || pulls.Allows("quay.io") {
		t.Errorf("widened pulls: %v", pulls.Registries)
	}

	// The listener's own stays as it was
	if len(l.Containers.Capabilities) != 1 || l.Containers.MaxMemory != 1073741824 || len(l.Pulls.Registries) != 1 {
		t.Errorf("the listener's own changed: %+v %+v", l.Containers, l.Pulls)
	}

	// Without pulls.registries, the listener's own is Docker Hub: widened, it stays
	hub, err := Parse([]byte(strings.Replace(asking("    approvable: {registries: [ghcr.io]}\n"), "    pulls: {registries: [ghcr.io]}\n", "", 1)))
	if err != nil {
		t.Fatal(err)
	}

	if _, p := hub.Listeners[0].Widened(); !p.Allows("docker.io") || !p.Allows("ghcr.io") {
		t.Errorf("widened from Docker Hub: %v", p.Registries)
	}

	set, err := Parse([]byte(asking("    approvable: {capabilities: [NET_ADMIN]}\n    approvals: {hold: 0s, lifetime: 1h, pending: 16}\n")))
	if err != nil {
		t.Fatal(err)
	}

	if l := set.Listeners[0]; l.Hold() != 0 || l.Lifetime() != time.Hour || l.Pending() != 16 {
		t.Errorf("set: %v %v %v", l.Hold(), l.Lifetime(), l.Pending())
	}

	// The bounds themselves are valid
	edges, err := Parse([]byte(asking("    approvable: {capabilities: [NET_ADMIN]}\n    approvals: {hold: 60s, lifetime: 1m, pending: 1}\n")))
	if err != nil {
		t.Fatal(err)
	}

	if l := edges.Listeners[0]; l.Hold() != time.Minute || l.Lifetime() != time.Minute || l.Pending() != 1 {
		t.Errorf("edges: %v %v %v", l.Hold(), l.Lifetime(), l.Pending())
	}

	if DefaultHold != 30*time.Second || DefaultLifetime != 10*time.Minute || DefaultPending != 4 {
		t.Errorf("defaults: %v %v %v", DefaultHold, DefaultLifetime, DefaultPending)
	}

	// What approvable doesn't name stays the listener's: its limits aren't lifted
	capsOnly, err := Parse([]byte(asking("    approvable: {capabilities: [NET_ADMIN]}\n")))
	if err != nil {
		t.Fatal(err)
	}

	if containers, pulls := capsOnly.Listeners[0].Widened(); containers.MaxMemory != 1073741824 || containers.MaxPids != 256 || len(pulls.Registries) != 1 || pulls.Allows("docker.io") {
		t.Errorf("widened by capabilities only: %+v %v", containers, pulls.Registries)
	}

	plain, err := Parse([]byte(asking("")))
	if err != nil {
		t.Fatal(err)
	}

	if plain.Listeners[0].Asks() {
		t.Error("a listener without approvable asks")
	}
}

// The policy's digest changes with anything a decision depends on, and only then.
func TestThePolicyDigest(t *testing.T) {
	digest := func(listener string) string {
		t.Helper()

		c, err := Parse([]byte(asking(listener)))
		if err != nil {
			t.Fatal(err)
		}

		return c.Listeners[0].PolicyDigest()
	}

	base := digest("    approvable: {capabilities: [NET_ADMIN]}\n")
	if base != digest("    approvable: {capabilities: [NET_ADMIN]}\n") {
		t.Error("the same policy has two digests")
	}

	for name, listener := range map[string]string{
		"approvable":      "    approvable: {capabilities: [NET_ADMIN, NET_RAW]}\n",
		"approvals' hold": "    approvable: {capabilities: [NET_ADMIN]}\n    approvals: {hold: 5s}\n",
		"approvals' life": "    approvable: {capabilities: [NET_ADMIN]}\n    approvals: {lifetime: 5m}\n",
		"the containers'": "    approvable: {capabilities: [NET_ADMIN]}\n    limits: {requests: 8}\n",
	} {
		if digest(listener) == base {
			t.Errorf("%s: the same digest", name)
		}
	}
}

// A webhook is signed, and reaches only what an operator means: https, or http to a loopback address
// (a relay on the host); no credentials in its URL, which would be logged.
func TestAWebhookIsCheckedWhenRead(t *testing.T) {
	const approvable = "    approvable: {capabilities: [NET_ADMIN]}\n"

	for name, c := range map[string]struct{ webhook, want string }{
		"https":                 {`{url: "https://approvals.example.internal/yorvogate", secret_file: /etc/yorvogate/webhook.key}`, ""},
		"http to loopback":      {`{url: "http://127.0.0.1:8080/ask", secret_file: /etc/yorvogate/webhook.key}`, ""},
		"http to IPv6 loopback": {`{url: "http://[::1]:8080/ask", secret_file: /etc/yorvogate/webhook.key}`, ""},
		"http elsewhere":        {`{url: "http://approvals.example.internal/", secret_file: /etc/yorvogate/webhook.key}`, "https, or http to a loopback address"},
		"http to localhost":     {`{url: "http://localhost:8080/", secret_file: /etc/yorvogate/webhook.key}`, "https, or http to a loopback address"},
		"another scheme":        {`{url: "ftp://approvals.example.internal/", secret_file: /etc/yorvogate/webhook.key}`, "https, or http to a loopback address"},
		"credentials":           {`{url: "https://u:p@approvals.example.internal/", secret_file: /etc/yorvogate/webhook.key}`, "no user or password"},
		"a fragment":            {`{url: "https://approvals.example.internal/#x", secret_file: /etc/yorvogate/webhook.key}`, "no fragment"},
		"not a URL":             {`{url: "https://%zz/", secret_file: /etc/yorvogate/webhook.key}`, "approvals.webhook.url"},
		"no host":               {`{url: "https:///ask", secret_file: /etc/yorvogate/webhook.key}`, "approvals.webhook.url"},
		"no url":                {`{secret_file: /etc/yorvogate/webhook.key}`, "approvals.webhook.url"},
		"no secret":             {`{url: "https://approvals.example.internal/"}`, "approvals.webhook.secret_file"},
		"a relative secret":     {`{url: "https://approvals.example.internal/", secret_file: webhook.key}`, "approvals.webhook.secret_file"},
		"an unclean secret":     {`{url: "https://approvals.example.internal/", secret_file: /etc/yorvogate/../webhook.key}`, "approvals.webhook.secret_file"},
	} {
		c2, err := Parse([]byte(asking(approvable + "    approvals: {webhook: " + c.webhook + "}\n")))

		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", name, err, c.want)
		case c.want == "" && c2.Listeners[0].Webhook() == nil:
			t.Errorf("%s: no webhook", name)
		}
	}
}

// Where asks are notified isn't policy: changing it keeps every ask, as a hold or a lifetime doesn't.
func TestTheWebhookIsntPolicy(t *testing.T) {
	digest := func(webhook string) string {
		c, err := Parse([]byte(asking("    approvable: {capabilities: [NET_ADMIN]}\n    approvals: {hold: 10s" + webhook + "}\n")))
		if err != nil {
			t.Fatal(err)
		}

		return c.Listeners[0].PolicyDigest()
	}

	none := digest("")
	one := digest(`, webhook: {url: "https://a.example/", secret_file: /etc/a.key}`)
	other := digest(`, webhook: {url: "https://b.example/", secret_file: /etc/b.key}`)

	if none != one || one != other {
		t.Errorf("the webhook changes the policy: %s %s %s", none, one, other)
	}

	if digest("") == func() string {
		c, _ := Parse([]byte(asking("    approvable: {capabilities: [NET_ADMIN]}\n    approvals: {hold: 11s}\n")))

		return c.Listeners[0].PolicyDigest()
	}() {
		t.Error("the hold isn't policy")
	}
}

// Who may approve: the users listed, or root alone. A TCP admin listener's connections have none.
func TestApproverUIDs(t *testing.T) {
	with := func(admin string) (*Config, error) {
		return Parse([]byte(strings.Replace(asking("    approvable: {capabilities: [NET_ADMIN]}\n"), `admin.sock"}`, `admin.sock"`+admin+"}", 1)))
	}

	for admin, may := range map[string][]uint32{"": {0}, ", approver_uids: []": {0}, ", approver_uids: [1000, 1002]": {1000, 1002}, ", approver_uids: [0]": {0}} {
		c, err := with(admin)
		if err != nil {
			t.Fatalf("%q: %v", admin, err)
		}

		for _, uid := range []uint32{0, 1000, 1001, 1002, 4294967295} {
			if got := c.Admin.Approves(uid); got != slices.Contains(may, uid) {
				t.Errorf("%q: user %d: %v", admin, uid, got)
			}
		}
	}

	for _, admin := range []string{", approver_uids: [-1]", ", approver_uids: [4294967296]", ", approver_uids: [ana]"} {
		if _, err := with(admin); err == nil {
			t.Errorf("%q was taken", admin)
		}
	}

	if (*Admin)(nil).Approves(0) {
		t.Error("no admin listener, and someone may approve")
	}

	tcp := strings.Replace(reloadBase, "admin: {address: 'unix:///run/yorvogate/admin.sock'}", "admin: {address: 'tcp://127.0.0.1:9100', approver_uids: [1000]}", 1)
	if _, err := Parse([]byte(tcp)); err == nil || !strings.Contains(err.Error(), "admin.approver_uids: for a unix socket only") {
		t.Errorf("TCP: %v", err)
	}
}
