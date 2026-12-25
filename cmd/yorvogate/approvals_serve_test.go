package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The process ties it together: an ask made on a scope's socket ends when a scan finds its scope's file
// changed; the admin socket answers the user the configuration lists, until a reload lists another; and
// a scope whose socket can't be opened shows in readiness, which stays ready.
func TestServeAsksAndDegrades(t *testing.T) {
	noScans(t)

	// Sockets' paths are at most 107 bytes
	dir, err := os.MkdirTemp("", "yg")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	docker := fakeDocker(t, dir)
	scopes, sockets, admin := filepath.Join(dir, "scopes"), filepath.Join(dir, "s"), filepath.Join(dir, "admin.sock")
	_ = os.Mkdir(scopes, 0o700)
	_ = os.Mkdir(sockets, 0o700)

	write := func(name, more string) {
		t.Helper()

		content := fmt.Sprintf(`{"version": 1, "owner": {"label": "com.docker.compose.project", "value": %q}, "prefixes": ["%s-"]%s}`, name, name, more)
		if err := os.WriteFile(filepath.Join(scopes, name+".json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	config := func(uid int) string {
		return fmt.Sprintf(`version: 1
upstream: unix://%s
spool: {dir: %s/spool}
admin: {address: "unix://%s", approver_uids: [%d]}
listeners:
  - name: agents
    scope_sockets: %s
    mode: scoped
    scopes: %s
    pulls: {registries: [docker.io]}
    approvable: {registries: [ghcr.io]}
    approvals: {hold: 0s}
`, docker, dir, admin, uid, sockets, scopes)
	}

	write("site", "")
	r := start(t, dir, config(os.Getuid()))

	pull := func() string {
		t.Helper()

		res, err := over(filepath.Join(sockets, "site.sock")).Post("http://gate/v1.56/images/create?fromImage=ghcr.io/x/tool&tag=1", "text/plain", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()

		body, _ := io.ReadAll(res.Body)
		if !strings.Contains(string(body), `"approval.pending"`) {
			t.Fatalf("not asked: %d %s", res.StatusCode, body)
		}

		return string(body)
	}

	event := func(name string) func(map[string]any) bool {
		return func(l map[string]any) bool { return l["msg"] == "approval" && l["event"] == name }
	}

	pull()
	id, _ := r.log.wait(t, 1, event("asked"))["approval_id"].(string)

	if code, body := status(t, over(admin), "/approvals"); code != http.StatusOK || !strings.Contains(body, id) {
		t.Errorf("the ask isn't listed: %d %s", code, body)
	}

	// The scope's file changed, and another scope whose socket can't be opened
	write("site", `, "builders": ["site_builder"]`)
	write("kate", "")

	if err := os.MkdirAll(filepath.Join(sockets, "kate.sock", "x"), 0o700); err != nil {
		t.Fatal(err)
	}

	hup(t)

	if line := r.log.wait(t, 1, event("expired")); line["approval_id"] != id || line["why"] != "scope-changed" {
		t.Errorf("%v", line)
	}

	r.log.wait(t, 1, msg("scope sockets"))

	// The new file's scope asks as before
	pull()

	// Once this reload is logged, the scan before it is done
	r.write(t, config(os.Getuid()+1))
	hup(t)
	r.log.wait(t, 1, msg("configuration reloaded"))

	if code, body := status(t, over(admin), "/readyz"); code != http.StatusOK || !strings.Contains(body, `"scope_sockets":"listener agents: 1 `) || strings.Contains(body, "kate") {
		t.Errorf("readiness: %d %s", code, body)
	}

	if code, body := status(t, over(admin), "/approvals"); code != http.StatusForbidden || strings.Contains(body, "site") {
		t.Errorf("a user not listed any more: %d %s", code, body)
	}
}

// check says who may approve, when a listener makes any request approvable.
func TestCheckSaysWhoMayApprove(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)

	for _, c := range []struct{ admin, listener, want string }{
		{"", ", approvable: {capabilities: [NET_ADMIN]}", "approvals: root alone may see and answer asks (admin.approver_uids lists others)\n"},
		{", approver_uids: [1000, 1002]", ", approvable: {capabilities: [NET_ADMIN]}", "approvals: users 1000, 1002 may see and answer asks, on unix://" + dir + "/admin.sock\n"},
		{", approver_uids: [1000]", "", ""},
	} {
		file := filepath.Join(dir, "yorvogate.yaml")
		_ = os.WriteFile(file, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nspool: {dir: "+dir+"/spool}\nadmin: {address: 'unix://"+dir+"/admin.sock'"+c.admin+"}\nlisteners:\n  - {name: agents, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: "+scopes+c.listener+"}\n"), 0o600)

		var out, errs bytes.Buffer
		if code := run([]string{"check", "--config", file}, &out, &errs); code != 0 || c.want != "" && !strings.Contains(out.String(), c.want) || c.want == "" && strings.Contains(out.String(), "approvals:") {
			t.Errorf("%+v: %d %q %q", c, code, out.String(), errs.String())
		}
	}
}
