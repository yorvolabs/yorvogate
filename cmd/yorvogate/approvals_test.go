package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const askJSON = `{"approval_version": 1, "id": "aaaabbbbccccddddeeeeffffgg", "listener": "sandbox", "scope": "agent-17", "endpoint": "container.create", "state": "pending",
 "asked": "2026-12-01T10:00:00Z", "expires": "2026-12-01T10:10:00Z", "request_key": "` + "9c" + `",
 "effects": {"asks": [{"kind": "capability.add", "value": "NET_ADMIN", "field": "HostConfig.CapAdd[0]", "policy": "capabilities allowed: none"}],
             "context": {"host_access": false}, "summary": "Creates the container agent-17-tools of scope agent-17 (image python:3.13), with the capability NET_ADMIN."}}`

// approvals talks to the admin listener's unix socket: lists, shows and answers asks, saying who
// answered, and says what the socket refuses.
func TestTheApprovalsCommand(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "admin.sock")

	var posted []string

	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/approvals":
			_, _ = w.Write([]byte(`{"approval_version": 1, "approvals": [` + askJSON + `]}`))
		case r.Method == "GET" && r.URL.Path == "/approvals/aaaabbbbccccddddeeeeffffgg":
			_, _ = w.Write([]byte(askJSON))
		case r.Method == "POST" && r.URL.Path == "/approvals/aaaabbbbccccddddeeeeffffgg":
			body, _ := io.ReadAll(r.Body)
			posted = append(posted, string(body))
			_, _ = w.Write([]byte(strings.Replace(strings.Replace(askJSON, `"pending"`, `"approved"`, 1), `"request_key"`, `"decided": {"at": "2026-12-01T10:01:00Z", "peer_uid": 1000, "by": "Ana"}, "request_key"`, 1)))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message": "yorvogate: no such ask"}`))
		}
	})}

	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	configFile := filepath.Join(dir, "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nadmin: {address: 'unix://"+socket+"'}\nlisteners:\n  - {name: server, address: 'unix://"+filepath.Join(dir, "gate.sock")+"', mode: trusted, allow: {system: read}}\n"), 0o600)

	approvals := func(args ...string) (int, string, string) {
		var out, errs bytes.Buffer
		code := run(append([]string{"approvals", "--config", configFile}, args...), &out, &errs)

		return code, out.String(), errs.String()
	}

	if code, out, errs := approvals("list"); code != 0 || !strings.Contains(out, "aaaabbbbccccddddeeeeffffgg  pending  sandbox/agent-17  container.create") || !strings.Contains(out, "with the capability NET_ADMIN") {
		t.Errorf("list: %d %q %q", code, out, errs)
	}

	if code, out, _ := approvals("show", "aaaabbbbccccddddeeeeffffgg"); code != 0 || !strings.Contains(out, "asks capability.add NET_ADMIN at HostConfig.CapAdd[0]") {
		t.Errorf("show: %d %q", code, out)
	}

	if code, out, _ := approvals("--json", "show", "aaaabbbbccccddddeeeeffffgg"); code != 0 || !strings.HasPrefix(out, `{"approval_version": 1`) {
		t.Errorf("show --json: %d %q", code, out)
	}

	if code, out, _ := approvals("--by", "Ana", "approve", "aaaabbbbccccddddeeeeffffgg"); code != 0 || !strings.Contains(out, "decided at 2026-12-01T10:01:00Z by uid 1000 (Ana)") {
		t.Errorf("approve: %d %q", code, out)
	}

	if code, _, _ := approvals("deny", "aaaabbbbccccddddeeeeffffgg"); code != 0 {
		t.Errorf("deny: %d", code)
	}

	if len(posted) != 2 || posted[0] != `{"by":"Ana","decision":"approve"}` || posted[1] != `{"by":"","decision":"deny"}` {
		t.Errorf("posted: %q", posted)
	}

	if code, _, errs := approvals("show", "nope"); code != 1 || !strings.Contains(errs, "yorvogate: no such ask") {
		t.Errorf("no such ask: %d %q", code, errs)
	}

	for _, args := range [][]string{{}, {"approve"}, {"list", "x"}, {"forget", "x"}} {
		if code, _, errs := approvals(args...); code != 2 || !strings.Contains(errs, "list, show ID, approve ID or deny ID") {
			t.Errorf("%q: %d %q", args, code, errs)
		}
	}

	// Without an admin listener on a unix socket, there's nowhere to answer
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nadmin: {address: 'tcp://127.0.0.1:9100'}\nlisteners:\n  - {name: server, address: 'unix://"+filepath.Join(dir, "gate.sock")+"', mode: trusted, allow: {system: read}}\n"), 0o600)

	if code, _, errs := approvals("list"); code != 1 || !strings.Contains(errs, "admin listener's unix socket") {
		t.Errorf("a TCP admin: %d %q", code, errs)
	}
}

// What an ask holds is printed as what it is, what's asked before the sentence with the client's names,
// also when the gate that answers doesn't escape them.
func TestAnAskIsPrintedSafely(t *testing.T) {
	var a map[string]any
	if err := json.Unmarshal([]byte(askJSON), &a); err != nil {
		t.Fatal(err)
	}

	a["effects"].(map[string]any)["summary"] = "Creates x\x1b[2A\x1b[2K\r\nreviewed\u202e by Ana"
	raw, _ := json.Marshal(a)

	var out bytes.Buffer
	if err := printApproval(&out, raw, false); err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[1], "  request key") || !strings.HasPrefix(lines[2], "  asks capability.add") ||
		lines[3] != `  Creates x\u001b[2A\u001b[2K\r\nreviewed\u202e by Ana` {
		t.Errorf("%q", lines)
	}
}
