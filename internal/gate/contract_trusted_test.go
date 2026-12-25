package gate

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/route"
)

// trustedGate is a trusted listener that allows one group, read or write.
func trustedGate(t *testing.T, docker, group, access string) *httptest.Server {
	t.Helper()

	c, err := config.Parse([]byte(`
version: 1
upstream: unix://` + docker + `
spool: {dir: ` + t.TempDir() + `}
listeners:
  - {name: server, address: "tcp://127.0.0.1:2375", mode: trusted, allow: {` + group + `: ` + access + `}}
`))
	if err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.DiscardHandler)
	server := httptest.NewServer(New(c, c.Listeners[0], NewUpstream(c, log), Registry(c), NewDefaults(c), NewSpool(c), log))
	t.Cleanup(server.Close)

	return server
}

// A trusted listener's allow covers what it covered in 1.0: each endpoint by its group, reads by read
// and write, the others by write alone.
func TestThe10TrustedGroupsStay(t *testing.T) {
	if os.Getenv("YORVOGATE_PRINT_CONTRACT") == "1" {
		for _, e := range route.Endpoints() {
			access := "read"
			if e.Write {
				access = "write"
			}

			if e.Name == "system.ping" {
				access = "any"
			}

			fmt.Printf("%s %s %s %s\n", e.Method, e.Pattern, e.Group, access)
		}

		return
	}

	// A Docker that answers whatever reaches it
	docker := filepath.Join(t.TempDir(), "docker.sock")

	listener, err := net.Listen("unix", docker)
	if err != nil {
		t.Fatal(err)
	}

	answers := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) })}

	go func() { _ = answers.Serve(listener) }()
	t.Cleanup(func() { _ = answers.Close() })

	gates := map[string]*httptest.Server{}

	for _, g := range route.Groups {
		for _, access := range []string{"read", "write"} {
			gates[string(g)+" "+access] = trustedGate(t, docker, string(g), access)
		}
	}

	frozen := map[string]bool{}

	for _, row := range everyRelease(t, "trusted.txt") {
		if len(row) != 4 {
			t.Fatalf("trusted.txt: %q", row)
		}

		method, pattern, group, least := row[0], row[1], row[2], row[3]
		frozen[method+" "+pattern] = true

		path := "/v1.56" + regexp.MustCompile(`\{[^}]*\}`).ReplaceAllString(pattern, "x")

		// Another group's listener, whatever it allows
		other := "system"
		if group == other {
			other = "volumes"
		}

		for on, allowed := range map[string]bool{
			group + " read": least != "write", group + " write": true, other + " write": least == "any",
		} {
			if gates[on] == nil {
				t.Fatalf("%q: a group that's gone", row)
			}

			req, err := http.NewRequest(method, gates[on].URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}

			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}

			var answer refusalBody
			_ = json.NewDecoder(res.Body).Decode(&answer)
			_ = res.Body.Close()
			code := answer.Code

			// (a HEAD's answer has no body to say it)
			if method == http.MethodHead && res.StatusCode == http.StatusForbidden {
				code = CodeListenerDenies
			}

			// (a stream asked without its upgrade is refused for that, once it's allowed)
			if got := code != CodeListenerDenies; got != allowed || code != "" && got && code != CodeUpgradeOnly {
				t.Errorf("%s %s with allow {%s}: %q; 1.0 allowed it: %v", method, pattern, strings.Replace(on, " ", ": ", 1), code, allowed)
			}
		}
	}

	for _, e := range route.Endpoints() {
		if row := e.Method + " " + e.Pattern; !frozen[row] && !unfrozen(t, "endpoint "+row) {
			t.Errorf("%s: in no trusted.txt of test/contract, nor in unfrozen.txt", row)
		}
	}
}
