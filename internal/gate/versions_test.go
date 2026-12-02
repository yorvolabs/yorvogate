package gate

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// A scope's request for an API version Docker doesn't serve, newer or older than its range, is
// refused by the gate before anything is checked or looked up, saying which versions Docker serves;
// one it serves goes on, and _ping isn't versioned.
func TestAVersionDockerDoesntServeIsRefused(t *testing.T) {
	for _, c := range []struct {
		name            string
		api, apiMin     string
		served, refused []string
		says            string
	}{
		{"too new", "1.56", "1.44", []string{"/v1.56/containers/json", "/v1.44/containers/json"}, []string{"/v1.57/containers/json"}, "it serves 1.44 to 1.56"},
		{"too old", "1.56", "1.50", []string{"/v1.50/containers/json", "/v1.56/containers/json"}, []string{"/v1.49/containers/json", "/v1.44/containers/json"}, "it serves 1.50 to 1.56"},
		// Docker's range given as YorvoGate's part of it
		{"wider than the gate's", "1.60", "1.40", []string{"/v1.44/containers/json", "/v1.57/containers/json"}, nil, ""},
		{"newer than the gate's highest", "1.60", "1.50", []string{"/v1.57/containers/json"}, []string{"/v1.45/containers/json"}, "it serves 1.50 to 1.57"},
		{"older than the gate's lowest", "1.56", "1.40", []string{"/v1.44/containers/json"}, []string{"/v1.57/containers/json"}, "it serves 1.44 to 1.56"},
		// No version both's: Docker's own, saying none is the gate's
		{"none both's", "1.61", "1.58", nil, []string{"/v1.57/containers/json", "/v1.44/containers/json"}, "it serves 1.58 to 1.61, none of them one YorvoGate serves"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := startDocker(t)
			d.mu.Lock()
			d.api, d.apiMin = c.api, c.apiMin
			d.mu.Unlock()

			log, lines := checkedLog(t)
			server := gateLogging(t, d, "sites", log)

			for _, path := range c.refused {
				status, answer := send(t, server, "GET", path, "", asJane)
				r := problemsOf(t, answer)

				if status != http.StatusBadRequest || r.Code != CodeVersionNotServed || !strings.Contains(r.Message, c.says) ||
					len(r.Problems) != 1 || r.Problems[0].In != inPath || r.Problems[0].Allowed != nil {
					t.Errorf("%s: %d %s", path, status, answer)
				}

				lines.waitFor(t, func(l map[string]any) bool {
					return l["msg"] == "refused" && l["path"] == path && l["code"] == string(CodeVersionNotServed)
				})
			}

			if d.count() != 0 {
				t.Errorf("%d refused requests reached Docker", d.count())
			}

			for _, path := range c.served {
				if status, answer := send(t, server, "GET", path, "", asJane); status != http.StatusOK {
					t.Errorf("%s: %d %s", path, status, answer)
				}
			}

			if status, answer := send(t, server, "GET", "/_ping", "", asJane); status != http.StatusOK {
				t.Errorf("_ping: %d %s", status, answer)
			}
		})
	}
}

// A create for a version Docker doesn't serve is refused before any of its checks look anything up.
func TestAnUnservedVersionIsRefusedBeforeLookups(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")
	body := `{"Image":"quire-sites/jane/php:8.4","HostConfig":{"NetworkMode":"quire-link-jane","CapDrop":["ALL"],"SecurityOpt":["no-new-privileges"],"Memory":268435456,"PidsLimit":100}}`

	// Docker's defaults, read before the request, are the only lookups
	before := d.lookupCount()

	if status, answer := send(t, server, "POST", "/v1.57/containers/create?name=jane-php-2", body, asJane); status != http.StatusBadRequest || problemsOf(t, answer).Code != CodeVersionNotServed {
		t.Errorf("%d %s", status, answer)
	}

	if n := d.lookupCount() - before; n != 0 || d.count() != 0 {
		t.Errorf("%d lookups, %d requests reached Docker", n, d.count())
	}
}

// When Docker's range isn't known, Docker answers: no version is refused for want of it. Its /version
// unreadable, or without a minimum (no lower bound, never its maximum as its minimum).
func TestAnUnknownRangeRefusesNothing(t *testing.T) {
	t.Run("no minimum", func(t *testing.T) {
		d := startDocker(t)
		d.mu.Lock()
		d.noMinAPI = true
		d.mu.Unlock()

		log, lines := checkedLog(t)
		server := gateLogging(t, d, "sites", log)

		for _, path := range []string{"/v1.44/containers/json", "/v1.50/containers/json", "/v1.56/containers/json"} {
			if status, answer := send(t, server, "GET", path, "", asJane); status != http.StatusOK {
				t.Errorf("%s: %d %s", path, status, answer)
			}
		}

		if status, answer := send(t, server, "GET", "/v1.57/containers/json", "", asJane); status != http.StatusBadRequest || problemsOf(t, answer).Code != CodeVersionNotServed ||
			!strings.Contains(problemsOf(t, answer).Message, "it serves 1.44 to 1.56") {
			t.Errorf("above its maximum: %d %s", status, answer)
		}

		for _, l := range lines.Lines() {
			if strings.Contains(l, "don't overlap") {
				t.Errorf("a mismatch logged: %s", l)
			}
		}
	})

	t.Run("unreadable", func(t *testing.T) {
		d := startDocker(t)
		d.mu.Lock()
		d.noVersion = true
		d.mu.Unlock()

		server := gate(t, d, "sites")

		if status, answer := send(t, server, "GET", "/v1.57/containers/json", "", asJane); status != http.StatusOK {
			t.Errorf("%d %s", status, answer)
		}
	})
}

// A trusted listener forwards a version Docker doesn't serve, and Docker answers it.
func TestATrustedListenerLeavesTheVersionToDocker(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "server")

	send(t, server, "GET", "/v1.57/containers/json", "", map[string]string{"X-YorvoGate-Token": "secret"})

	if d.count() != 1 || d.last().path != "/v1.57/containers/json" {
		t.Errorf("not forwarded: %d %+v", d.count(), d.last())
	}
}

// Docker's range is read again with its defaults: an upgraded Docker serves what it now serves.
func TestDockersRangeIsReadAgain(t *testing.T) {
	d := startDocker(t)
	log, _ := checkedLog(t)
	server, defaults := gateAndDefaults(t, d, "sites", log)

	if status, _ := send(t, server, "GET", "/v1.57/containers/json", "", asJane); status != http.StatusBadRequest {
		t.Errorf("before: %d", status)
	}

	d.mu.Lock()
	d.api = "1.57"
	d.mu.Unlock()
	defaults.Read(context.Background())

	if status, answer := send(t, server, "GET", "/v1.57/containers/json", "", asJane); status != http.StatusOK {
		t.Errorf("after: %d %s", status, answer)
	}
}
