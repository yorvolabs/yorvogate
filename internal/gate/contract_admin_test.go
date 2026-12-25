package gate

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
)

// adminRow is a row of admin.txt.
type adminRow struct{ method, path, who, when, status, kind string }

func adminRows(t *testing.T) []adminRow {
	t.Helper()

	var rows []adminRow

	for _, fields := range everyRelease(t, "admin.txt") {
		cells := strings.Split(strings.Join(fields, " "), " | ")
		method, path, ok := strings.Cut(cells[0], " ")

		if !ok || len(cells) != 5 {
			t.Fatalf("admin.txt: %q", fields)
		}

		rows = append(rows, adminRow{method, path, cells[1], cells[2], cells[3], cells[4]})
	}

	return rows
}

// The admin listener answers what 1.0 answered, to those 1.0 answered.
func TestThe10AdminAnswersTheSame(t *testing.T) {
	const approver, other = 1000, 1001

	for i, row := range adminRows(t) {
		// (numbered: a path's braces would be in the test's folder, and so in the configuration)
		t.Run(strconv.Itoa(i+1), func(t *testing.T) {
			d := startDocker(t)
			a := NewApprovals()
			c := askingConfig(t, d, widely, noHold)
			server, _ := askingGate(t, d, c, "ask", a)
			g := server.Config.Handler.(*Gate)

			id := asked(t, server, "POST", createJane, encode(withNetAdmin()), asJane)
			path := strings.NewReplacer("{pending}", id, "{ended}", id, "{none}", strings.Repeat("a", 26)).Replace(row.path)

			if strings.Contains(row.path, "{ended}") {
				approve(t, a, id)
			}

			defaults := g.defaults
			if row.when == "not ready" {
				defaults = NewDefaults(c)
			}

			with := *c
			with.Admin = &config.Admin{Address: c.Admin.Address, ApproverUIDs: []uint32{approver}}

			asks := a
			if row.who == "tcp" {
				asks = nil // as serve starts it on a TCP address
			}

			handler := Admin(NewLive(&with, ""), NewMetrics(false), defaults, g.registry, g.spool, asks)

			switch row.who {
			case "approver":
				handler = asPeer(handler, approver)
			case "other", "anyone":
				handler = asPeer(handler, other)
			case "tcp":
			default:
				t.Fatalf("who: %q", row.who)
			}

			body := ""
			if row.method == "POST" {
				body = `{"decision": "` + row.when + `"}`
			}

			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(row.method, path, strings.NewReader(body)))

			if got, kind := strconv.Itoa(recorder.Code), recorder.Header().Get("Content-Type"); got != row.status || kind != row.kind {
				t.Errorf("%s %s | %s | %s: %s (%s), 1.0 answered %s (%s): %s", row.method, row.path, row.who, row.when, got, kind, row.status, row.kind, recorder.Body)
			}
		})
	}
}

// A webhook's post is as 1.0 sends it: its method, its headers and its signature, once, to where the
// configuration says.
func TestThe10WebhookIsPostedTheSame(t *testing.T) {
	want := map[string]string{}
	headers := map[string]string{}

	for _, row := range everyRelease(t, "webhook.txt") {
		if row[0] == "header" {
			headers[strings.TrimSuffix(row[1], ":")] = row[2]
		} else {
			want[row[0]] = row[1]
		}
	}

	if len(want) != 4 || len(headers) < 3 {
		t.Fatalf("webhook.txt: %v %v", want, headers)
	}

	var methods []string

	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { methods = append(methods, "followed") }))
	defer elsewhere.Close()

	rc := &receiver{}
	rc.answer = func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}

	server, _, lines, _ := askingWithWebhook(t, rc, "0s")
	asked(t, server, "POST", createJane, encode(withNetAdmin()), asJane)

	got := rc.waitForPosts(t, 1)[0]
	lines.waitFor(t, func(l map[string]any) bool { return l["event"] == "webhook-failed" })
	time.Sleep(100 * time.Millisecond)

	if len(methods) != 1 || methods[0] != want["method"] || strconv.Itoa(len(methods)) != want["posts"] || want["redirect"] != "no" {
		t.Errorf("sent %q, 1.0 sent %s, %s time", methods, want["method"], want["posts"])
	}

	fill := strings.NewReplacer("{version}", Version, "sha256={hmac}", signature(testWebhookKey, got.body))
	for name, value := range headers {
		if got.header.Get(name) != fill.Replace(value) {
			t.Errorf("%s: %q, 1.0 sent %q", name, got.header.Get(name), fill.Replace(value))
		}
	}

	least, err := strconv.Atoi(want["key"])
	if err != nil {
		t.Fatal(err)
	}

	for n, taken := range map[int]bool{least: true, least - 1: false} {
		path := filepath.Join(t.TempDir(), "key")
		_ = os.WriteFile(path, []byte(strings.Repeat("k", n)+" \r\n"), 0o600)

		if _, err := webhookSecret(path); (err == nil) != taken {
			t.Errorf("a key of %d bytes: %v", n, err)
		}
	}
}

// Every route the admin listener has is in a release's admin.txt, or said not to be frozen.
func TestEveryAdminRouteIsFrozen(t *testing.T) {
	frozen := map[string]bool{}

	for _, row := range adminRows(t) {
		path := row.path
		if i := strings.Index(path, "{"); i >= 0 {
			path = path[:i] + "{id}"
		}

		frozen[row.method+" "+path] = true
	}

	found := 0

	for _, file := range []string{"admin.go", "approvals_admin.go"} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}

		for _, line := range strings.Split(string(source), "\n") {
			_, rest, ok := strings.Cut(line, `mux.HandleFunc("`)
			if !ok {
				_, rest, ok = strings.Cut(line, `route("`)
			}

			if !ok {
				continue
			}

			found++

			if route, _, _ := strings.Cut(rest, `"`); !frozen[route] && !unfrozen(t, "route "+route) {
				t.Errorf("%s: in no admin.txt of test/contract, nor in unfrozen.txt", route)
			}
		}
	}

	if found < 6 {
		t.Errorf("%d routes found: the source changed shape", found)
	}
}
