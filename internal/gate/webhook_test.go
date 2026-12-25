package gate

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// A webhook receiver, recording each post it's sent.
type receiver struct {
	mu    sync.Mutex
	posts []post
	// What it answers (200 unless a test sets it)
	answer http.HandlerFunc
}

type post struct {
	header http.Header
	body   []byte
}

func (rc *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)

	rc.mu.Lock()
	rc.posts = append(rc.posts, post{r.Header.Clone(), body})
	answer := rc.answer
	rc.mu.Unlock()

	if answer != nil {
		answer(w, r)
	}
}

func (rc *receiver) received() []post {
	rc.mu.Lock()
	defer rc.mu.Unlock()

	return append([]post(nil), rc.posts...)
}

// waitForPosts waits until a receiver has had n posts (5 s at most).
func (rc *receiver) waitForPosts(t *testing.T, n int) []post {
	t.Helper()

	for range 500 {
		if got := rc.received(); len(got) >= n {
			return got
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatalf("%d posts, want %d", len(rc.received()), n)

	return nil
}

const testWebhookKey = "a-webhook-secret-of-at-least-32-bytes-0123456789"

// webhookAt is an approvals setting posting to url, signed with a secret written to a file (with a
// trailing newline, as a file of one written by echo has).
func webhookAt(t *testing.T, url, hold string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "webhook.key")
	if err := os.WriteFile(path, []byte(testWebhookKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	return `{hold: ` + hold + `, pending: 16, webhook: {url: "` + url + `", secret_file: ` + path + `}}`
}

// askingWithWebhook is a gate whose listener ask posts its asks to a receiver.
func askingWithWebhook(t *testing.T, rc http.Handler, hold string) (*httptest.Server, *Approvals, *logChecker, *httptest.Server) {
	t.Helper()

	hook := httptest.NewServer(rc)
	t.Cleanup(hook.Close)

	d := startDocker(t)
	c := askingConfig(t, d, widely, webhookAt(t, hook.URL+"/yorvogate", hold))
	a := NewApprovals()
	server, lines := askingGate(t, d, c, "ask", a)
	a.PostTo(NewLive(c, ""))

	return server, a, lines, hook
}

func signature(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)

	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// A new ask is posted once, signed, as the schema says: its effects, its id and key, and when it was
// sent (inside what's signed, so a receiver can refuse a replay). An identical request asked again
// isn't posted again.
func TestANewAskIsPosted(t *testing.T) {
	rc := &receiver{}
	server, a, lines, _ := askingWithWebhook(t, rc, "0s")

	before := time.Now().Add(-time.Second)
	id := asked(t, server, "POST", createJane, encode(withNetAdmin()), asJane)
	posts := rc.waitForPosts(t, 1)

	p := posts[0]
	if p.header.Get("Content-Type") != "application/json" || !strings.HasPrefix(p.header.Get("User-Agent"), "yorvogate/") {
		t.Errorf("headers: %v", p.header)
	}

	if got := p.header.Get("X-Yorvogate-Signature"); got != signature(testWebhookKey, p.body) {
		t.Errorf("signature %q, want the body's under the secret (its trailing newline not part of it)", got)
	}

	if signature("another secret, 32 bytes or more....", p.body) == p.header.Get("X-Yorvogate-Signature") {
		t.Error("another secret's signature verifies")
	}

	var doc any
	if err := json.Unmarshal(p.body, &doc); err != nil {
		t.Fatal(err)
	}

	if err := webhookSchema.Validate(doc); err != nil {
		t.Errorf("not the schema's: %v\n%s", err, p.body)
	}

	var sent struct {
		Version  int    `json:"webhook_version"`
		Event    string `json:"event"`
		Sent     string `json:"sent"`
		Approval approvalView
	}

	_ = json.Unmarshal(p.body, &sent)

	at, err := time.Parse(time.RFC3339Nano, sent.Sent)
	if sent.Version != WebhookVersion || sent.Event != "asked" || err != nil || at.Before(before) || at.After(time.Now()) {
		t.Errorf("post: %+v (%v)", sent, err)
	}

	if sent.Approval.ID != id || sent.Approval.State != askPending || sent.Approval.Effects.Summary == "" || len(sent.Approval.Key) != 64 {
		t.Errorf("approval: %+v", sent.Approval)
	}

	lines.waitFor(t, func(l map[string]any) bool { return l["event"] == "webhook-sent" && l["approval_id"] == id })

	// The same request again: the same ask, not posted again
	if again := asked(t, server, "POST", createJane, encode(withNetAdmin()), asJane); again != id {
		t.Errorf("asked again as %s", again)
	}

	time.Sleep(200 * time.Millisecond)

	if n := len(rc.received()); n != 1 {
		t.Errorf("%d posts, want 1", n)
	}

	// A webhook's answer approves nothing
	if x, _ := a.show(id, nil); x.State != askPending {
		t.Errorf("state %s", x.State)
	}
}

// A receiver that hangs, redirects, fails or answers without end costs the request nothing: it's
// answered when its hold ends, as without a webhook. Each is tried once, logged and counted, and a
// redirect isn't followed.
func TestAHostileReceiverCostsTheRequestNothing(t *testing.T) {
	webhookTimeout = 300 * time.Millisecond
	t.Cleanup(func() { webhookTimeout = 5 * time.Second })

	elsewhere := &receiver{}
	target := httptest.NewServer(elsewhere)
	t.Cleanup(target.Close)

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	for name, c := range map[string]struct {
		answer http.HandlerFunc
		why    string
	}{
		"hangs": {func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}, "timeout"},
		"redirects": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		}, "status"},
		"fails": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, "status"},
		// An answer without end: only its start is read, and the post is sent
		"floods": {func(w http.ResponseWriter, _ *http.Request) {
			chunk := []byte(strings.Repeat("x", 64<<10))
			for {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			// Without end, an answer would keep a post until its timeout: only its start is read
			if c.why == "" {
				webhookTimeout = 3 * time.Second
				t.Cleanup(func() { webhookTimeout = 300 * time.Millisecond })
			}

			rc := &receiver{answer: c.answer}
			server, _, lines, _ := askingWithWebhook(t, rc, "100ms")

			started := time.Now()
			id := asked(t, server, "POST", createJane, encode(withNetAdmin()), asJane)

			if took := time.Since(started); took > 250*time.Millisecond {
				t.Errorf("the request took %v", took)
			}

			event := "webhook-failed"
			if c.why == "" {
				event = "webhook-sent"
			}

			line := lines.waitFor(t, func(l map[string]any) bool { return l["event"] == event && l["approval_id"] == id })
			if c.why != "" && line["why"] != c.why {
				t.Errorf("why %v, want %s", line["why"], c.why)
			}

			if took := time.Since(started); c.why == "" && took > time.Second {
				t.Errorf("sent after %v: the answer was read past its start", took)
			}

			if n := len(rc.received()); n != 1 {
				t.Errorf("%d tries, want 1", n)
			}
		})
	}

	if n := len(elsewhere.received()); n != 0 {
		t.Errorf("a redirect was followed: %d posts", n)
	}
}

// At most 8 posts are under way at once, 2 of one scope's: an ask beyond them isn't posted, and that's
// logged, never waited for. Another scope's still is.
func TestPostsAreBounded(t *testing.T) {
	release := make(chan struct{})
	rc := &receiver{answer: func(http.ResponseWriter, *http.Request) { <-release }}
	server, _, lines, _ := askingWithWebhook(t, rc, "0s")
	t.Cleanup(func() { close(release) })

	for i := range scopeSlots {
		asked(t, server, "POST", "/v1.56/containers/create?name=jane-php-"+string(rune('a'+i)), encode(withNetAdmin()), asJane)
	}

	rc.waitForPosts(t, scopeSlots)

	id := asked(t, server, "POST", "/v1.56/containers/create?name=jane-php-z", encode(withNetAdmin()), asJane)
	line := lines.waitFor(t, func(l map[string]any) bool { return l["event"] == "webhook-failed" && l["approval_id"] == id })

	if line["why"] != "busy" {
		t.Errorf("why %v", line["why"])
	}

	asked(t, server, "POST", "/v1.56/containers/create?name=jake-a-1", jakeWithNetAdmin(), asJake)

	if n := len(rc.waitForPosts(t, scopeSlots+1)); n != scopeSlots+1 {
		t.Errorf("%d posts, want %d", n, scopeSlots+1)
	}

	// Every scope's together: 8, however many scopes; a slot freed is taken again
	w := &webhooks{slots: make(chan struct{}, webhookSlots), posting: map[[2]string]int{}}
	taken := 0

	for i := range 20 {
		if w.take(ask{Listener: "ask", Scope: "other-" + string(rune('a'+i))}) {
			taken++
		}
	}

	if taken != webhookSlots {
		t.Errorf("%d slots taken, want %d", taken, webhookSlots)
	}

	w.free(ask{Listener: "ask", Scope: "other-a"})

	if !w.take(ask{Listener: "ask", Scope: "other-z"}) {
		t.Error("a slot freed wasn't taken")
	}
}

// A secret that can't be read, or is too short to sign with, posts nothing.
func TestNoSecretNoPost(t *testing.T) {
	for name, content := range map[string]*string{"gone": nil, "short": new("too-short\n"), "one short": new(strings.Repeat("k", 31) + " \n"), "empty": new("\n")} {
		t.Run(name, func(t *testing.T) {
			rc := &receiver{}
			hook := httptest.NewServer(rc)
			t.Cleanup(hook.Close)

			path := filepath.Join(t.TempDir(), "webhook.key")
			if content != nil {
				if err := os.WriteFile(path, []byte(*content), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			d := startDocker(t)
			c := askingConfig(t, d, widely, `{hold: 0s, webhook: {url: "`+hook.URL+`", secret_file: `+path+`}}`)

			if err := CheckWebhooks(c); err == nil || !strings.Contains(err.Error(), "approvals.webhook.secret_file") {
				t.Errorf("check: %v", err)
			}

			a := NewApprovals()
			server, lines := askingGate(t, d, c, "ask", a)
			a.PostTo(NewLive(c, ""))

			id := asked(t, server, "POST", createJane, encode(withNetAdmin()), asJane)
			line := lines.waitFor(t, func(l map[string]any) bool { return l["event"] == "webhook-failed" && l["approval_id"] == id })

			if line["why"] != "secret" || len(rc.received()) != 0 {
				t.Errorf("why %v, %d posts", line["why"], len(rc.received()))
			}
		})
	}
}

// A key of 32 bytes, the shortest, signs: what's trimmed is only trailing white space.
func TestTheShortestKeySigns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "webhook.key")
	if err := os.WriteFile(path, []byte(" "+strings.Repeat("k", 31)+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if key, err := webhookSecret(path); err != nil || string(key) != " "+strings.Repeat("k", 31) {
		t.Errorf("%q %v", key, err)
	}
}

// The posts' client takes no proxy from the environment (which net/http reads once, so an end-to-end
// test can't set it), and follows no redirect.
func TestTheWebhookClientGoesStraightThere(t *testing.T) {
	c := newWebhookClient()

	transport, ok := c.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Error("a proxy may be used")
	}

	if c.CheckRedirect == nil || c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Error("redirects are followed")
	}
}

// A post holds no secret of the request: no environment, command, entrypoint, labels or registry
// credentials, and never the webhook's own secret.
func TestAPostHoldsNoSecrets(t *testing.T) {
	rc := &receiver{}
	server, _, lines, _ := askingWithWebhook(t, rc, "0s")

	const canary = "c4n4ry-s3cr3t"

	body := withNetAdmin()
	body["Env"] = []any{"PASSWORD=" + canary + "-env"}
	body["Cmd"] = []any{"sh", "-c", canary + "-cmd"}
	body["Entrypoint"] = []any{canary + "-entrypoint"}
	body["Labels"] = map[string]any{"com.docker.compose.project": "jane", "secret": canary + "-label"}
	asked(t, server, "POST", createJane, encode(body), asJane)
	asked(t, server, "POST", "/v1.56/images/create?fromImage=ghcr.io/jane/tool", "", map[string]string{
		"X-YorvoGate-Scope": "jane", "X-YorvoGate-Token": token, "X-Registry-Auth": canary + "-auth",
	})

	texts := lines.Lines()
	for _, p := range rc.waitForPosts(t, 2) {
		texts = append(texts, string(p.body), strings.Join(p.header.Values("X-Yorvogate-Signature"), " "))
	}

	for _, text := range texts {
		if strings.Contains(text, canary) || strings.Contains(text, testWebhookKey) {
			t.Errorf("a secret: %s", text)
		}
	}
}

// A receiver that isn't there is a failure like any other: logged, not retried.
func TestAnUnreachableReceiver(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	url := "http://" + l.Addr().String() + "/"
	_ = l.Close()

	d := startDocker(t)
	c := askingConfig(t, d, widely, webhookAt(t, url, "0s"))
	a := NewApprovals()
	server, lines := askingGate(t, d, c, "ask", a)
	a.PostTo(NewLive(c, ""))

	id := asked(t, server, "POST", createJane, encode(withNetAdmin()), asJane)
	line := lines.waitFor(t, func(l map[string]any) bool { return l["event"] == "webhook-failed" && l["approval_id"] == id })

	if line["why"] != "unreachable" {
		t.Errorf("why %v", line["why"])
	}
}

// webhookSchema is the post's schema, with the approval's it refers to (by its published URL).
var webhookSchema = func() *jsonschema.Schema {
	c := jsonschema.NewCompiler()

	f, err := os.Open("../../schemas/yorvogate-approval.v1.schema.json")
	if err != nil {
		panic(err)
	}
	defer f.Close()

	approval, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		panic(err)
	}

	if err := c.AddResource("https://github.com/yorvolabs/yorvogate/schemas/yorvogate-approval.v1.schema.json", approval); err != nil {
		panic(err)
	}

	s, err := c.Compile("../../schemas/yorvogate-webhook.v1.schema.json")
	if err != nil {
		panic(err)
	}

	return s
}()
