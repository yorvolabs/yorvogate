package gate

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
)

// WebhookVersion is the format of a webhook's post (schemas/yorvogate-webhook.v1.schema.json). Open
// for additions within a version.
const WebhookVersion = 1

const (
	// webhookSlots is how many posts may be under way at once, every listener's: an ask beyond them
	// isn't posted.
	webhookSlots = 8
	// scopeSlots is how many of them one scope's asks may have, so a slow receiver and one scope's asks
	// don't keep another's from being posted.
	scopeSlots = 2
	// maxWebhookPost is the largest post sent: an ask's effects are bounded, so one larger is a fault,
	// never sent.
	maxWebhookPost = 64 << 10
	// maxWebhookAnswer is how much of a receiver's answer is read before the connection is closed.
	maxWebhookAnswer = 4 << 10
	// minWebhookSecret is the shortest key a post is signed with.
	minWebhookSecret = 32
)

// webhookTimeout is how long one post may take, its answer included (a variable, for tests).
var webhookTimeout = 5 * time.Second

// webhookPost is what a webhook is posted of an ask.
type webhookPost struct {
	Version  int          `json:"webhook_version"`
	Event    string       `json:"event"`
	Sent     string       `json:"sent"`
	Approval approvalView `json:"approval"`
}

// webhooks post each new ask to its listener's webhook, signed. A post only notifies: it's tried once,
// in the background, and its answer is ignored, so a receiver that's slow, wrong or gone costs a
// request nothing (an ask it didn't hear of is refused when its hold ends, as without a webhook).
type webhooks struct {
	client *http.Client
	slots  chan struct{}
	mu     sync.Mutex
	// The posts under way of each scope, by listener and name
	posting map[[2]string]int
	// The listener's webhook, by the configuration in effect when the ask is made
	target func(listener string) *config.Webhook
	now    func() time.Time
	// Told how a post went (logged and counted)
	report func(x ask, event string, fields ...any)
}

// PostTo has each new ask posted to its listener's webhook, if it has one, by the configuration in
// effect (a reload changes where the next ask goes).
func (a *Approvals) PostTo(live *Live) {
	w := &webhooks{
		client:  newWebhookClient(),
		slots:   make(chan struct{}, webhookSlots),
		posting: map[[2]string]int{},
		target: func(listener string) *config.Webhook {
			if l, ok := live.Load().Listener(listener); ok {
				return l.Webhook()
			}

			return nil
		},
		now:    time.Now,
		report: a.report,
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	a.posted = w.post
}

// newWebhookClient is the posts' client: straight to the receiver the configuration names, with no
// proxy from the environment, and no redirect followed (its answer is the post's: a failure).
func newWebhookClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil

	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// report tells how an ask's post went, as any change of an ask is told.
func (a *Approvals) report(x ask, event string, fields ...any) {
	a.mu.Lock()
	changed := a.changed
	a.mu.Unlock()

	changed(x, event, fields...)
}

// post posts a new ask in the background, if its listener has a webhook and a slot is free; it never
// waits.
func (w *webhooks) post(x ask) {
	hook := w.target(x.Listener)
	if hook == nil {
		return
	}

	if !w.take(x) {
		// Told apart from the ask's making, which holds the asks' lock
		go w.report(x, "webhook-failed", "why", "busy")

		return
	}

	go func() {
		defer w.free(x)

		w.deliver(x, hook)
	}()
}

// take takes a slot for a post, if one is free and the ask's scope has fewer than its share.
func (w *webhooks) take(x ask) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	of := [2]string{x.Listener, x.Scope}
	if w.posting[of] >= scopeSlots {
		return false
	}

	select {
	case w.slots <- struct{}{}:
		w.posting[of]++

		return true
	default:
		return false
	}
}

func (w *webhooks) free(x ask) {
	w.mu.Lock()
	defer w.mu.Unlock()

	<-w.slots

	of := [2]string{x.Listener, x.Scope}
	if w.posting[of]--; w.posting[of] == 0 {
		delete(w.posting, of)
	}
}

// deliver sends one post, once, and reports how it went.
func (w *webhooks) deliver(x ask, hook *config.Webhook) {
	secret, err := webhookSecret(hook.SecretFile)
	if err != nil {
		w.report(x, "webhook-failed", "why", "secret")

		return
	}

	body, err := json.Marshal(webhookPost{Version: WebhookVersion, Event: "asked", Sent: w.now().UTC().Format(time.RFC3339Nano), Approval: viewOf(x)})
	if err != nil || len(body) > maxWebhookPost {
		w.report(x, "webhook-failed", "why", "too-large")

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), webhookTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hook.URL, bytes.NewReader(body))
	if err != nil {
		w.report(x, "webhook-failed", "why", "unreachable")

		return
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write(body)

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "yorvogate/"+Version)
	req.Header.Set("X-YorvoGate-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))

	res, err := w.client.Do(req)
	if err != nil {
		w.report(x, "webhook-failed", "why", failure(err))

		return
	}

	// Some of the answer is read, so a connection may be kept; the rest isn't waited for
	_, _ = io.CopyN(io.Discard, res.Body, maxWebhookAnswer)
	_ = res.Body.Close()

	if res.StatusCode/100 != 2 {
		w.report(x, "webhook-failed", "why", "status", "status", res.StatusCode)

		return
	}

	w.report(x, "webhook-sent", "status", res.StatusCode)
}

// failure says why a post got no answer: it took too long, or the receiver couldn't be reached.
func failure(err error) string {
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return "timeout"
	}

	return "unreachable"
}

// webhookSecret reads a webhook's key: the file's bytes, without trailing white space (a file written
// by echo ends with a newline), and at least minWebhookSecret long.
func webhookSecret(path string) ([]byte, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	secret := strings.TrimRight(string(content), " \t\r\n")
	if len(secret) < minWebhookSecret {
		return nil, errors.New("shorter than " + strconv.Itoa(minWebhookSecret) + " bytes")
	}

	return []byte(secret), nil
}

// CheckWebhooks reads each listener's webhook key, as a post would: a configuration whose keys can't
// be read isn't started, reloaded or passed by check.
func CheckWebhooks(c *config.Config) error {
	for _, l := range c.Listeners {
		if hook := l.Webhook(); hook != nil {
			if _, err := webhookSecret(hook.SecretFile); err != nil {
				return fmt.Errorf("listener %s: approvals.webhook.secret_file: %w", l.Name, err)
			}
		}
	}

	return nil
}
