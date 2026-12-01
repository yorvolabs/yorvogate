package gate

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// askable are the endpoints whose requests may be asked of a person: those whose body the gate
// re-encodes (container.create and .update), or that have none (a pull). A stream, an archive or an
// exec is never asked: its bytes aren't the gate's own.
var askable = map[string]bool{"container.create": true, "container.update": true, "image.create": true}

// approvableCodes are the codes of the problems a listener's approvable can lift: a request with a
// problem of any other code is refused, never asked.
var approvableCodes = map[Code]bool{CodeCapability: true, CodeLimit: true, CodeRegistry: true}

// UseApprovals has the listener ask a person, when its configuration makes anything approvable.
func (g *Gate) UseApprovals(a *Approvals) {
	g.approvals = a
}

// asking tells whether a refused request may be asked: the listener asks, the endpoint is askable,
// and each of the refusal's problems is of a kind a person may approve.
func (g *Gate) asking(endpoint string, err error) bool {
	var refused *refusal
	if g.approvals == nil || !g.listener.Asks() || !askable[endpoint] || !errors.As(err, &refused) || refused.total > len(refused.problems) {
		return false
	}

	for _, p := range refused.problems {
		if !approvableCodes[p.code] {
			return false
		}
	}

	return true
}

// ask asks a person about a request its listener refuses (refused, as base decided it), when the
// widened policy allows it: ok is false when it doesn't, and the refusal stands. A request whose
// approval is given and unused runs; one asked waits up to the listener's hold for an answer.
func (g *Gate) ask(r *http.Request, entry *slog.Logger, base *scoped, refused error, widened func() (*scoped, []byte, error), headers http.Header, dropped []string) (*http.Request, *scoped, error, bool) {
	var problems *refusal
	_ = errors.As(refused, &problems)

	d, checked, err := widened()
	if err != nil {
		return nil, nil, nil, false
	}

	effects, err := d.effects(base, checked)
	if err != nil {
		return nil, nil, nil, false
	}

	l := g.listener
	policy := l.PolicyDigest()
	key := g.keyOf(r, d, policy, checked, headers)

	// Approved, and not yet used: it runs, once
	if g.approvals.use(key) {
		return g.forwarding(r, entry, d, checked, headers, dropped, "approval_key", key), d, nil, true
	}

	asked, err := g.approvals.asked(l.Name, d.scope.Name, d.req.Endpoint.Name, key, policy, effects, l.Lifetime(), l.Pending())
	if err != nil {
		r := problems.withCode(http.StatusTooManyRequests, CodeApprovalTooMany, "scope %s has as many asks waiting as the listener allows (approvals.pending)", d.scope.Name)
		r.retryAfter = 10

		return nil, base, r, true
	}

	if asked.State == askPending && l.Hold() > 0 {
		asked = g.approvals.wait(r.Context(), asked.ID, l.Hold())
	}

	if asked.State == askApproved {
		// Docker's state may have changed while the request waited: decided again, it runs only if
		// it would forward what was approved, byte for byte. Otherwise it's asked again.
		again, checked, err := widened()
		if err != nil {
			return nil, nil, nil, false
		}

		if g.keyOf(r, again, policy, checked, headers) == key && g.approvals.use(key) {
			return g.forwarding(r, entry, again, checked, headers, dropped, "approval_id", asked.ID, "approval_key", key), again, nil, true
		}

		effects, err := again.effects(base, checked)
		if err != nil {
			return nil, nil, nil, false
		}

		key = g.keyOf(r, again, policy, checked, headers)

		asked, err = g.approvals.asked(l.Name, again.scope.Name, again.req.Endpoint.Name, key, policy, effects, l.Lifetime(), l.Pending())
		if err != nil {
			r := problems.withCode(http.StatusTooManyRequests, CodeApprovalTooMany, "scope %s has as many asks waiting as the listener allows (approvals.pending)", d.scope.Name)
			r.retryAfter = 10

			return nil, base, r, true
		}
	}

	answer := &approvalAnswer{ID: asked.ID, State: asked.State, Expires: asked.Expires.UTC().Format(time.RFC3339)}

	var r2 *refusal
	switch asked.State {
	case askDenied:
		r2 = problems.withCode(http.StatusForbidden, CodeApprovalDenied, "a person denied this request (ask %s)", asked.ID)
	case askExpired:
		answer.State = askExpired
		r2 = problems.withCode(http.StatusForbidden, CodeApprovalPending, "the ask %s expired: send the request again to ask again", asked.ID)
	default:
		answer.State = askPending
		r2 = problems.withCode(http.StatusForbidden, CodeApprovalPending, "this request needs a person's approval (ask %s): once it's approved, send the same request again", asked.ID)
	}

	r2.approval = answer
	r2.logged = append(r2.logged, "approval_id", asked.ID, "approval_key", key)

	return nil, base, r2, true
}

// withCode is a refusal of the same problems under another code and status, the reason said first:
// the problems still say what's beyond the listener's policy.
func (r *refusal) withCode(status int, code Code, format string, args ...any) *refusal {
	out := *r
	out.status, out.code = status, code
	out.reason = fmt.Sprintf(format, args...) + ": " + r.reason

	return &out
}

// keyOf is a decided request's key, as its listener would forward it now.
func (g *Gate) keyOf(r *http.Request, d *scoped, policy string, checked []byte, headers http.Header) string {
	// What the registry's credentials are counts too: an approval to pull is for those credentials.
	auth := headers.Get("X-Registry-Auth")

	return requestKey(g.approvals.secret, g.listener.Name, policy, d.scope.Name, r.Method, d.req.Endpoint.Name, d.path, d.query.Encode()+"\x00"+auth, checked)
}
