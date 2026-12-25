package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

// ApprovalVersion is the format of what the admin socket says of an ask
// (schemas/yorvogate-approval.v1.schema.json). Open for additions within a version.
const ApprovalVersion = 1

// approvalView is an ask as the admin socket shows it.
type approvalView struct {
	Version  int     `json:"approval_version"`
	ID       string  `json:"id"`
	Listener string  `json:"listener"`
	Scope    string  `json:"scope"`
	Endpoint string  `json:"endpoint"`
	State    string  `json:"state"`
	Asked    string  `json:"asked"`
	Expires  string  `json:"expires"`
	Effects  Effects `json:"effects"`
	Key      string  `json:"request_key"`
	// Who decided: the admin socket's peer (authenticated by the kernel), and what they wrote (an
	// annotation, never checked)
	Decided *decisionView `json:"decided,omitempty"`
}

type decisionView struct {
	At      string  `json:"at"`
	PeerUID *uint32 `json:"peer_uid,omitempty"`
	By      string  `json:"by,omitempty"`
}

func viewOf(a ask) approvalView {
	v := approvalView{
		Version: ApprovalVersion, ID: a.ID, Listener: a.Listener, Scope: a.Scope, Endpoint: a.Endpoint, State: a.State,
		Asked: a.Asked.UTC().Format(time.RFC3339), Expires: a.Expires.UTC().Format(time.RFC3339), Effects: a.Effects, Key: a.Key,
	}

	if !a.Decided.IsZero() {
		v.Decided = &decisionView{At: a.Decided.UTC().Format(time.RFC3339), PeerUID: a.PeerUID, By: a.By}
	}

	return v
}

// maxBy is the longest annotation of who decided.
const maxBy = 128

// approvalRoutes are the admin socket's endpoints for asks: listed, shown, approved or denied. Only
// on a unix socket, whose peer the kernel names, and only for the users the configuration in effect
// lists (admin.approver_uids; root alone without it): the socket serves monitoring too.
func approvalRoutes(mux *http.ServeMux, a *Approvals, live *Live) {
	peer := func(r *http.Request) *uint32 {
		if uid, ok := peerOf(r.Context()); ok {
			return &uid
		}

		return nil
	}

	write := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}

	// Every route: a list names scopes, and what's shown is marked as shown
	route := func(pattern string, handle http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			uid := peer(r)

			switch {
			case uid == nil:
				write(w, http.StatusForbidden, map[string]string{"message": "yorvogate: asks are seen and answered on the admin listener's unix socket only"})
			case !live.Load().Config.Admin.Approves(*uid):
				write(w, http.StatusForbidden, map[string]string{"message": fmt.Sprintf("yorvogate: user %d may not see or answer asks: admin.approver_uids lists who may (root alone when it isn't set)", *uid)})
			default:
				handle(w, r)
			}
		})
	}

	route("GET /approvals", func(w http.ResponseWriter, r *http.Request) {
		views := []approvalView{}
		for _, x := range a.list(peer(r)) {
			views = append(views, viewOf(x))
		}

		write(w, http.StatusOK, map[string]any{"approval_version": ApprovalVersion, "approvals": views})
	})

	route("GET /approvals/{id}", func(w http.ResponseWriter, r *http.Request) {
		x, ok := a.show(r.PathValue("id"), peer(r))
		if !ok {
			write(w, http.StatusNotFound, map[string]string{"message": "yorvogate: no such ask"})

			return
		}

		write(w, http.StatusOK, viewOf(x))
	})

	route("POST /approvals/{id}", func(w http.ResponseWriter, r *http.Request) {
		var answer struct {
			Decision string `json:"decision"`
			By       string `json:"by"`
		}

		decoder := json.NewDecoder(io.LimitReader(r.Body, 4096))
		decoder.DisallowUnknownFields()

		if err := decoder.Decode(&answer); err != nil || (answer.Decision != "approve" && answer.Decision != "deny") || len(answer.By) > maxBy {
			write(w, http.StatusBadRequest, map[string]string{"message": `yorvogate: the answer is {"decision": "approve" or "deny", "by": "<who, at most 128 characters>"}`})

			return
		}

		// An annotation, logged: a line of its own
		by := strings.ReplaceAll(strings.ReplaceAll(answer.By, "\r", ""), "\n", "")

		lifetime := func(listener string) time.Duration {
			if l, ok := live.Load().Listener(listener); ok {
				return l.Lifetime()
			}

			return config.DefaultLifetime
		}

		x, err := a.decide(r.PathValue("id"), answer.Decision == "approve", peer(r), by, lifetime)

		switch {
		case errors.Is(err, errNoAsk):
			write(w, http.StatusNotFound, map[string]string{"message": "yorvogate: no such ask"})
		case errors.Is(err, errAnswered):
			write(w, http.StatusConflict, map[string]any{"message": "yorvogate: the ask was answered already, or expired", "approval": viewOf(x)})
		default:
			write(w, http.StatusOK, viewOf(x))
		}
	})
}

// LogApprovals logs and counts each change of an ask: asked, shown, approved, denied, used, expired,
// too-many. Its fields are stable (the log's schema names them).
func (a *Approvals) LogApprovals(log *slog.Logger, m *Metrics) {
	a.Notify(func(x ask, event string, fields ...any) {
		m.add("yorvogate_approvals_total", labelsOf("listener", x.Listener, "event", event), 1)

		logged := []any{"log_version", LogVersion, "event", event, "listener", x.Listener, "scope", x.Scope, "endpoint", x.Endpoint, "approval_key", x.Key}
		if x.ID != "" {
			logged = append(logged, "approval_id", x.ID)
		}

		switch event {
		case "approved", "denied":
			if x.PeerUID != nil {
				logged = append(logged, "peer_uid", *x.PeerUID)
			}

			if x.By != "" {
				logged = append(logged, "approver_note", x.By)
			}
		case "shown":
			if x.ShownPeerUID != nil {
				logged = append(logged, "peer_uid", *x.ShownPeerUID)
			}
		case "asked":
			logged = append(logged, "summary", x.Effects.Summary)
		}

		log.Info("approval", append(logged, fields...)...)
	})

	m.Gauge("yorvogate_approvals_pending", "Asks waiting for a person's answer, every listener's.", func() []sample {
		return []sample{{value: float64(a.pendingCount())}}
	})
}

// RetainScopes ends the asks of scopes whose file went, changed or isn't valid now, or that expired:
// another scope of the same name uses none of their approvals. Call it after each reload of the scope
// files; before the first, nothing is asked.
func (a *Approvals) RetainScopes(registry *scope.Registry) {
	a.inEffect(nil, registry.Files(clock()))
}

// Retain ends the asks of listeners a configuration no longer has, and of those whose policy it
// changed: what was asked under the old policy is asked again.
func (a *Approvals) Retain(c *config.Config) {
	policies := map[string]string{}
	for _, l := range c.Listeners {
		policies[l.Name] = l.PolicyDigest()
	}

	a.inEffect(policies, nil)
}
