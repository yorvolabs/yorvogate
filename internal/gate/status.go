package gate

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

// statusWait is the longest a scope-status request waits for what it asks.
var statusWait = 10 * time.Second

var (
	statusPath = regexp.MustCompile(`^/_yorvogate/v1/scopes/([a-z0-9][a-z0-9_.-]{0,62})$`)
	sha256Hex  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// scopeStatus is the scope-status answer (schemas/yorvogate-scope-status.v1.schema.json).
type scopeStatus struct {
	Version    int    `json:"version"`
	Generation uint64 `json:"generation"`
	Listener   string `json:"listener"`
	Scope      string `json:"scope"`
	FileSHA256 string `json:"file_sha256,omitempty"`
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
	// When it's loaded and its socket couldn't be opened: why
	SocketError string `json:"socket_error,omitempty"`
	// Set when the request waited: whether what it waited for came
	Matched *bool `json:"matched,omitempty"`
	// When it's loaded: the names under its prefixes another owner's objects have (taken.go)
	Taken []Taken `json:"taken,omitempty"`
	// When it's loaded: its containers with what it may not have now
	Withdrawn []Withdrawn `json:"withdrawn,omitempty"`
	// When it's loaded and expires
	Expiry *expiryStatus `json:"expiry,omitempty"`
}

// expiryStatus is when a scope expires, what happens then, and where it is (phase: active,
// expired, and with on_expiry: remove, removing, retrying, removed or stopped).
type expiryStatus struct {
	At       string `json:"at"`
	OnExpiry string `json:"on_expiry"`
	Phase    string `json:"phase"`
	// What a removal's last pass left, while it's removing or retrying, once a pass has ended
	Left *int `json:"left,omitempty"`
}

// own answers YorvoGate's own endpoints, which aren't Docker's: on a trusted listener only, as
// they tell about every scope.
//
//	GET /_yorvogate/v1/scopes/<name>[?listener=<scoped listener>][&sha256=<hex> | &absent]
//
// tells whether a scope is in effect on a scoped listener, from the snapshot whose sockets are open
// too. sha256 waits (statusWait at most) until that listener's scope file is the one with that
// SHA-256 (and its socket, on a listener that has them, is open), absent until it has none; a wait that ends
// without it answers 408 and "matched": false.
func (g *Gate) own(w http.ResponseWriter, r *http.Request, entry *slog.Logger) {
	if g.listener.Mode != config.Trusted {
		g.logRefused(entry, r, "", CodeListenerDenies, "status", http.StatusForbidden, "code", CodeListenerDenies, "reason", "YorvoGate's own endpoints", "decision_ms", decisionMS(r.Context()))
		answerRefusal(w, refuse(http.StatusForbidden, CodeListenerDenies, nowhere, nothingAllowed, "YorvoGate's own endpoints are a trusted listener's only"))

		return
	}

	m := statusPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil {
		answer(w, http.StatusNotFound, "no such endpoint of YorvoGate's (/_yorvogate/v1/scopes/<name>)")

		return
	}

	if r.Method != http.MethodGet {
		answer(w, http.StatusMethodNotAllowed, "/_yorvogate/v1/scopes/<name> is GET only")

		return
	}

	query := r.URL.Query()
	for key, values := range query {
		if (key != "listener" && key != "sha256" && key != "absent" && key != "phase") || len(values) > 1 {
			answer(w, http.StatusBadRequest, "the parameters are listener, sha256 or absent, and phase, each once")

			return
		}
	}

	listener := query.Get("listener")
	if listener == "" {
		if scoped := g.registry.Listeners(); len(scoped) == 1 {
			listener = scoped[0]
		} else {
			answer(w, http.StatusBadRequest, "listener: which scoped listener ("+strings.Join(scoped, ", ")+")")

			return
		}
	}

	want, absent := query.Get("sha256"), query.Has("absent")
	if (want != "" && absent) || (query.Has("sha256") && !sha256Hex.MatchString(want)) || (absent && query.Get("absent") != "") {
		answer(w, http.StatusBadRequest, "sha256 is the scope file's SHA-256 (64 lowercase hex), or absent alone; not both")

		return
	}

	phase := query.Get("phase")
	if query.Has("phase") && !validPhase.MatchString(phase) {
		answer(w, http.StatusBadRequest, "phase is an expiry's phase (active, expired, removing, retrying, removed, stopped)")

		return
	}

	matches := func(s scope.Status) bool {
		switch {
		case absent && s.State != "unknown",
			want != "" && s.FileSHA256 != want,
			// In effect, but nothing can connect: tried again at each scan
			s.SocketError != "":
			return false
		case phase != "":
			now, _ := g.phaseOf(s)

			return now == phase
		}

		return true
	}

	status, next, ok := g.registry.Status(listener, m[1])
	if !ok {
		answer(w, http.StatusBadRequest, "listener: "+listener+" isn't a scoped listener")

		return
	}

	code, waited := http.StatusOK, (*bool)(nil)

	if want != "" || absent || phase != "" {
		// A scan now, rather than at the next tick: the orchestrator just wrote (or removed) the file.
		g.registry.RequestReload()

		timeout := time.NewTimer(statusWait)
		defer timeout.Stop()

		// A phase changes with the time (active, then expired) and with a removal's progress
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()

		_, _, removed, _ := g.removals.Progress(m[1])
		matched := matches(status)

	wait:
		for !matched {
			select {
			case <-next:
				status, next, _ = g.registry.Status(listener, m[1])
				matched = matches(status)
			case <-removed:
				_, _, removed, _ = g.removals.Progress(m[1])
				matched = matches(status)
			case <-tick.C:
				matched = matches(status)
			case <-timeout.C:
				code = http.StatusRequestTimeout

				break wait
			case <-r.Context().Done():
				return
			}
		}

		waited = &matched
	}

	answered := g.answerOf(status, waited)

	// A loaded scope's taken names, as Docker has them now: listing them fails closed, as an answer
	// without them would say there are none.
	if status.State == "loaded" {
		taken, withdrawn, err := g.taken(r.Context(), listener, m[1])
		if err != nil {
			entry.Error("scope status", "scope", m[1], "error", err.Error())
			answer(w, http.StatusBadGateway, "the scope's taken names couldn't be listed: "+err.Error())

			return
		}

		answered.Taken, answered.Withdrawn = taken, withdrawn
	}

	entry.Info("scope status", "scope", m[1], "state", status.State, "status", code, "taken", len(answered.Taken), "withdrawn", len(answered.Withdrawn))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(answered)
}

func (g *Gate) answerOf(s scope.Status, matched *bool) scopeStatus {
	answer := scopeStatus{
		Version: 1, Generation: s.Generation, Listener: s.Listener, Scope: s.Scope,
		FileSHA256: s.FileSHA256, State: s.State, Reason: s.Reason, SocketError: s.SocketError, Matched: matched,
	}

	if phase, left := g.phaseOf(s); phase != "" {
		answer.Expiry = &expiryStatus{At: s.Expires.UTC().Format(time.RFC3339), OnExpiry: s.OnExpiry, Phase: phase}
		if (phase == "removing" || phase == "retrying") && left != notCounted {
			answer.Expiry.Left = &left
		}
	}

	return answer
}

// validPhase is an expiry's phase, as the status gives it.
var validPhase = regexp.MustCompile(`^(active|expired|removing|retrying|removed|stopped)$`)

// phaseOf is a loaded scope's expiry phase ("" when it doesn't expire): active before its expiry,
// expired from it on, then its removal's phase where there is one; and what the removal's last pass
// left.
func (g *Gate) phaseOf(s scope.Status) (string, int) {
	if s.State != "loaded" || s.Expires.IsZero() && !s.Removing {
		return "", 0
	}

	if phase, left, _, ok := g.removals.Progress(s.Scope); ok {
		return phase, left
	}

	if s.Removing || !clock().Before(s.Expires) {
		return "expired", 0
	}

	return "active", 0
}

// taken lists a loaded scope's taken names on a listener, and its containers with what was withdrawn.
func (g *Gate) taken(ctx context.Context, listener, name string) ([]Taken, []Withdrawn, error) {
	s, err := g.registry.Store(listener).Get(name)
	if err != nil {
		return nil, nil, err
	}

	lowest, _ := g.config.Versions()

	taken, err := TakenFrom(ctx, g.docker, lowest.String(), s)
	if err != nil {
		return nil, nil, err
	}

	withdrawn, err := WithdrawnFrom(ctx, g.docker, lowest.String(), s)

	return taken, withdrawn, err
}
