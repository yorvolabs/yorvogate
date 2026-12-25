// Package gate is YorvoGate's request handling: each request is mapped to an endpoint, decided on
// by its listener's policy, and only then forwarded to Docker. Every refusal is an answer Docker's
// clients show (a JSON message), and every decision is logged.
package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/route"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

const (
	// ScopeHeader names the scope a request is for (scoped listeners).
	ScopeHeader = "X-Yorvogate-Scope"
	// TokenHeader proves it.
	TokenHeader = "X-Yorvogate-Token"
)

// Gate handles one listener's requests. Each request is decided by a copy of it made for the
// configuration in effect when it came (live): its config and listener are that configuration's,
// and what's shared across requests is behind pointers.
type Gate struct {
	config   *config.Config
	listener config.Listener
	// The process's configuration in effect (nil: config and listener stay as made)
	live *Live
	// Requests being handled, and why its connections are being closed, if they are
	inflight *inflight
	closing  *atomic.Pointer[string]
	registry *scope.Registry
	scopes   *scope.Store
	docker   *Docker
	upstream *Upstream
	spool    *Spool
	// Docker's defaults as last read: while they're unsafe, or unread, every scoped request is refused
	defaults *Defaults
	// A token or mTLS listener's requests being answered, ended when their allowance goes
	streams *streams
	// An mTLS listener's files: whose CAs, as last read, its client certificates must still chain to
	tls *TLSFiles
	// The headers a scope sent that weren't forwarded, each warned of once
	dropped *droppedNames
	// How long its recent decisions took, each endpoint's: a refusal is held as long (refusals.go)
	decisions *decisionTimes
	// What each scope holds on the listener: requests in flight, and (a token or mTLS listener's)
	// connections (limits.go)
	requests, connections *scopeCounts
	// Each scope's slot for a large entry of a list (largeslot.go)
	large *largeSlots
	// And for the large objects its requests' decisions look up
	lookups *largeSlots
	log     *slog.Logger
	// The process's metrics (nil: none counted)
	metrics *Metrics
	// The process's asks, when the listener may ask a person (ask.go)
	approvals *Approvals
	// Removals of expired scopes' objects (nil: none)
	removals *Removals
}

// UseMetrics counts the listener's decisions in the process's metrics.
func (g *Gate) UseMetrics(m *Metrics) {
	g.metrics = m
}

// endpointOf is the endpoint a request is for, by name, or "unknown" (a metric's label: bounded).
func (g *Gate) endpointOf(r *http.Request, decision *scoped) string {
	if decision != nil && decision.req.Endpoint != nil {
		return decision.req.Endpoint.Name
	}

	lowest, highest := g.config.Versions()
	if req, err := route.Parse(r.Method, r.URL.EscapedPath(), lowest, highest); err == nil {
		return req.Endpoint.Name
	}

	return "unknown"
}

// ExpiryRemovals tells, by scoped listener, whether its scope files may ask for on_expiry: remove:
// only where every listener serving its folder allows it (expiry_removal), as a scope is one on
// each.
func ExpiryRemovals(c *config.Config) map[string]bool {
	off := map[string]bool{}

	for _, l := range c.Listeners {
		if l.Mode == config.Scoped && !l.ExpiryRemoval {
			off[l.Scopes] = true
		}
	}

	allowed := map[string]bool{}

	for _, l := range c.Listeners {
		if l.Mode == config.Scoped {
			allowed[l.Name] = !off[l.Scopes]
		}
	}

	return allowed
}

// Registry holds the scopes of every scoped listener of a configuration: they share one Docker, so
// their claims are decided together. Reload it before serving, and on each scan.
func Registry(c *config.Config) *scope.Registry {
	var folders []scope.Folder

	// A folder an mTLS listener serves may pin certificates, whichever of its listeners reads it. One
	// whose listeners are all on a unix address may list peer users; one a listener requires them of
	// must, on each.
	certified, peerless, peersRequired := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, l := range c.Listeners {
		if l.Mode != config.Scoped {
			continue
		}

		certified[l.Scopes] = certified[l.Scopes] || l.MutualTLS()
		peerless[l.Scopes] = peerless[l.Scopes] || !l.PeerCredentials()
		peersRequired[l.Scopes] = peersRequired[l.Scopes] || l.RequirePeerUIDs
	}

	removals := ExpiryRemovals(c)

	for _, l := range c.Listeners {
		if l.Mode == config.Scoped {
			folders = append(folders, scope.Folder{
				Listener: l.Name, Dir: l.Scopes, Tokenless: l.SocketBound() || l.MutualTLS(), Certificates: certified[l.Scopes],
				PeerUIDs: !peerless[l.Scopes], RequirePeerUIDs: peersRequired[l.Scopes], ExpiryRemoval: removals[l.Name],
			})
		}
	}

	return scope.NewRegistry(folders, c.StateFile)
}

// New makes the handler of a listener; a scoped one's scopes are the registry's, and its image loads
// the process's spool.
func New(c *config.Config, l config.Listener, upstream *Upstream, scopes *scope.Registry, defaults *Defaults, spool *Spool, log *slog.Logger) *Gate {
	g := &Gate{
		config: c, listener: l, upstream: upstream, registry: scopes, defaults: defaults, log: log.With("listener", l.Name),
		inflight: newInflight(), closing: &atomic.Pointer[string]{}, streams: &streams{}, dropped: &droppedNames{}, decisions: &decisionTimes{},
		requests: newScopeCounts(), connections: newScopeCounts(), large: newLargeSlots(), lookups: newLookupSlots(),
	}
	// A trusted listener's own lookups too: scope status lists a scope's taken names
	g.docker = NewDocker(c.UpstreamSocket())
	g.docker.onDown = defaults.Suspect

	if l.Mode == config.Scoped {
		g.scopes = scopes.Store(l.Name)
		g.spool = spool
	}

	return g
}

// Follow decides each request by the configuration in effect when it comes, not the one the gate
// was made with.
func (g *Gate) Follow(live *Live) {
	g.live = live
}

// now is the gate as the configuration in effect has it, for one request; false when the
// configuration has no listener of its name now (it was removed: its connections are being closed).
func (g *Gate) now() (*Gate, bool) {
	if g.live == nil {
		return g, true
	}

	rt := g.live.Load()

	l, ok := rt.Listener(g.listener.Name)
	if !ok {
		return g, false
	}

	view := *g
	view.config, view.listener = rt.Config, l

	return &view, true
}

// Closing says why the listener's connections are about to be closed ("shutdown", "reload"): its
// streams ended by it are logged with that reason.
func (g *Gate) Closing(why string) {
	g.closing.Store(&why)
}

// Release gives back what the gate keeps open while no request is answered: its listener has closed.
func (g *Gate) Release() {
	if g.docker != nil {
		g.docker.Release()
	}
}

// Idle waits until no request of the listener's is being handled, or the context ends.
func (g *Gate) Idle(ctx context.Context) error {
	return g.inflight.wait(ctx)
}

// UseTLS gives an mTLS listener's gate the files its listener serves: without them, its client
// certificates are refused.
func (g *Gate) UseTLS(files *TLSFiles) {
	g.tls = files
}

// refusal is a request not forwarded: its HTTP status and why, and what's only logged.
type refusal struct {
	status int
	code   Code
	reason string
	// Its problems (one, unless several were collected; at most maxProblems), and how many there
	// were
	problems []problem
	total    int
	logged   []any
	// Seconds to wait before retrying, when the refusal is only for now
	retryAfter int
	// An authentication failure's cause, logged once the client has its answer (so the answer's time
	// doesn't depend on it): its fields
	cause func() []any
	// The connection is closed after the answer (one past its scope's limit, or another scope's)
	closes bool
	// The ask it waits on, when it needs a person's approval
	approval *approvalAnswer
}

// authFailed is an authentication's refusal: auth.rejected, whatever the cause, logged afterwards.
func authFailed(status int, cause func() string, claimed string, format string, args ...any) *refusal {
	r := refuse(status, CodeAuthRejected, nowhere, nothingAllowed, format, args...)
	r.cause = func() []any {
		fields := []any{"auth_failure", cause()}
		if claimed != "" {
			fields = append(fields, "claimed_scope", cut(claimed, 64))
		}

		return fields
	}

	return r
}

func because(cause string) func() string { return func() string { return cause } }

func (r *refusal) Error() string { return r.reason }

// refuse is a refusal of one problem: its code, where it is, and what's allowed there.
func refuse(status int, code Code, at where, allowed *Allowed, format string, args ...any) *refusal {
	reason := problemText(format, args...)

	return &refusal{status: status, code: code, reason: reason, problems: []problem{{code: code, at: at, allowed: allowed, text: reason}}, total: 1}
}

// codes are a refusal's problems' codes, as logged when there are several: the first maxProblems.
func (r *refusal) codes() []Code {
	codes := make([]Code, len(r.problems))
	for i, p := range r.problems {
		codes[i] = p.code
	}

	return codes
}

// ServeHTTP decides on a request, and forwards it if it's allowed.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer g.inflight.begin()()

	// Whatever way the request ends, what's left of its body holds its connection no longer than this
	body := arrives(w, r)
	defer body.within(unreadTimeout.get())

	g, ok := g.now()
	if !ok {
		answerRefusal(w, refuse(http.StatusServiceUnavailable, CodeUndecided, nowhere, nothingAllowed, "the listener was removed by a reload"))

		return
	}

	// What the request holds until it's answered (its scope's request slot)
	slots := &held{}
	defer slots.release()

	ctx := context.WithValue(withRuntime(r.Context(), g.config), controllerKey{}, http.NewResponseController(w))
	ctx = context.WithValue(ctx, heldKey{}, slots)
	r = r.WithContext(context.WithValue(ctx, startKey{}, time.Now()))

	id, fields := requestFields(r)
	w.Header().Set(RequestIDHeader, id)
	entry := g.log.With(fields...)

	if strings.HasPrefix(r.URL.EscapedPath(), "/_yorvogate/") {
		g.own(w, r, entry)

		return
	}

	forward, decision, err := g.decided(r, entry)
	if decision != nil && decision.cleanup != nil {
		defer decision.cleanup()
	}

	if err != nil {
		var refused *refusal
		if !errors.As(err, &refused) {
			refused = g.undecided(err)
		}

		logged := []any{"status", refused.status, "code", refused.code, "reason", refused.reason, "decision_ms", decisionMS(r.Context())}
		if refused.total > 1 {
			logged = append(logged, "codes", refused.codes(), "codes_total", refused.total)
		}

		scopeName := ""
		if decision != nil && decision.scope != nil {
			scopeName = decision.scope.Name
		}

		// Within limits, since refusals can come by the thousand a second. Every one is counted.
		g.logRefused(entry, r, scopeName, refused.code, append(logged, refused.logged...)...)

		g.metrics.decided(g.listener.Name, g.endpointOf(r, decision), refused, scopeName, sinceStart(r.Context()))

		if refused.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(refused.retryAfter))
		}

		// An authentication failure closes its connection: its cause is logged after the answer, and
		// a next request on the same connection would wait for that, so its time would tell the cause.
		// (It also bounds what a client that doesn't authenticate can do with one connection.)
		closes := refused.cause != nil || refused.closes
		if closes {
			w.Header().Set("Connection", "close")
		}

		answerRefusal(w, refused)

		// Closed at once, not after the server's half-second linger, in which it would hold one of the
		// listener's connections that aren't a scope's yet, or one of every scoped listener's (a client
		// reconnecting fast enough would take them all)
		if closes {
			closeSoon(w)
		}

		// Why authentication failed, once the client has its answer: counted always, logged within
		// the per-source and global limits (authlimit.go)
		if refused.cause != nil {
			fields := refused.cause()
			g.metrics.authFailed(g.listener.Name, fmt.Sprint(fields[1]))

			ok, dropped := g.metrics.authLimit(source(r), time.Now())
			if dropped > 0 {
				g.log.Warn("auth failed lines dropped", "log_version", LogVersion, "dropped", dropped)
			}

			if ok {
				entry.Warn("auth failed", fields...)
			}
		}

		return
	}

	g.metrics.decided(g.listener.Name, g.endpointOf(r, decision), nil, "", sinceStart(r.Context()))

	// Docker not answering: counted, and it marks Docker down, so no request after it meets the
	// defaults read before (daemon.go)
	forward = forward.WithContext(context.WithValue(forward.Context(), dockerFailedKey{}, func(err error) {
		g.metrics.dockerFailed(g.listener.Name)
		g.defaults.Suspect(err)

		fields := []any{"endpoint", g.endpointOf(r, decision), "error", err}
		if decision != nil && decision.scope != nil {
			fields = append(fields, "scope", decision.scope.Name)
		}

		entry.Error("Docker didn't answer", fields...)
	}))

	said := entry.With("endpoint", g.endpointOf(r, decision))
	if decision != nil && decision.scope != nil {
		said = said.With("scope", decision.scope.Name)
	}

	forward = forward.WithContext(context.WithValue(forward.Context(), entryKey{}, said))

	switch {
	case decision != nil && !g.listener.SocketBound():
		var answered func()

		forward, answered = g.streams.track(g.scopes, g.tls, decision.scope, decision.token, forward)
		defer answered()
	case g.listener.Mode == config.Trusted && g.listener.MutualTLS():
		var answered func()

		forward, answered = g.streams.track(nil, g.tls, nil, "", forward)
		defer answered()
	}

	if upgrading(forward) {
		fields := []any{}
		if decision != nil {
			fields = append(fields, "scope", decision.scope.Name, "endpoint", decision.req.Endpoint.Name)
		}

		stream := entry.With(fields...)

		g.metrics.stream(g.listener.Name, 1)
		defer g.metrics.stream(g.listener.Name, -1)

		g.forwardStream(w, forward, func(msg string, fields ...any) { stream.Info(msg, fields...) })

		return
	}

	timed := &answerTimer{ResponseWriter: w, started: time.Now(), begins: func() {}}
	if decision != nil {
		// A scope's upload is over once Docker answers. (A trusted client's may go on: Docker tells of
		// its progress while it reads.)
		timed.begins = body.unwanted
	}

	g.upstream.Forward(timed, forward)

	if !timed.answered.IsZero() {
		g.metrics.dockerAnswered(g.listener.Name, timed.answered.Sub(timed.started))
	}
}

// answerTimer notes when Docker's answer began (its headers).
type answerTimer struct {
	http.ResponseWriter
	started, answered time.Time
	// Called before its headers are written
	begins func()
}

func (a *answerTimer) WriteHeader(code int) {
	// 100 to 199 tell of an answer to come, but for 101, which is one
	if a.answered.IsZero() && (code >= 200 || code == http.StatusSwitchingProtocols) {
		a.answered = time.Now()
		a.begins()
	}

	a.ResponseWriter.WriteHeader(code)
}

func (a *answerTimer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

// dockerFailedKey holds, in a forwarded request's context, what to do when Docker doesn't answer it
// (with why).
type dockerFailedKey struct{}

// undecided is the refusal of a request that couldn't be decided on. A scoped listener's client isn't told
// why, which could say what the gate has (a scope file's path, the spool's); the log is.
func (g *Gate) undecided(err error) *refusal {
	if g.listener.Mode == config.Scoped {
		r := refuse(http.StatusInternalServerError, CodeUndecided, nowhere, nothingAllowed, "the request couldn't be decided on")
		r.logged = []any{"error", err.Error()}

		return r
	}

	return refuse(http.StatusInternalServerError, CodeUndecided, nowhere, nothingAllowed, "the request couldn't be decided on: %v", err)
}

// decided returns the request to forward (with what YorvoGate checked as its body) and, on a scoped
// listener, the decision (what to do once it's forwarded); or why not.
func (g *Gate) decided(r *http.Request, entry *slog.Logger) (*http.Request, *scoped, error) {
	// A trusted client's certificate first: an expired one gets nothing but this, whatever it asks
	if g.listener.Mode == config.Trusted && g.listener.MutualTLS() {
		if c, ok := credentialOf(r.TLS); !ok || !g.tls.admits(c, nil) {
			return nil, nil, authFailed(http.StatusUnauthorized, because("certificate-expired"), "", "the client certificate has expired, or its CA is no longer this listener's: connect again with a current one")
		}
	}

	lowest, highest := g.config.Versions()

	req, err := route.Parse(r.Method, r.URL.EscapedPath(), lowest, highest)
	if err != nil {
		if errors.Is(err, route.ErrUnknown) {
			return nil, nil, refuse(http.StatusForbidden, CodeUnknownEndpoint, at(inPath, ""), nothingAllowed, "%v", err)
		}

		return nil, nil, refuse(http.StatusBadRequest, CodeInvalidRoute, at(inPath, ""), nothingAllowed, "%v", err)
	}

	switch g.listener.Mode {
	case config.Trusted:
		if !g.listener.Allows(req.Endpoint) {
			return nil, nil, refuse(http.StatusForbidden, CodeListenerDenies, at(inPath, ""), allowNone(), "%s isn't allowed on this listener", req.Endpoint.Name)
		}

		if err := upgradeOnly(r, req.Endpoint); err != nil {
			return nil, nil, err
		}

		entry.Info("allowed", "endpoint", req.Endpoint.Name, "decision_ms", decisionMS(r.Context()))

		// A trusted client's body goes as it came (streams included), however long it takes
		if body, ok := r.Body.(*arriving); ok {
			body.forwarded()
		}

		return withoutGateHeaders(r), nil, nil
	case config.Scoped:
		s, err := g.scope(r)
		if err != nil {
			return nil, nil, err
		}

		entry = entry.With("scope", s.Name)

		// From the instant it expires, a scope gets nothing: checked at each request, so one decided
		// before the scan that ends its streams and closes its socket is refused too
		if refused := expired(s); refused != nil {
			return nil, &scoped{scope: s}, refused
		}

		// One scope can't starve the others: its requests in flight, and its connections (limits.go)
		if err := g.limited(r, s.Name); err != nil {
			return nil, &scoped{scope: s}, err
		}

		daemon, err := g.defaults.current(g.config)
		if err != nil {
			return nil, &scoped{scope: s}, err
		}

		// A version Docker doesn't serve is refused before anything is checked or looked up
		if err := daemon.serves(req.Version); err != nil {
			return nil, &scoped{scope: s}, err
		}

		if err := notAForm(r); err != nil {
			return nil, &scoped{scope: s}, err
		}

		headers, dropped, err := forwarded(r.Header, req.Endpoint.Name, upgrading(r))
		if err != nil {
			return nil, &scoped{scope: s}, err
		}

		body, err := g.readBody(r, req.Endpoint)
		if err != nil {
			return nil, &scoped{scope: s}, err
		}

		// A decision of the request under a policy: the listener's own, or (to ask) widened by what's
		// approvable
		newDecision := func(now asIsNow, policy config.Containers, pulls config.Pulls) (*scoped, *atomic.Bool) {
			g, s, daemon := now.gate, now.scope, now.daemon
			ctx, found := lookingUp(r.Context())
			lookups := g.lookups.of(s.Name)
			ctx = context.WithValue(ctx, lookupKey{}, lookups)
			decision := &scoped{
				ctx: ctx, req: req, scope: s, token: tokenDigest(g.listener, r), policy: policy, pulls: pulls, daemon: daemon, docker: g.docker,
				builderProfiles: g.listener.BuilderAppArmorProfiles, anyBuilder: g.listener.AllowPrivilegedBuilders,
				path: r.URL.EscapedPath(), query: r.URL.Query(), upgrading: upgrading(r), log: entry, large: g.large.of(s.Name), lookups: lookups,
				stream: r.Body, hasBody: r.ContentLength != 0, length: r.ContentLength, loadLimit: g.config.LoadLimit, spool: g.spool, spoolConfig: &g.config.Spool,
			}
			if req.Version != nil {
				decision.version = req.Version.String()
			}

			if a := g.listener.Approvable; a != nil {
				decision.approvable = a.Capabilities
			}

			return decision, found
		}

		decision, found := newDecision(asIsNow{g, s, daemon}, g.listener.Containers, g.listener.Pulls)

		started := time.Now()
		checked, err := decision.decide(body)

		took := time.Since(started)
		if took > longestHold && found.Load() {
			// A refusal here is held less than this took: how long it took could tell what exists.
			entry.Debug("a decision took longer than a refusal is held", "endpoint", req.Endpoint.Name, "took", took)
		}

		held := g.decisions.record(req.Endpoint.Name, took, found.Load())
		if err != nil {
			// A request that keeps within what's approvable is asked of a person (ask.go)
			if g.asking(req.Endpoint.Name, err) {
				widened := func(now asIsNow) (*scoped, []byte, error) {
					containers, pulls := now.gate.listener.Widened()
					d, _ := newDecision(now, containers, pulls)
					checked, err := d.decide(body)

					return d, checked, err
				}

				if forward, asked, err, ok := g.ask(r, entry, decision, err, widened, headers, dropped); ok {
					return forward, asked, err
				}
			}

			hold(r.Context(), started, held)

			return nil, decision, err
		}

		if err := upgradeOnly(r, req.Endpoint); err != nil {
			return nil, decision, err
		}

		return g.forwarding(r, entry, decision, checked, headers, dropped), decision, nil
	}

	return nil, nil, refuse(http.StatusInternalServerError, CodeUndecided, nowhere, nothingAllowed, "the listener has no mode")
}

// expired is the refusal of a scope that has expired, nil for one that hasn't.
func expired(s *scope.Scope) *refusal {
	if !s.Expired(clock()) {
		return nil
	}

	return refuse(http.StatusForbidden, CodeScopeExpired, nowhere, nothingAllowed, "scope %s expired at %s", s.Name, s.Expires().UTC().Format(time.RFC3339))
}

// forwarding is the request Docker gets for an allowed decision: its checked path, query, headers and
// body, and nothing else.
func (g *Gate) forwarding(r *http.Request, entry *slog.Logger, decision *scoped, checked []byte, headers http.Header, dropped []string, approved ...any) *http.Request {
	req := decision.req

	g.notForwarded(dropped)
	if len(dropped) > 0 {
		named := make([]string, 0, min(len(dropped), maxHeadersNamed))
		for _, name := range dropped[:min(len(dropped), maxHeadersNamed)] {
			named = append(named, Shown(name, maxText))
		}

		entry = entry.With("headers_not_forwarded", named)
		if more := len(dropped) - len(named); more > 0 {
			entry = entry.With("headers_not_forwarded_more", more)
		}
	}

	entry.With(decision.logged...).Info("allowed", append([]any{"endpoint", req.Endpoint.Name, "decision_ms", decisionMS(r.Context())}, approved...)...)
	// The headers Docker gets are those listed, copied: none other goes (forwardedHeaders).
	out := r.Clone(r.Context())
	out.Header = headers
	out.URL.Path, out.URL.RawPath = decision.path, ""
	out.URL.RawQuery = decision.query.Encode()

	if decision.answer != nil {
		out = out.WithContext(context.WithValue(out.Context(), answerKey{}, answerRule{change: decision.answer, large: decision.large}))
	}

	if decision.answerStream != nil {
		out = out.WithContext(context.WithValue(out.Context(), answerStreamKey{}, decision.answerStream))
	}

	if creates[req.Endpoint.Name] {
		out = out.WithContext(context.WithValue(out.Context(), createKey{}, create{scope: decision.scope.Name, refused: func() *refusal {
			s := decision.scope
			if now, err := g.scopes.Get(s.Name); err == nil {
				s = now
			}

			return expired(s)
		}}))
	}

	// Docker reads a request's parameters from its body too when the Content-Type says it's a
	// form, and those win over the query YorvoGate checked. So the Content-Type Docker gets is
	// YorvoGate's, from what's forwarded, never the client's.
	switch {
	case decision.forwardBody != nil:
		// What was checked in place of what came (an archive kept on disk)
		out.Body, out.ContentLength = decision.forwardBody, decision.forwardLength
		out.TransferEncoding = nil
		out.Header.Del("Transfer-Encoding")
		out.Header.Set("Content-Type", "application/x-tar")

		return out
	case sendsArchive[req.Endpoint.Name]:
		// An archive put into one of its containers goes as it comes: YorvoGate doesn't read it.
		// A body that stops arriving (nothing for loadStall) ends the request, so a silent client
		// can't hold Docker's connection; a slow one is held by limits.requests.
		out.Header.Set("Content-Type", "application/x-tar")

		body := newStalled(r.Body, r.Body.Close, readDeadline(r.Context()))
		if h := heldOf(r.Context()); h != nil {
			h.add(body.stop)
		}

		out.Body = stalledBody{body, r.Body}
		out = out.WithContext(context.WithValue(out.Context(), stalledKey{}, body))

		return out
	}

	// Any other stream (an image.create) has no body, and goes without one.
	return withBody(out, checked)
}

// boundKey carries, in the context of a request that came on a scope's own socket, the scope's name.
type boundKey struct{}

// scope is the scope a request is for: the one whose socket it came on, or the one it names, with
// its token.
func (g *Gate) scope(r *http.Request) (*scope.Scope, error) {
	if g.listener.MutualTLS() {
		return g.certified(r)
	}

	if !g.listener.SocketBound() {
		claimed, sent := r.Header.Get(ScopeHeader), r.Header.Get(TokenHeader)
		s, err := g.scopes.Authenticate(claimed, sent)
		// A scope file that isn't valid is refused as a scope that isn't there, and in the same
		// work: why is logged after the answer.
		if errors.Is(err, scope.ErrUnknown) {
			return nil, authFailed(http.StatusUnauthorized, func() string { return g.scopes.WhyRejected(claimed, sent) }, claimed, "no such scope, or not its token")
		}

		if err != nil {
			return nil, err
		}

		// Its token proved, the connection's user must be one the scope lists, when it lists any
		if uid, known := peerOf(r.Context()); !s.PeerAllowed(uid, known) {
			if !known {
				return nil, authFailed(http.StatusForbidden, because("peer-not-allowed"), s.Name, "scope %s takes only connections from its peer_uids, and this connection's user isn't known", s.Name)
			}

			return nil, authFailed(http.StatusForbidden, because("peer-not-allowed"), s.Name, "this connection's user (UID %d) isn't one of scope %s's peer_uids", uid, s.Name)
		}

		return s, nil
	}

	name, ok := r.Context().Value(boundKey{}).(string)
	if !ok {
		return nil, refuse(http.StatusInternalServerError, CodeUndecided, nowhere, nothingAllowed, "the request didn't come on a scope's socket")
	}

	if named := r.Header.Get(ScopeHeader); named != "" && named != name {
		return nil, authFailed(http.StatusForbidden, because("names-another"), named, "this socket is scope %s's: a request on it can't name another", name)
	}

	s, err := g.scopes.Get(name)
	if err != nil {
		return nil, authFailed(http.StatusForbidden, because("scope-file-invalid"), name, "scope %s isn't valid now: its socket closes", name)
	}

	return s, nil
}

// tokenDigest is the digest of the token a request on a token listener sent ("" on any other).
func tokenDigest(l config.Listener, r *http.Request) string {
	if l.SocketBound() || l.MutualTLS() {
		return ""
	}

	sum := sha256.Sum256([]byte(r.Header.Get(TokenHeader)))

	return hex.EncodeToString(sum[:])
}

// certified is the scope a request's client certificate names, on an mTLS listener: the certificate
// is the only credential there, so a token isn't looked at, and a request that sends one is refused.
func (g *Gate) certified(r *http.Request) (*scope.Scope, error) {
	if r.Header.Get(TokenHeader) != "" {
		return nil, authFailed(http.StatusBadRequest, because("token-on-certificate-listener"), r.Header.Get(ScopeHeader), "this listener takes a client certificate, not a token: don't send %s", TokenHeader)
	}

	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, refuse(http.StatusInternalServerError, CodeUndecided, nowhere, nothingAllowed, "the request came without a client certificate")
	}

	name, err := certificateScope(r.TLS.PeerCertificates[0])
	if err != nil {
		return nil, authFailed(http.StatusUnauthorized, because("unknown-scope"), "", "the client certificate names no scope: %s", err)
	}

	if named := r.Header.Get(ScopeHeader); named != "" && named != name {
		return nil, authFailed(http.StatusForbidden, because("names-another"), named, "this client certificate is scope %s's: a request with it can't name another", name)
	}

	// Pinned, not expired, and from a CA still the listener's, on each request: a connection kept
	// alive outlives its handshake
	s, err := g.scopes.Get(name)
	c, verified := credentialOf(r.TLS)

	if err != nil || !verified || !g.tls.admits(c, s) {
		cause := func() string {
			switch {
			case err != nil:
				return g.scopes.Missing(name)
			case verified && s.Pinned(c.key):
				return "certificate-expired" // or its CA is no longer the listener's
			default:
				return "certificate-not-pinned"
			}
		}

		return nil, authFailed(http.StatusUnauthorized, cause, name, "no such scope, or not its certificate")
	}

	return s, nil
}

// maxCreateBody bounds what makes a container, a network or a volume, when body_limit is larger: its
// labels are in Docker's lists, up to six times as long, and an entry over maxEntry fails the list.
const maxCreateBody = 4 << 20

// creates are the endpoints maxCreateBody is for. No other body is in Docker's lists.
var creates = map[string]bool{"container.create": true, "network.create": true, "volume.create": true}

// readBody reads a body whole, up to the limit. A stream isn't read here: its endpoint's rule decides
// how (or whether) it's looked into.
func (g *Gate) readBody(r *http.Request, e *route.Endpoint) ([]byte, error) {
	if e.Stream {
		return nil, nil
	}

	// Streams, which are large or long by design, are returned above: each is read under a deadline of
	// its own (newStalled).
	if body, ok := r.Body.(*arriving); ok {
		body.within(bodyReadTimeout.get())
	}

	limit := g.config.BodyLimit
	if creates[e.Name] {
		limit = min(limit, maxCreateBody)
	}

	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, refuse(http.StatusRequestEntityTooLarge, CodeBodyTooLarge, at(inBody, ""), allowAtMost(limit, "bytes"), "the request's body is larger than %d bytes", limit)
		}

		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, refuse(http.StatusBadRequest, CodeBodyUnreadable, at(inBody, ""), nothingAllowed, "the request's body came too slowly: it wasn't all there after %v", bodyReadTimeout.get())
		}

		return nil, refuse(http.StatusBadRequest, CodeBodyUnreadable, at(inBody, ""), nothingAllowed, "the request's body couldn't be read: %v", err)
	}

	return body, nil
}

// upgradeOnly refuses a stream asked for without an HTTP upgrade: YorvoGate passes streams both ways
// only once Docker has switched protocols.
func upgradeOnly(r *http.Request, e *route.Endpoint) error {
	if e.Upgrade && !upgrading(r) {
		return refuse(http.StatusBadRequest, CodeUpgradeOnly, at(inHeader, "Upgrade"), allowRequired(upgradesTo(e.Name)), "%s is a stream: it's allowed only as an HTTP upgrade", e.Name)
	}

	return nil
}

// upgrading tells whether a request asks for an HTTP upgrade (Docker's hijacked streams).
func upgrading(r *http.Request) bool {
	if r.Header.Get("Upgrade") == "" {
		return false
	}

	for _, v := range r.Header.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}

	return false
}

// notForwarded warns, once for each name on this listener, of a header a scope sent that Docker
// doesn't get: a proxy that adds one to every request is said once, not on each.
func (g *Gate) notForwarded(names []string) {
	for _, name := range names {
		name = Shown(name, maxText)

		switch g.dropped.add(name) {
		case nameNew:
			g.log.Warn("a header scopes send isn't forwarded: Docker gets only the headers YorvoGate lists", "header", name)
		case nameLast:
			g.log.Warn("a header scopes send isn't forwarded: Docker gets only the headers YorvoGate lists. No other name is warned of on this listener: scopes sent too many", "header", name)
		}
	}
}

const (
	// maxHeadersNamed is how many of a request's headers that aren't forwarded its log line names.
	maxHeadersNamed = 20
	// maxHeadersWarned is how many names of such headers a listener remembers, each warned of once: a
	// client can invent any number.
	maxHeadersWarned = 100
)

// droppedNames are the names of headers a listener has warned of.
type droppedNames struct {
	mu   sync.Mutex
	seen map[string]bool
}

type nameSeen int

const (
	nameKnown nameSeen = iota
	nameNew
	// The last one there's room for
	nameLast
)

func (d *droppedNames) add(name string) nameSeen {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.seen[name] || len(d.seen) >= maxHeadersWarned {
		return nameKnown
	}

	if d.seen == nil {
		d.seen = map[string]bool{}
	}

	d.seen[name] = true

	if len(d.seen) == maxHeadersWarned {
		return nameLast
	}

	return nameNew
}

// withoutGateHeaders drops YorvoGate's own headers: Docker never sees a scope's token.
func withoutGateHeaders(r *http.Request) *http.Request {
	out := r.Clone(r.Context())
	for name := range out.Header {
		if strings.HasPrefix(http.CanonicalHeaderKey(name), "X-Yorvogate-") {
			out.Header.Del(name)
		}
	}

	return out
}

// notAForm refuses a scoped request whose body Docker would read as a form: its parameters would
// override the query YorvoGate checks (Go's Request.ParseForm, which Docker's handlers call). A
// Content-Type that doesn't parse is refused too, since Go reads the form even when only the
// type's parameters are malformed; so is a Content-Type given twice.
func notAForm(r *http.Request) error {
	types := r.Header.Values("Content-Type")
	if len(types) == 0 {
		return nil
	}

	if len(types) > 1 {
		return refuse(http.StatusBadRequest, CodeHeaderContentType, at(inHeader, "Content-Type"), nothingAllowed, "the request has more than one Content-Type")
	}

	media, _, err := mime.ParseMediaType(types[0])
	if err != nil {
		// The client's value isn't repeated: what a client sends in its headers isn't logged
		return refuse(http.StatusBadRequest, CodeHeaderContentType, at(inHeader, "Content-Type"), nothingAllowed, "the request's Content-Type isn't a valid media type")
	}

	if media == "application/x-www-form-urlencoded" || strings.HasPrefix(media, "multipart/") {
		return refuse(http.StatusUnsupportedMediaType, CodeFormBody, at(inHeader, "Content-Type"), nothingAllowed, "a form body (application/x-www-form-urlencoded or multipart/*) isn't allowed: Docker would read parameters from it that YorvoGate doesn't check")
	}

	return nil
}

// withBody sets the body that's forwarded, and its Content-Type: what was checked (a JSON value),
// never what came.
func withBody(r *http.Request, body []byte) *http.Request {
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.TransferEncoding = nil
	r.Header.Del("Transfer-Encoding")
	r.Header.Set("Content-Type", "application/json")

	if len(body) == 0 {
		r.Body = http.NoBody
		r.Header.Del("Content-Length")
		r.Header.Del("Content-Type")
	}

	return r
}

// answer answers an error of YorvoGate's own endpoints (not a refusal of a Docker request: those
// are answerRefusal's), as Docker answers errors.
func answer(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "yorvogate: " + reason})
}
