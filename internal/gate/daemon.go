package gate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/route"
)

// What a scope's container leaves unset, Docker fills from its own configuration. YorvoGate writes the
// safe value into what it forwards where Docker lets it (a private cgroup namespace, Docker's built-in
// seccomp profile, the default runtime it checked), and reads Docker's defaults for the rest: while
// they would widen what a scope may do (no seccomp in the kernel or an unconfined profile, no
// AppArmor or SELinux, a default runtime not allowed), or haven't been read, scoped listeners refuse
// every request.

// How often Docker's defaults are read, and how soon again when they couldn't be
const (
	defaultsEvery = 60 * time.Second
	defaultsRetry = 10 * time.Second
)

// downRetry is how soon again while Docker is down (a variable, for tests).
var downRetry = time.Second

// Defaults is what YorvoGate last read of Docker's defaults, shared by every scoped listener.
//
// What Docker said is judged against a configuration (its scoped listeners' runtimes,
// daemon.without_lsm, the API versions it serves): a request's own, so a reload judges the last read
// again, without asking Docker.
type Defaults struct {
	docker *Docker
	// The configuration in effect, for Watch's reads and their logs
	config atomic.Pointer[config.Config]
	state  atomic.Pointer[daemonState]
	// The last read judged against another configuration than its own, kept for the next request
	rejudged atomic.Pointer[daemonState]
	// Bumped when Docker is found down: a read begun before isn't kept (it may be the Docker before
	// a restart)
	generation atomic.Uint64
	down       atomic.Bool
	nudge      chan struct{}
	ping       pinger
}

// daemonState is one read of Docker's defaults.
type daemonState struct {
	// Why Docker's defaults would widen what scopes may do; none when they're safe
	unsafe []string
	// What's worth knowing but changes nothing YorvoGate checked
	notes []string
	// Docker's default runtime, as this read found it
	runtime string
	// Docker's default log driver: a container's log options are its own when it names none
	logDriver string
	// Docker's API versions ("" where Docker didn't say), and why they don't overlap the gate's
	// ("" when they do)
	apiMin, apiMax string
	apiMismatch    string
	// Whether this read reached Docker at all
	reached bool
	// What Docker said, and the configuration it was judged against
	info   dockerInfo
	config *config.Config
	// The read this one judges again (nil: it's a read)
	of *daemonState
}

// NewDefaults reads Docker's defaults for a configuration's scoped listeners: a default runtime is
// allowed when it's runc or each scoped listener lists it.
func NewDefaults(c *config.Config) *Defaults {
	d := &Defaults{docker: NewDocker(c.UpstreamSocket()), nudge: make(chan struct{}, 1)}
	d.config.Store(c)

	return d
}

// Reconfigure takes a reloaded configuration: Watch reads and logs by it from now on (at once).
func (d *Defaults) Reconfigure(c *config.Config) {
	d.config.Store(c)

	select {
	case d.nudge <- struct{}{}:
	default:
	}
}

// runtimeAllowed tells whether Docker's default runtime may be a configuration's: runc, or one each
// scoped listener lists.
func runtimeAllowed(c *config.Config) func(string) bool {
	var lists [][]string

	for _, l := range c.Listeners {
		if l.Mode == config.Scoped {
			lists = append(lists, l.Containers.Runtimes)
		}
	}

	return func(r string) bool {
		return r == "runc" || !slices.ContainsFunc(lists, func(l []string) bool { return !slices.Contains(l, r) })
	}
}

// judgedBy judges what Docker said against a configuration.
func judgedBy(info dockerInfo, apiMin, apiMax string, c *config.Config) *daemonState {
	state := judge(info, runtimeAllowed(c), c.Daemon.WithoutLSM)
	state.reached, state.info, state.config = true, info, c
	state.apiMin, state.apiMax = apiMin, apiMax

	lowest, highest := c.Versions()
	if apiMax != "" && (older(apiMax, lowest.String()) || older(highest.String(), apiMin)) {
		state.apiMismatch = fmt.Sprintf("Docker serves API %s, YorvoGate %s to %s: no version is both's", span(apiMin, apiMax), lowest, highest)
	}

	return state
}

// judged is the last read, judged against c (a request's configuration), and whether there's one.
func (d *Defaults) judged(c *config.Config) (*daemonState, bool) {
	state := d.state.Load()
	if state == nil || !state.reached || state.config == c {
		return state, state != nil
	}

	if again := d.rejudged.Load(); again != nil && again.of == state && again.config == c {
		return again, true
	}

	again := judgedBy(state.info, state.apiMin, state.apiMax, c)
	again.of = state
	d.rejudged.Store(again)

	return again, true
}

// dockerInfo is what YorvoGate reads of Docker's /info.
type dockerInfo struct {
	SecurityOptions []string
	DefaultRuntime  string
	LoggingDriver   string
}

// Read reads Docker's defaults once. A read that fails is unsafe: what Docker would do isn't known.
// A read that began before Docker was found down isn't kept.
func (d *Defaults) Read(ctx context.Context) *daemonState {
	generation := d.generation.Load()

	var info dockerInfo

	found, err := d.docker.fetch(ctx, config.Lowest.String(), "/info", &info)
	if err == nil && !found {
		err = errors.New("no /info from Docker")
	}

	c := d.config.Load()

	state := &daemonState{config: c}
	if err != nil {
		state.unsafe = []string{fmt.Sprintf("they couldn't be read (%v)", err)}
	} else {
		apiMin, apiMax := d.versions(ctx)
		state = judgedBy(info, apiMin, apiMax, c)
	}

	if d.generation.Load() == generation {
		d.state.Store(state)

		if state.reached {
			d.down.Store(false)
		}
	}

	return state
}

// versions reads Docker's API versions, to tell whether they overlap the gate's: none when they
// can't be read, and no minimum when Docker gives none (never its maximum in its place: that would
// refuse every older version Docker serves).
func (d *Defaults) versions(ctx context.Context) (apiMin, apiMax string) {
	var v struct {
		APIVersion    string `json:"ApiVersion"`
		MinAPIVersion string
	}

	if found, err := d.docker.fetch(ctx, config.Lowest.String(), "/version", &v); err != nil || !found || v.APIVersion == "" {
		return "", ""
	}

	return v.MinAPIVersion, v.APIVersion
}

// span says a range of Docker's API versions, its minimum unknown or not.
func span(apiMin, apiMax string) string {
	if apiMin == "" {
		return "up to " + apiMax
	}

	return apiMin + " to " + apiMax
}

// serves refuses a request for an API version that Docker, by this read, doesn't serve: newer than
// its newest, or older than its oldest. An unversioned request (_ping) and a bound Docker didn't give
// pass, and Docker answers them. The refusal names the versions both serve, which /version already
// tells every scope.
func (s *daemonState) serves(v *route.Version) error {
	if v == nil {
		return nil
	}

	newest, errMax := route.ParseVersion(s.apiMax)
	// An oldest Docker didn't give is the zero version, older than any: no bound
	oldest, errMin := route.ParseVersion(s.apiMin)

	if (errMax != nil || !newest.Less(*v)) && !v.Less(oldest) {
		return nil
	}

	lowest, highest := s.config.Versions()
	if s.apiMismatch != "" {
		return refuse(http.StatusBadRequest, CodeVersionNotServed, at(inPath, ""), nothingAllowed, "API version %s isn't served by Docker on this host (it serves %s, none of them one YorvoGate serves)", v, span(s.apiMin, s.apiMax))
	}

	both := lowest.String()
	if errMin == nil {
		both = clampMin(s.apiMin, lowest)
	}

	return refuse(http.StatusBadRequest, CodeVersionNotServed, at(inPath, ""), nothingAllowed, "API version %s isn't served by Docker on this host (it serves %s to %s)", v, both, clamp(s.apiMax, highest))
}

// older tells whether API version a is older than b ("1.44" < "1.56").
func older(a, b string) bool {
	am, an, _ := strings.Cut(a, ".")
	bm, bn, _ := strings.Cut(b, ".")
	ai, _ := strconv.Atoi(am)
	bi, _ := strconv.Atoi(bm)

	if ai != bi {
		return ai < bi
	}

	aj, _ := strconv.Atoi(an)
	bj, _ := strconv.Atoi(bn)

	return aj < bj
}

// Suspect is told of a request Docker didn't answer (err: why), and marks Docker down only on
// evidence that it's Docker, not the request: a dial it refused (or no socket: it's restarting), or
// a _ping that fails too (asked at most once a second). Docker hanging up on one request (a scope's malformed one, say) leaves
// its _ping answering, so no scope can make every other's requests wait.
func (d *Defaults) Suspect(err error) {
	if d == nil || err == nil {
		return
	}

	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
		d.MarkDown()

		return
	}

	// The readiness pinger's: one _ping a second at most, however many requests fail (a scope
	// provoking hang-ups costs no more)
	if d.ping.check(context.Background(), d.docker) != nil {
		d.MarkDown()
	}
}

// MarkDown is told when Docker didn't answer: until its defaults are read again (Watch, about every
// second while it's down), scoped requests are refused, so none meets the defaults of the Docker
// before a restart.
func (d *Defaults) MarkDown() {
	if d == nil {
		return
	}

	d.generation.Add(1)
	d.down.Store(true)
	d.state.Store(nil)

	select {
	case d.nudge <- struct{}{}:
	default:
	}
}

// Check reads Docker's defaults once, for `check --docker`: what would widen what scopes may do, and
// what's only noted.
func (d *Defaults) Check(ctx context.Context) (unsafe, notes []string) {
	state := d.Read(ctx)

	return state.unsafe, state.notes
}

// Watch reads Docker's defaults until the context ends, logging each change of what's unsafe and of
// whether Docker's API versions overlap the gate's. While Docker is down (or its defaults unread),
// it reads about every second.
func (d *Defaults) Watch(ctx context.Context, log *slog.Logger) {
	last, lastAPI := "\x00", ""

	for ctx.Err() == nil {
		state := d.Read(ctx)
		wait := defaultsEvery

		if now := strings.Join(state.unsafe, "; "); now != last {
			if now == "" {
				log.Info("Docker's defaults are safe", "notes", state.notes)
			} else {
				log.Error("Docker's defaults would widen what scopes may do: scoped listeners refuse every request", "reasons", state.unsafe)
			}

			last = now
		}

		if state.reached && state.apiMismatch != lastAPI {
			if state.apiMismatch != "" {
				log.Warn("Docker's API versions don't overlap YorvoGate's: every request is refused", "reason", state.apiMismatch)
			} else if lastAPI != "" {
				log.Info("Docker's API versions overlap YorvoGate's again")
			}

			lastAPI = state.apiMismatch
		}

		switch {
		case !state.reached || d.down.Load():
			wait = downRetry
		case len(state.unsafe) > 0:
			wait = defaultsRetry
		}

		select {
		case <-ctx.Done():
		case <-d.nudge:
		case <-time.After(wait):
		}
	}
}

// current is the last read of Docker's defaults, judged against a request's configuration, or why a
// scope's requests are refused now: they're unsafe, or haven't been read.
func (d *Defaults) current(c *config.Config) (*daemonState, error) {
	state, _ := d.judged(c)
	if state == nil && d.down.Load() {
		return nil, refuse(http.StatusServiceUnavailable, CodeDefaultsUnread, nowhere, nothingAllowed, "Docker didn't answer: scoped requests wait until its defaults are read again")
	}

	if state == nil {
		return nil, refuse(http.StatusServiceUnavailable, CodeDefaultsUnread, nowhere, nothingAllowed, "Docker's defaults haven't been read yet: scoped requests wait for them")
	}

	if len(state.unsafe) > 0 {
		return nil, refuse(http.StatusServiceUnavailable, CodeDefaultsUnsafe, nowhere, nothingAllowed, "Docker's defaults would widen what scopes may do: %s", strings.Join(state.unsafe, "; "))
	}

	return state, nil
}

// securityOption reads one of /info's SecurityOptions ("name=seccomp,profile=builtin").
func securityOption(o string) map[string]string {
	fields := map[string]string{}

	for _, kv := range strings.Split(o, ",") {
		k, v, _ := strings.Cut(kv, "=")
		fields[k] = v
	}

	return fields
}

// judge tells, of Docker's defaults, what would widen what scopes may do, and what's only noted.
// (moby 29.9.2, daemon/info.go:198-229, writes SecurityOptions.)
func judge(info dockerInfo, runtimeAllowed func(string) bool, noLSM bool) *daemonState {
	state := &daemonState{runtime: info.DefaultRuntime, logDriver: info.LoggingDriver}
	options := map[string]map[string]string{}

	for _, o := range info.SecurityOptions {
		fields := securityOption(o)
		options[fields["name"]] = fields
	}

	switch seccomp, ok := options["seccomp"]; {
	case !ok:
		state.unsafe = append(state.unsafe, "the kernel has no seccomp (Docker's info lists none), so no container has a seccomp profile")
	case seccomp["profile"] == "unconfined":
		// A profile is read at each start (seccomp_linux.go:50-53): a container created without
		// "seccomp=builtin" (before YorvoGate wrote it) would start unconfined.
		state.unsafe = append(state.unsafe, "Docker's own seccomp profile is unconfined, which a container created without seccomp=builtin gets each time it starts")
	case seccomp["profile"] != "builtin":
		state.notes = append(state.notes, fmt.Sprintf("Docker's own seccomp profile is %s: scopes' containers get Docker's built-in one, which YorvoGate asks for", seccomp["profile"]))
	}

	_, apparmor := options["apparmor"]
	_, selinux := options["selinux"]

	switch {
	case !apparmor && !selinux && noLSM:
		state.notes = append(state.notes, "Docker has neither AppArmor nor SELinux, as daemon.without_lsm accepts")
	case !apparmor && !selinux:
		state.unsafe = append(state.unsafe, "Docker has neither AppArmor nor SELinux (set daemon.without_lsm: true to accept that)")
	case apparmor && options["apparmor"]["profile"] != "default" && options["apparmor"]["profile"] != "":
		state.notes = append(state.notes, fmt.Sprintf("Docker's AppArmor profile is %s", options["apparmor"]["profile"]))
	}

	if info.DefaultRuntime == "" {
		state.unsafe = append(state.unsafe, "Docker's info names no default runtime")
	} else if !runtimeAllowed(info.DefaultRuntime) {
		state.unsafe = append(state.unsafe, fmt.Sprintf("Docker's default runtime %s isn't runc, nor one every scoped listener allows", info.DefaultRuntime))
	}

	for name, note := range map[string]string{
		"userns":            "Docker remaps user namespaces (userns-remap): volumes' files are owned by the remapped users",
		"rootless":          "Docker is rootless",
		"no-new-privileges": "Docker runs every container with no-new-privileges",
	} {
		if _, ok := options[name]; ok {
			state.notes = append(state.notes, note)
		}
	}

	if _, ok := options["cgroupns"]; !ok {
		state.notes = append(state.notes, "Docker's default cgroup namespace is the host's: scopes' containers get a private one, which YorvoGate asks for")
	}

	slices.Sort(state.notes)

	return state
}
