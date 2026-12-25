package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"runtime/metrics"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

// The admin listener answers an operator's monitoring, never Docker's API: /metrics (Prometheus's
// text format), /healthz (the process serves: for liveness, and restarts) and /readyz (scoped
// requests can be served now: for routing and alerts, never for restarts). Its answers hold no secret,
// and name no scope unless admin.scope_labels is on.

// Version is the build's (main sets it), for yorvogate_build_info.
var Version = "dev"

// pinger asks Docker's _ping at most once a second, for every readiness check at once: a storm of
// scrapes is never a storm of pings.
type pinger struct {
	mu   sync.Mutex
	at   time.Time
	err  error
	busy chan struct{}
}

func (p *pinger) check(ctx context.Context, d *Docker) error {
	p.mu.Lock()
	if time.Since(p.at) < time.Second {
		err := p.err
		p.mu.Unlock()

		return err
	}

	if busy := p.busy; busy != nil {
		p.mu.Unlock()
		<-busy

		p.mu.Lock()
		defer p.mu.Unlock()

		return p.err
	}

	busy := make(chan struct{})
	p.busy = busy
	p.mu.Unlock()

	// Not the caller's own time: its answer is everyone's for a second, and a caller that goes says
	// nothing of Docker
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()

	err := d.ping(ctx)

	p.mu.Lock()
	p.at, p.err, p.busy = time.Now(), err, nil
	p.mu.Unlock()
	close(busy)

	return err
}

// Readiness is /readyz's answer (schemas/yorvogate-readiness.v1.schema.json).
type Readiness struct {
	Ready  bool              `json:"ready"`
	Checks map[string]string `json:"checks"`
	// What's wrong while the rest is served: it doesn't make YorvoGate not ready, which would take every
	// scope out of service for one's fault
	Degraded map[string]string `json:"degraded,omitempty"`
	// The SHA-256 of the configuration in effect, so an orchestrator sees its edit took (or didn't)
	ConfigSHA256 string `json:"config_sha256,omitempty"`
	// The process is stopping: not ready, whatever the checks say
	Draining bool `json:"draining,omitempty"`
}

// Ready says whether scoped requests can be served now, and each check's state: from what Watch read
// last, and a _ping at most a second old.
func (d *Defaults) Ready(ctx context.Context, live *Live, registry *scope.Registry) Readiness {
	rt := live.Load()
	c := rt.Config
	r := Readiness{Ready: !live.Draining(), Checks: map[string]string{}, ConfigSHA256: rt.SHA256, Draining: live.Draining()}
	set := func(check, why string) {
		if why == "" {
			r.Checks[check] = "ok"

			return
		}

		r.Checks[check], r.Ready = why, false
	}

	if err := d.ping.check(ctx, d.docker); err != nil {
		set("docker", "Docker doesn't answer: "+err.Error())
	} else {
		set("docker", "")
	}

	state, _ := d.judged(c)

	switch {
	case !needsSpool(c):
		// No scoped listener: Docker's defaults decide nothing
		set("defaults", "")
		set("api_versions", "")
	case state == nil:
		set("defaults", "Docker's defaults haven't been read yet (or Docker was down)")
		set("api_versions", "not known yet")
	default:
		why := ""
		if len(state.unsafe) > 0 {
			why = "they would widen what scopes may do: " + join(state.unsafe)
		}

		set("defaults", why)
		set("api_versions", state.apiMismatch)
	}

	scopes := ""
	for _, l := range c.Listeners {
		if l.Mode != config.Scoped {
			continue
		}

		if _, err := os.ReadDir(l.Scopes); err != nil {
			scopes = "listener " + l.Name + ": its scopes folder can't be read: " + err.Error()

			break
		}
	}

	set("scopes", scopes)

	spool := ""
	if needsSpool(c) {
		if err := syscall.Access(c.Spool.Dir, 2 /* W_OK */); err != nil {
			spool = c.Spool.Dir + " can't be written: " + err.Error()
		}
	}

	set("spool", spool)
	set("listeners", live.unopenedWhy())

	r.Degraded = live.degraded(c.Admin != nil && c.Admin.ScopeLabels)

	return r
}

// degradation is what doesn't work while the rest does, as the last scan found it.
type degradation struct {
	// Why the state file couldn't be read or written
	state error
	// The scopes whose sockets couldn't be opened, by listener
	sockets map[string][]string
}

// Scanned takes what a scan of the scope files left not working: readiness and the metrics tell it.
func (l *Live) Scanned(state error, sockets map[string][]string) {
	l.scanned.Store(&degradation{state, sockets})
}

func (l *Live) lastScan() degradation {
	if d := l.scanned.Load(); d != nil {
		return *d
	}

	return degradation{}
}

// degraded is readiness's word on it: no scope's name and no path, unless scopes may be named.
func (l *Live) degraded(names bool) map[string]string {
	d, out := l.lastScan(), map[string]string{}

	var failed []string

	for _, listener := range slices.Sorted(maps.Keys(d.sockets)) {
		scopes := d.sockets[listener]
		if len(scopes) == 0 {
			continue
		}

		why := fmt.Sprintf("listener %s: %d scopes' sockets couldn't be opened", listener, len(scopes))
		if names {
			why += " (" + strings.Join(scopes, ", ") + ")"
		}

		failed = append(failed, why)
	}

	if len(failed) > 0 {
		out["scope_sockets"] = strings.Join(failed, "; ") + ": the log says why"
	}

	if d.state != nil {
		out["state_file"] = "it can't be read or written: the claims scopes hold last only until YorvoGate stops (the log says why)"
	}

	if len(out) == 0 {
		return nil
	}

	return out
}

func join(list []string) string {
	out := ""
	for i, s := range list {
		if i > 0 {
			out += "; "
		}

		out += s
	}

	return out
}

// ping asks Docker's _ping.
func (d *Docker) ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/_ping", nil)
	if err != nil {
		return err
	}

	req.Header.Set("User-Agent", "yorvogate")

	res, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return &pingError{res.Status}
	}

	return nil
}

type pingError struct{ status string }

func (e *pingError) Error() string { return "_ping answered " + e.status }

// NewAdminServer serves the admin listener. Its requests are small, and its connections are few
// (MaxConnections): each has a bound, so clients that send nothing, or read nothing, don't lock the
// others out for long.
func NewAdminServer(h http.Handler, log *slog.Logger) *http.Server {
	s := NewServer(h, log)
	s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout = 5*time.Second, 5*time.Second, 20*time.Second, 5*time.Second

	return s
}

// Admin is the admin listener's handler.
func Admin(live *Live, m *Metrics, d *Defaults, registry *scope.Registry, spool *Spool, approvals *Approvals) http.Handler {
	m.gauges = append(m.gauges, processGauges(live, d, registry, spool)...)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_ = m.Write(w)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ready := d.Ready(r.Context(), live, registry)

		w.Header().Set("Content-Type", "application/json")
		if !ready.Ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}

		_ = json.NewEncoder(w).Encode(ready)
	})

	// Asks for a person's approval: only on a unix socket (approvals nil otherwise)
	if approvals != nil {
		approvalRoutes(mux, approvals, live)
	}

	return mux
}

// processGauges are the gauges read from the process's state when the metrics are written.
func processGauges(live *Live, d *Defaults, registry *scope.Registry, spool *Spool) []gauge {
	bit := func(b bool) float64 {
		if b {
			return 1
		}

		return 0
	}

	gauges := []gauge{
		{"yorvogate_build_info", "YorvoGate's version and the API versions it serves.", func() []sample {
			lowest, highest := live.Load().Config.Versions()

			return []sample{{labelsOf("version", Version, "api_min", lowest.String(), "api_max", highest.String()), 1}}
		}},
		{"yorvogate_config_info", "The configuration in effect, by its file's SHA-256.", func() []sample {
			return []sample{{labelsOf("sha256", live.Load().SHA256), 1}}
		}},
		{"yorvogate_docker_up", "Whether YorvoGate's last read of Docker reached it.", func() []sample {
			s := d.state.Load()

			return []sample{{"", bit(s != nil && s.reached && !d.down.Load())}}
		}},
		{"yorvogate_docker_defaults_safe", "Whether Docker's defaults are read and safe (scoped requests are refused otherwise).", func() []sample {
			s, _ := d.judged(live.Load().Config)

			return []sample{{"", bit(s != nil && len(s.unsafe) == 0)}}
		}},
		{"yorvogate_state_file_ok", "Whether the state file could be read and written at the last scan (1 without one).", func() []sample {
			return []sample{{"", bit(live.lastScan().state == nil)}}
		}},
		{"yorvogate_scope_sockets_failed", "Valid scopes whose socket couldn't be opened at the last scan, on each listener with scope_sockets.", func() []sample {
			var out []sample

			failed := live.lastScan().sockets
			for _, l := range live.Load().Config.Listeners {
				if l.SocketBound() {
					out = append(out, sample{labelsOf("listener", l.Name), float64(len(failed[l.Name]))})
				}
			}

			return out
		}},
		{"yorvogate_spool_bytes", "Bytes the image spool holds for loads in flight, and its limit.", func() []sample {
			if spool == nil {
				return nil
			}

			used, _ := spool.Used()
			limit := live.Load().Config.Spool.Limit

			return []sample{{labelsOf("of", "used"), float64(used)}, {labelsOf("of", "limit"), float64(limit)}}
		}},
		{"yorvogate_spool_loads", "Image loads being checked or forwarded, and how many may be at once.", func() []sample {
			if spool == nil {
				return nil
			}

			_, used := spool.Used()
			limit := live.Load().Config.Spool.Loads

			return []sample{{labelsOf("of", "used"), float64(used)}, {labelsOf("of", "limit"), float64(limit)}}
		}},
		{"yorvogate_scopes", "Scopes by state, on each scoped listener.", func() []sample {
			var out []sample

			for _, l := range live.Load().Config.Listeners {
				if l.Mode != config.Scoped {
					continue
				}

				counts := map[string]int{"loaded": 0, "refused": 0, "reserved": 0}
				valid, invalid, _ := registry.Store(l.Name).Scopes()
				counts["loaded"] = len(valid)

				for name := range invalid {
					if st, _, ok := registry.Status(l.Name, name); ok && (st.State == "refused" || st.State == "reserved") {
						counts[st.State]++
					}
				}

				for _, state := range []string{"loaded", "refused", "reserved"} {
					out = append(out, sample{labelsOf("listener", l.Name, "state", state), float64(counts[state])})
				}
			}

			return out
		}},
	}

	return append(gauges, runtimeGauges()...)
}

// runtimeGauges are Go's own, under the names Prometheus's Go client gives them, read from
// runtime/metrics (which, unlike runtime.ReadMemStats, doesn't stop the world): what GOMEMLIMIT is
// set against, and what a benchmark reads the heap from.
func runtimeGauges() []gauge {
	read := func(name string) func() []sample {
		return func() []sample {
			s := []metrics.Sample{{Name: name}}
			metrics.Read(s)

			if s[0].Value.Kind() != metrics.KindUint64 {
				return nil
			}

			return []sample{{"", float64(s[0].Value.Uint64())}}
		}
	}

	return []gauge{
		{"go_goroutines", "Goroutines that exist.", read("/sched/goroutines:goroutines")},
		{"go_memstats_heap_alloc_bytes", "Bytes of the heap's live and not yet collected objects.", read("/memory/classes/heap/objects:bytes")},
		{"go_memstats_sys_bytes", "Bytes of memory the Go runtime has from the operating system.", read("/memory/classes/total:bytes")},
		{"go_gc_heap_goal_bytes", "The heap size the next collection aims for.", read("/gc/heap/goal:bytes")},
		{"go_gc_gomemlimit_bytes", "The Go runtime's memory limit (GOMEMLIMIT; the largest int64 when unset).", read("/gc/gomemlimit:bytes")},
	}
}
