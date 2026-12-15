package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
)

// fakeObject's kinds a removal's Docker keeps.
type kept struct {
	Kind, ID, Name string
	Labels         map[string]string
	// A container's networks and volumes; whether a volume is anonymous (removed with its container's
	// v=1)
	Networks, Volumes []string
	Anonymous         bool
}

// removalDocker is a Docker that keeps containers, networks and volumes, and removes them as Docker
// does: a network a container is on, or a volume it mounts, can't be removed.
type removalDocker struct {
	mu      sync.Mutex
	socket  string
	objects []kept
	// Every change asked of it, as "<method> <path>"
	changes []string
	// While set, a list fails; one ignores its filters
	down, unfiltered bool
	// Told of each removal, after it
	removed func(kind, id string)
	// An object's labels when it's inspected, if they aren't those it was listed with
	relabel func(kept) map[string]string
	// An object whose inspection fails, while it's set
	unread string
}

func startRemovalDocker(t *testing.T, objects ...kept) *removalDocker {
	t.Helper()
	d := &removalDocker{socket: filepath.Join(t.TempDir(), "docker.sock"), objects: objects}

	listener, err := net.Listen("unix", d.socket)
	if err != nil {
		t.Fatal(err)
	}

	server := &http.Server{Handler: http.HandlerFunc(d.serve)}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	return d
}

func (d *removalDocker) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()

	path := r.URL.Path[strings.Index(r.URL.Path[1:], "/")+1:]

	if r.Method != http.MethodGet {
		d.changes = append(d.changes, r.Method+" "+path)
	}

	switch {
	case path == "/version":
		_, _ = w.Write([]byte(`{"ApiVersion": "1.56", "MinAPIVersion": "1.24", "Arch": "amd64"}`))
	case path == "/info":
		_ = json.NewEncoder(w).Encode(ubuntuInfo())
	case r.Method == http.MethodGet && (path == "/containers/json" || path == "/networks" || path == "/volumes"):
		if d.down {
			w.WriteHeader(http.StatusInternalServerError)

			return
		}

		d.list(w, r, map[string]string{"/containers/json": "container", "/networks": "network", "/volumes": "volume"}[path])
	case r.Method == http.MethodGet && strings.Count(strings.TrimSuffix(path, "/json"), "/") == 2:
		d.inspect(w, path)
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/stop"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete:
		parts := strings.Split(path, "/")
		kind := map[string]string{"containers": "container", "networks": "network", "volumes": "volume"}[parts[1]]
		w.WriteHeader(d.delete(kind, parts[2], r.URL.Query().Get("v") == "1"))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (d *removalDocker) inspect(w http.ResponseWriter, path string) {
	parts := strings.Split(path, "/")
	kind := strings.TrimSuffix(parts[1], "s")

	i := slices.IndexFunc(d.objects, func(o kept) bool { return o.Kind == kind && o.ID == parts[2] })
	if i < 0 {
		w.WriteHeader(http.StatusNotFound)

		return
	}

	o := d.objects[i]
	if o.Name == d.unread {
		w.WriteHeader(http.StatusInternalServerError)

		return
	}

	if d.relabel != nil {
		o.Labels = d.relabel(o)
	}

	if kind == "container" {
		_ = json.NewEncoder(w).Encode(map[string]any{"Id": o.ID, "Name": "/" + o.Name, "Config": map[string]any{"Labels": o.Labels}})

		return
	}

	_ = json.NewEncoder(w).Encode(map[string]any{"Id": o.ID, "Name": o.Name, "Labels": o.Labels})
}

func (d *removalDocker) list(w http.ResponseWriter, r *http.Request, kind string) {
	var filters map[string][]string
	_ = json.Unmarshal([]byte(r.URL.Query().Get("filters")), &filters)

	var found []map[string]any

	for _, o := range d.objects {
		if o.Kind != kind || (kind == "container" && r.URL.Query().Get("all") != "1") {
			continue
		}

		matches := true

		for _, l := range filters["label"] {
			if d.unfiltered {
				break
			}

			key, value, _ := strings.Cut(l, "=")
			if o.Labels[key] != value {
				matches = false
			}
		}

		if !matches {
			continue
		}

		switch kind {
		case "container":
			found = append(found, map[string]any{"Id": o.ID, "Names": []string{"/" + o.Name}, "Labels": o.Labels})
		case "network":
			found = append(found, map[string]any{"Id": o.ID, "Name": o.Name, "Labels": o.Labels})
		default:
			found = append(found, map[string]any{"Name": o.Name, "Labels": o.Labels})
		}
	}

	if kind == "volume" {
		_ = json.NewEncoder(w).Encode(map[string]any{"Volumes": found})

		return
	}

	_ = json.NewEncoder(w).Encode(found)
}

func (d *removalDocker) delete(kind, id string, anonymous bool) int {
	i := slices.IndexFunc(d.objects, func(o kept) bool { return o.Kind == kind && o.ID == id })
	if i < 0 {
		return http.StatusNotFound
	}

	o := d.objects[i]

	for _, c := range d.objects {
		if c.Kind == "container" && (kind == "network" && slices.Contains(c.Networks, o.Name) || kind == "volume" && slices.Contains(c.Volumes, o.Name)) {
			return http.StatusConflict
		}
	}

	d.objects = slices.Delete(d.objects, i, i+1)

	if d.removed != nil {
		d.removed(kind, id)
	}

	if kind == "container" && anonymous {
		d.objects = slices.DeleteFunc(d.objects, func(v kept) bool { return v.Kind == "volume" && v.Anonymous && slices.Contains(o.Volumes, v.Name) })
	}

	return http.StatusNoContent
}

// left are the names of what's left of a kind.
func (d *removalDocker) left(kind string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()

	var names []string

	for _, o := range d.objects {
		if o.Kind == kind {
			names = append(names, o.Name)
		}
	}

	slices.Sort(names)

	return names
}

func (d *removalDocker) gone(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.objects = slices.DeleteFunc(d.objects, func(o kept) bool { return o.Name == name })
}

const (
	agentLabel = "org.yorvolabs.agent"
	otherLabel = "com.example.tenant"
)

// agentScope is scope name's file: its owner label (agentLabel=name, or another key), its prefix
// name-, expiring at a time, asking for on_expiry.
func agentScope(name, key string, expires time.Time, onExpiry string, more string) string {
	file := `{"version": 1, "owner": {"label": "` + key + `", "value": "` + name + `"}, "prefixes": ["` + name + `-"]` + more
	if !expires.IsZero() {
		file += `, "expires": "` + expires.UTC().Format(time.RFC3339) + `", "on_expiry": "` + onExpiry + `"`
	}

	return file + "}"
}

// removalGate serves a scope-sockets listener that allows expiry removal (or not), in front of a
// removal's Docker, with a state file: its gate, its scopes folder and its log.
func removalGate(t *testing.T, d *removalDocker, allowed bool, scopes map[string]string) (*Gate, string, *logChecker) {
	t.Helper()

	// Passes 50 ms apart at first, not a second. Before the gate: its removals end before this is undone
	retry := removalRetry
	removalRetry = 50 * time.Millisecond

	t.Cleanup(func() { removalRetry = retry })

	dir, stateDir := t.TempDir(), t.TempDir()

	for name, content := range scopes {
		writeScope(t, dir, name, content)
	}

	sockets, err := os.MkdirTemp("", "yg")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(sockets) })

	c, err := config.Parse([]byte("version: 1\nupstream: unix://" + d.socket + "\nstate_file: " + filepath.Join(stateDir, "state.json") + "\nlisteners:\n" +
		"  - {name: agents, scope_sockets: " + sockets + ", mode: scoped, scopes: " + dir + ", expiry_removal: " + map[bool]string{true: "true", false: "false"}[allowed] + "}\n" +
		"  - {name: server, address: 'tcp://127.0.0.1:2375', mode: trusted, allow: {system: read}}\n"))
	if err != nil {
		t.Fatal(err)
	}

	log, lines := checkedLog(t)
	registry, upstream := Registry(c), NewUpstream(c, log)
	g := New(c, c.Listeners[0], upstream, registry, readDefaults(c), NewSpool(c), log)
	trusted := New(c, c.Listeners[1], upstream, registry, readDefaults(c), NewSpool(c), log)
	server := httptest.NewServer(trusted)
	t.Cleanup(server.Close)
	servers[g] = server

	live := NewLive(c, "")
	g.Follow(live)
	trusted.Follow(live)

	ctx, cancel := context.WithCancel(context.Background())
	removals := NewRemovals(ctx)
	g.UseRemovals(removals)
	trusted.UseRemovals(removals)
	t.Cleanup(func() { cancel(); removals.Wait() })

	scan(t, g)

	return g, dir, lines
}

// scan reloads the scope files and starts the removals due, as serve's scan does.
func scan(t *testing.T, g *Gate) {
	t.Helper()

	if err := g.registry.Reload(); err != nil {
		t.Fatal(err)
	}

	g.StartRemovals()
	g.registry.Publish()
}

// servers are each removal gate's trusted listener, which answers the scope status.
var servers = map[*Gate]*httptest.Server{}

// waitPhase waits for a scope's removal to reach a phase (5 s at most), and gives what's left.
func waitPhase(t *testing.T, g *Gate, name, want string) int {
	t.Helper()

	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if phase, left, _, ok := g.removals.Progress(name); ok && phase == want {
			return left
		}
	}

	phase, _, _, _ := g.removals.Progress(name)
	t.Fatalf("%s's removal is %q, not %q", name, phase, want)

	return 0
}

// ag17's world: what's its own, and what only looks like it.
func ag17World() []kept {
	own := map[string]string{agentLabel: "ag17"}

	return []kept{
		{Kind: "container", ID: "c-web", Name: "ag17-web", Labels: own, Networks: []string{"ag17-net"}, Volumes: []string{"ag17-data", "anon-1"}},
		{Kind: "container", ID: "c-recreated", Name: "0123456789ab_ag17-web", Labels: own},
		{Kind: "network", ID: "n-net", Name: "ag17-net", Labels: own},
		{Kind: "volume", ID: "ag17-data", Name: "ag17-data", Labels: own},
		{Kind: "volume", ID: "anon-1", Name: "anon-1", Anonymous: true},
		// A look-alike name, its own label value
		{Kind: "container", ID: "c-lookalike", Name: "ag171-web", Labels: map[string]string{agentLabel: "ag171"}},
		// ag17's name, ag171's label
		{Kind: "container", ID: "c-x", Name: "ag17-x", Labels: map[string]string{agentLabel: "ag171"}},
		// Two scopes' labels: nobody's to remove
		{Kind: "container", ID: "c-both", Name: "ag17-both", Labels: map[string]string{agentLabel: "ag17", otherLabel: "ag18"}},
		// ag17's builder, with its label
		{Kind: "container", ID: "c-builder", Name: "bk-ag17", Labels: own},
		// The orchestrator's, with ag17's label and another name
		{Kind: "container", ID: "c-db", Name: "orchestrator-db", Labels: own},
		{Kind: "volume", ID: "orchestrator-cache", Name: "orchestrator-cache", Labels: own},
		// Its name, and an owner no scope has, or none
		{Kind: "container", ID: "c-ghost", Name: "ag17-ghost", Labels: map[string]string{agentLabel: "ghost"}},
		{Kind: "container", ID: "c-none", Name: "ag17-none"},
	}
}

func ag17Scopes(expires time.Time) map[string]string {
	return map[string]string{
		"ag17":  agentScope("ag17", agentLabel, expires, "remove", `, "builders": ["bk-ag17"]`),
		"ag171": agentScope("ag171", agentLabel, time.Time{}, "", ""),
		"ag18":  agentScope("ag18", otherLabel, time.Time{}, "", ""),
	}
}

// At its expiry, a scope that asks for it has exactly its own objects removed: containers (with
// their anonymous volumes), then networks, then volumes. Nothing that only looks like its own, nor
// what another scope's label also marks, nor its builder, nor what's its by label alone.
func TestARemovalRemovesExactlyTheScopes(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	g, _, lines := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Minute)))

	waitPhase(t, g, "ag17", "removed")

	if got := d.left("container"); !slices.Equal(got, []string{"ag17-both", "ag17-ghost", "ag17-none", "ag17-x", "ag171-web", "bk-ag17", "orchestrator-db"}) {
		t.Errorf("containers left: %v", got)
	}

	if got := d.left("network"); len(got) != 0 {
		t.Errorf("networks left: %v", got)
	}

	if got := d.left("volume"); !slices.Equal(got, []string{"orchestrator-cache"}) {
		t.Errorf("volumes left: %v", got)
	}

	d.mu.Lock()
	changes := slices.Clone(d.changes)
	d.mu.Unlock()

	want := []string{
		"POST /containers/c-web/stop", "DELETE /containers/c-web", "POST /containers/c-recreated/stop", "DELETE /containers/c-recreated",
		"DELETE /networks/n-net", "DELETE /volumes/ag17-data",
	}
	if !slices.Equal(changes, want) {
		t.Errorf("asked of Docker:\n%v\nwant\n%v", changes, want)
	}

	line := lines.waitFor(t, func(l map[string]any) bool { return l["msg"] == "scope removed" })
	if line["scope"] != "ag17" || line["containers"] != 2.0 || line["networks"] != 1.0 || line["volumes"] != 1.0 {
		t.Errorf("logged: %v", line)
	}

	lines.waitFor(t, func(l map[string]any) bool {
		return l["msg"] == "removed" && l["kind"] == "network" && l["id"] == "n-net" && l["name"] == "ag17-net" && l["by"] == "expiry"
	})

	// Removed, it isn't started again
	scan(t, g)
	time.Sleep(300 * time.Millisecond)

	n := 0
	for _, l := range lines.Lines() {
		if strings.Contains(l, `"msg":"scope removed"`) {
			n++
		}
	}

	if n != 1 || len(d.changes) != len(want) {
		t.Errorf("after another scan: %d removals, %d changes", n, len(d.changes))
	}
}

// A network another scope's container is on stays, and is tried again, never forced; once that
// container goes, it's removed.
func TestARemovalLeavesWhatAnotherScopeUses(t *testing.T) {
	world := append(ag17World(), kept{Kind: "container", ID: "c-ag18", Name: "ag18-web", Labels: map[string]string{otherLabel: "ag18"}, Networks: []string{"ag17-net"}})
	d := startRemovalDocker(t, world...)
	g, _, lines := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Minute)))

	if left := waitPhase(t, g, "ag17", "retrying"); left != 1 {
		t.Errorf("left: %d", left)
	}

	lines.waitFor(t, func(l map[string]any) bool {
		return l["msg"] == "not removed" && l["kind"] == "network" && l["name"] == "ag17-net" && strings.Contains(l["error"].(string), "409")
	})
	lines.waitFor(t, func(l map[string]any) bool { return l["msg"] == "scope removal" && l["left"] == 1.0 })

	if got := d.left("network"); !slices.Equal(got, []string{"ag17-net"}) || !slices.Contains(d.left("container"), "ag18-web") {
		t.Errorf("networks left: %v; containers: %v", got, d.left("container"))
	}

	d.gone("ag18-web")
	waitPhase(t, g, "ag17", "removed")

	if got := d.left("network"); len(got) != 0 {
		t.Errorf("networks left: %v", got)
	}
}

// Nothing is removed of a scope that doesn't ask for it, hasn't expired, or whose listener doesn't
// allow it (its file is refused there).
func TestNothingIsRemovedUnlessAskedAllowedAndDue(t *testing.T) {
	for _, c := range []struct {
		name    string
		allowed bool
		scope   string
	}{
		{"refuse", true, agentScope("ag17", agentLabel, time.Now().Add(-time.Minute), "refuse", `, "builders": ["bk-ag17"]`)},
		{"not yet", true, agentScope("ag17", agentLabel, time.Now().Add(time.Hour), "remove", `, "builders": ["bk-ag17"]`)},
		{"no expiry", true, agentScope("ag17", agentLabel, time.Time{}, "", "")},
		{"not allowed", false, agentScope("ag17", agentLabel, time.Now().Add(-time.Minute), "remove", "")},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := startRemovalDocker(t, ag17World()...)
			g, _, _ := removalGate(t, d, c.allowed, map[string]string{"ag17": c.scope})

			time.Sleep(200 * time.Millisecond)

			if _, _, _, ok := g.removals.Progress("ag17"); ok || len(d.changes) != 0 {
				t.Errorf("a removal: %v", d.changes)
			}
		})
	}
}

// The removal waits for the scope's requests in flight, at most removalGrace after its expiry: what a
// create in flight at the expiry made is found and removed.
func TestARemovalWaitsForRequestsInFlight(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	expires := time.Now().Add(-time.Second)
	g, _, _ := removalGate(t, d, true, nil)
	release, _ := g.requests.take("ag17", 10)

	writeScope(t, g.listener.Scopes, "ag17", ag17Scopes(expires)["ag17"])
	scan(t, g)

	time.Sleep(300 * time.Millisecond)

	if phase, _, _, _ := g.removals.Progress("ag17"); phase != "expired" || len(d.changes) != 0 {
		t.Errorf("with a request in flight: %q %v", phase, d.changes)
	}

	// A create Docker accepted before the expiry lands while the request is in flight
	d.mu.Lock()
	d.objects = append(d.objects, kept{Kind: "container", ID: "c-late", Name: "ag17-late", Labels: map[string]string{agentLabel: "ag17"}})
	d.mu.Unlock()

	release()
	waitPhase(t, g, "ag17", "removed")

	if slices.Contains(d.left("container"), "ag17-late") {
		t.Error("the late create is left")
	}
}

// The grace ends the wait whatever is still in flight.
func TestARemovalWaitsNoLongerThanItsGrace(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	g, _, _ := removalGate(t, d, true, nil)
	_, _ = g.requests.take("ag17", 10)

	writeScope(t, g.listener.Scopes, "ag17", ag17Scopes(time.Now().Add(-removalGrace))["ag17"])
	scan(t, g)

	waitPhase(t, g, "ag17", "removed")
}

// Docker down: the removal is tried again, and finishes when it's back.
func TestARemovalOutlastsDockerDown(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	d.down = true
	g, _, _ := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Minute)))

	waitPhase(t, g, "ag17", "retrying")

	d.mu.Lock()
	d.down = false
	d.mu.Unlock()

	waitPhase(t, g, "ag17", "removed")
}

// removalOff is the gate's configuration with expiry_removal off.
func removalOff(g *Gate) *config.Config {
	c := *g.config
	c.Listeners = slices.Clone(c.Listeners)
	c.Listeners[0].ExpiryRemoval = false

	return &c
}

// Turned off by a reload, a removal stops at the next object, in the middle of a pass too.
func TestARemovalStopsAtTheNextObject(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	g, _, _ := removalGate(t, d, true, nil)
	off := removalOff(g)

	d.removed = func(kind, _ string) {
		if kind == "container" {
			g.live.Swap(off, "")
		}
	}

	writeScope(t, g.listener.Scopes, "ag17", ag17Scopes(time.Now().Add(-time.Minute))["ag17"])
	scan(t, g)
	waitPhase(t, g, "ag17", "stopped")

	if got := d.left("network"); !slices.Equal(got, []string{"ag17-net"}) || slices.Contains(d.left("volume"), "ag17-data") == false {
		t.Errorf("removed after it stopped: networks %v, volumes %v", got, d.left("volume"))
	}
}

// Turned off by a reload, a removal stops at the next object; the scope's file is refused.
func TestARemovalStopsWhenTurnedOff(t *testing.T) {
	world := append(ag17World(), kept{Kind: "container", ID: "c-ag18", Name: "ag18-web", Labels: map[string]string{otherLabel: "ag18"}, Networks: []string{"ag17-net"}})
	d := startRemovalDocker(t, world...)
	g, _, _ := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Minute)))
	waitPhase(t, g, "ag17", "retrying")

	// The configuration in effect first: the removal stops before the files are read again
	off := removalOff(g)
	g.live.Swap(off, "")
	waitPhase(t, g, "ag17", "stopped")

	g.registry.SetExpiryRemoval(ExpiryRemovals(off))
	scan(t, g)

	if _, err := g.scopes.Get("ag17"); err == nil {
		t.Error("its file is still loaded")
	}

	d.gone("ag18-web")
	// Long enough for the passes after the first, had it gone on
	time.Sleep(10 * removalRetry)

	if got := d.left("network"); !slices.Equal(got, []string{"ag17-net"}) {
		t.Errorf("removed after it stopped: %v", got)
	}

}

// The scope status follows a removal: a request waits for its phase, removed at last; what's left
// is given while it's retried.
func TestTheStatusFollowsARemoval(t *testing.T) {
	world := append(ag17World(), kept{Kind: "container", ID: "c-ag18", Name: "ag18-web", Labels: map[string]string{otherLabel: "ag18"}, Networks: []string{"ag17-net"}})
	d := startRemovalDocker(t, world...)
	g, _, _ := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Minute)))
	path := "/_yorvogate/v1/scopes/ag17?listener=agents"

	if code, a := status(t, servers[g], path+"&phase=retrying"); code != 200 || a.State != "loaded" || a.Expiry == nil || a.Expiry.Phase != "retrying" || a.Expiry.OnExpiry != "remove" || a.Expiry.Left == nil || *a.Expiry.Left != 1 || !*a.Matched {
		t.Errorf("retrying: %d %+v %+v", code, a, a.Expiry)
	}

	go func() {
		time.Sleep(200 * time.Millisecond)
		d.gone("ag18-web")
	}()

	if code, a := status(t, servers[g], path+"&phase=removed"); code != 200 || a.Expiry == nil || a.Expiry.Phase != "removed" || a.Expiry.Left != nil || !*a.Matched {
		t.Errorf("removed: %d %+v %+v", code, a, a.Expiry)
	}

	if code, _ := status(t, servers[g], path+"&phase=gone"); code != http.StatusBadRequest {
		t.Errorf("an unknown phase: %d", code)
	}
}

// A scope that doesn't ask for removal waits for its expiry through the status too.
func TestTheStatusWaitsForAnExpiry(t *testing.T) {
	d := startRemovalDocker(t)
	g, _, _ := removalGate(t, d, true, map[string]string{"ag17": agentScope("ag17", agentLabel, time.Now().Add(time.Second), "refuse", "")})

	if code, a := status(t, servers[g], "/_yorvogate/v1/scopes/ag17?listener=agents&phase=expired"); code != 200 || a.Expiry == nil || a.Expiry.Phase != "expired" {
		t.Errorf("%d %+v", code, a)
	}
}

// A restart halfway through a removal: the scope stays expired though its file now says later (the
// state file keeps the removal's start), and the removal runs again and finishes.
func TestARestartFinishesARemoval(t *testing.T) {
	world := append(ag17World(), kept{Kind: "container", ID: "c-ag18", Name: "ag18-web", Labels: map[string]string{otherLabel: "ag18"}, Networks: []string{"ag17-net"}})
	d := startRemovalDocker(t, world...)
	g, dir, _ := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Minute)))
	waitPhase(t, g, "ag17", "retrying")

	// Stopped with the network left, its file given a later expiry
	g.removals.cancel()
	g.removals.Wait()
	writeScope(t, dir, "ag17", ag17Scopes(time.Now().Add(time.Hour))["ag17"])
	d.gone("ag18-web")

	log, _ := checkedLog(t)
	again := New(g.config, g.listener, NewUpstream(g.config, log), Registry(g.config), readDefaults(g.config), NewSpool(g.config), log)
	ctx, cancel := context.WithCancel(context.Background())
	again.UseRemovals(NewRemovals(ctx))
	t.Cleanup(func() { cancel(); again.removals.Wait() })

	scan(t, again)

	if s, err := again.scopes.Get("ag17"); err != nil || !s.Expired(time.Now()) {
		t.Errorf("after the restart: %v", err)
	}

	waitPhase(t, again, "ag17", "removed")

	if got := d.left("network"); len(got) != 0 {
		t.Errorf("networks left: %v", got)
	}
}

// Whatever Docker lists, only what's the scope's is removed: the owner label is checked again.
func TestARemovalChecksWhatDockerLists(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	d.unfiltered = true
	g, _, _ := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Minute)))

	waitPhase(t, g, "ag17", "removed")

	if got := d.left("container"); !slices.Equal(got, []string{"ag17-both", "ag17-ghost", "ag17-none", "ag17-x", "ag171-web", "bk-ag17", "orchestrator-db"}) {
		t.Errorf("containers left: %v", got)
	}
}

// What's removed is the scope's when it's removed, not only when it was listed.
func TestARemovalChecksEachObjectsLabelsNow(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	d.relabel = func(o kept) map[string]string {
		if o.Kind != "network" {
			return o.Labels
		}

		return map[string]string{agentLabel: "another"}
	}

	before := d.left("network")
	g, _, _ := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Minute)))

	for deadline := time.Now().Add(5 * time.Second); slices.Contains(d.left("volume"), "ag17-data") && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}

	if got := d.left("network"); !slices.Equal(got, before) {
		t.Errorf("networks left: %v, want %v", got, before)
	}

	_ = g
}

// An object whose labels can't be read isn't removed, and the removal tries again.
func TestARemovalKeepsWhatItCantCheck(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	d.unread = "ag17-data"
	g, _, lines := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Minute)))

	if left := waitPhase(t, g, "ag17", "retrying"); left != 1 {
		t.Errorf("%d left, want ag17-data", left)
	}

	d.mu.Lock()
	changes := strings.Join(d.changes, "\n")
	d.mu.Unlock()

	if !slices.Contains(d.left("volume"), "ag17-data") || strings.Contains(changes, "ag17-data") {
		t.Errorf("volumes left: %v; asked of Docker:\n%s", d.left("volume"), changes)
	}

	if !strings.Contains(log(lines), `"msg":"not removed"`) {
		t.Errorf("the log doesn't say so:\n%s", log(lines))
	}

	d.mu.Lock()
	d.unread = ""
	d.mu.Unlock()
	waitPhase(t, g, "ag17", "removed")
}

// However large a scope's labels are, and another's on objects that carry both, its removal ends.
func TestARemovalOfLargeLabels(t *testing.T) {
	world := ag17World()
	for i := range 20 {
		name := fmt.Sprintf("ag17-large-%d", i)
		world = append(world, kept{Kind: "volume", ID: name, Name: name, Labels: map[string]string{agentLabel: "ag17", "example.padding": strings.Repeat("p", 1<<20)}})
	}

	d := startRemovalDocker(t, world...)
	g, _, _ := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Minute)))

	waitPhase(t, g, "ag17", "removed")

	if got := d.left("volume"); slices.ContainsFunc(got, func(n string) bool { return strings.HasPrefix(n, "ag17-large") }) {
		t.Errorf("volumes left: %v", got)
	}
}

// A scope whose file is removed, then written again and expired again, is removed again.
func TestANewFileIsRemovedAgain(t *testing.T) {
	d := startRemovalDocker(t, ag17World()...)
	g, dir, _ := removalGate(t, d, true, ag17Scopes(time.Now().Add(-time.Minute)))
	waitPhase(t, g, "ag17", "removed")

	_ = os.Remove(filepath.Join(dir, "ag17.json"))
	scan(t, g)

	if _, _, _, ok := g.removals.Progress("ag17"); ok {
		t.Error("its removal is still kept")
	}

	d.mu.Lock()
	d.objects = append(d.objects, kept{Kind: "container", ID: "c-again", Name: "ag17-again", Labels: map[string]string{agentLabel: "ag17"}})
	d.mu.Unlock()

	writeScope(t, dir, "ag17", ag17Scopes(time.Now().Add(-time.Second))["ag17"])
	scan(t, g)
	waitPhase(t, g, "ag17", "removed")

	if slices.Contains(d.left("container"), "ag17-again") {
		t.Error("the new file's container is left")
	}
}

// A folder two listeners serve allows removal only where both do.
func TestExpiryRemovalsAreEveryListenersOfAFolder(t *testing.T) {
	c, err := config.Parse([]byte("version: 1\nupstream: unix:///var/run/docker.sock\nstate_file: /var/lib/yorvogate/state.json\nlisteners:\n" +
		"  - {name: a, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: /etc/yorvogate/shared, expiry_removal: true}\n" +
		"  - {name: b, scope_sockets: /run/yorvogate/b, mode: scoped, scopes: /etc/yorvogate/shared}\n" +
		"  - {name: c, address: 'tcp://127.0.0.1:2377', mode: scoped, scopes: /etc/yorvogate/agents, expiry_removal: true}\n" +
		"  - {name: server, address: 'tcp://127.0.0.1:2375', mode: trusted, allow: {system: read}}\n"))
	if err != nil {
		t.Fatal(err)
	}

	if got := ExpiryRemovals(c); len(got) != 3 || got["a"] || got["b"] || !got["c"] {
		t.Errorf("%v", got)
	}
}

// A removal stopped because its file no longer asked for it runs again when the file asks again,
// as a restart would run it.
func TestAStoppedRemovalRunsAgain(t *testing.T) {
	world := append(ag17World(), kept{Kind: "container", ID: "c-ag18", Name: "ag18-web", Labels: map[string]string{otherLabel: "ag18"}, Networks: []string{"ag17-net"}})
	d := startRemovalDocker(t, world...)
	expires := time.Now().Add(-time.Minute)
	g, dir, _ := removalGate(t, d, true, ag17Scopes(expires))
	waitPhase(t, g, "ag17", "retrying")

	writeScope(t, dir, "ag17", agentScope("ag17", agentLabel, expires, "refuse", `, "builders": ["bk-ag17"]`))
	scan(t, g)
	waitPhase(t, g, "ag17", "stopped")

	d.gone("ag18-web")
	writeScope(t, dir, "ag17", ag17Scopes(expires)["ag17"])
	scan(t, g)
	waitPhase(t, g, "ag17", "removed")

	if got := d.left("network"); len(got) != 0 {
		t.Errorf("networks left: %v", got)
	}
}
