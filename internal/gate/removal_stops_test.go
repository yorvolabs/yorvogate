package gate

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// stops is a removal's Docker with this many of ag17's containers, that tells of each stop asked of it.
type stops struct {
	*removalDocker
	mu sync.Mutex
	// The seconds each was given, in the order they came, and how many go on, now and at most
	given    []int
	now, max int
	// What a stop does before it's answered: false when it answered itself. Its number is from 1
	stop func(w http.ResponseWriter, n int, id string) bool
	// How far the clock is ahead
	ahead time.Duration
}

func startStops(t *testing.T, containers int) *stops {
	t.Helper()

	var world []kept
	for i := range containers {
		world = append(world, kept{Kind: "container", ID: fmt.Sprintf("c-%d", i+1), Name: fmt.Sprintf("ag17-web-%d", i+1), Labels: map[string]string{agentLabel: "ag17"}})
	}

	d := &stops{removalDocker: startRemovalDocker(t, world...)}
	d.first = func(w http.ResponseWriter, r *http.Request) bool {
		id, isStop := strings.CutSuffix(r.URL.Path, "/stop")
		if !isStop {
			return false
		}

		given, err := strconv.Atoi(r.URL.Query().Get("t"))
		if err != nil {
			t.Errorf("a stop's t: %v", err)
		}

		d.mu.Lock()
		d.given = append(d.given, given)
		d.now++
		d.max = max(d.max, d.now)
		n := len(d.given)
		d.mu.Unlock()

		answered := d.stop != nil && !d.stop(w, n, id[strings.LastIndex(id, "/")+1:])

		d.mu.Lock()
		d.now--
		d.mu.Unlock()

		return answered
	}

	before := clock
	clock = func() time.Time {
		d.mu.Lock()
		defer d.mu.Unlock()

		return time.Now().Add(d.ahead)
	}

	t.Cleanup(func() { clock = before })

	return d
}

// asked is how many stops were asked of it.
func (d *stops) asked() int {
	d.mu.Lock()
	defer d.mu.Unlock()

	return len(d.given)
}

func (d *stops) waitAsked(t *testing.T, n int) {
	t.Helper()

	for deadline := time.Now().Add(10 * time.Second); d.asked() < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d stops asked for, not %d", d.asked(), n)
		}
	}
}

// Eight of a scope's containers are stopped at once, never more, and each is given 10 seconds while
// the scope has them.
func TestARemovalStopsEightAtOnce(t *testing.T) {
	d := startStops(t, 33)
	goOn := make(chan struct{})
	d.stop = func(http.ResponseWriter, int, string) bool { <-goOn; return true }

	g, _, lines := removalGate(t, d.removalDocker, true, ag17Scopes(time.Now().Add(-time.Minute)))
	d.waitAsked(t, 8)
	time.Sleep(200 * time.Millisecond)

	if n := d.asked(); n != 8 {
		t.Errorf("%d stopped at once", n)
	}

	close(goOn)
	waitPhase(t, g, "ag17", "removed")

	if d.max != 8 || len(d.given) != 33 || slices.Min(d.given) != 10 || slices.Max(d.given) != 10 {
		t.Errorf("%d at once at most, given %v", d.max, d.given)
	}

	if line := lines.waitFor(t, func(l map[string]any) bool { return l["msg"] == "scope removed" }); line["containers"] != 33.0 {
		t.Errorf("logged: %v", line)
	}
}

// All of a scope's containers share 30 seconds: what each is given is what's left of them, and none in
// the end, however many it has.
func TestAScopesContainersShareOneGrace(t *testing.T) {
	d := startStops(t, 60)

	// The clock moves only here: 5 seconds once all eight stops that go on have come, so each eight are
	// given the same
	began := time.Now()
	clock = func() time.Time {
		d.mu.Lock()
		defer d.mu.Unlock()

		return began.Add(d.ahead)
	}

	eights := make([]chan struct{}, 8)
	for i := range eights {
		eights[i] = make(chan struct{})
	}

	d.stop = func(_ http.ResponseWriter, n int, _ string) bool {
		if n > 60 {
			return true
		}

		eight := eights[(n-1)/8]

		if n%8 == 0 || n == 60 {
			d.mu.Lock()
			d.ahead += 5 * time.Second
			d.mu.Unlock()

			close(eight)
		}

		select {
		case <-eight:
		case <-time.After(10 * time.Second):
			t.Errorf("the %dth stop waited 10 s for the rest of its eight", n)
		}

		return true
	}

	g, _, _ := removalGate(t, d.removalDocker, true, ag17Scopes(began.Add(-time.Hour)))
	waitPhase(t, g, "ag17", "removed")

	// 30, 25, 20, 15 and 10 seconds are left, and 10 the most one is given; then 5, and none
	want := slices.Concat(slices.Repeat([]int{10}, 40), slices.Repeat([]int{5}, 8), slices.Repeat([]int{0}, 12))
	if !slices.Equal(d.given, want) {
		t.Errorf("given %v, not %v", d.given, want)
	}
}

// A pass that tries again doesn't give the containers their time again.
func TestARetryGivesNoMoreTimeToStop(t *testing.T) {
	d := startStops(t, 1)
	d.stop = func(w http.ResponseWriter, n int, _ string) bool {
		if n > 1 {
			return true
		}

		d.mu.Lock()
		d.ahead = 31 * time.Second
		d.mu.Unlock()

		w.WriteHeader(http.StatusInternalServerError)

		return false
	}

	g, _, _ := removalGate(t, d.removalDocker, true, ag17Scopes(time.Now().Add(-time.Hour)))
	waitPhase(t, g, "ag17", "removed")

	if !slices.Equal(d.given, []int{10, 0}) {
		t.Errorf("given %v", d.given)
	}
}

// A container that can't be stopped is logged and tried again, and the others go meanwhile.
func TestAStopThatFailsHoldsNoOther(t *testing.T) {
	d := startStops(t, 33)
	first := make(chan struct{})

	d.stop = func(w http.ResponseWriter, _ int, id string) bool {
		if id != "c-3" {
			return true
		}

		select {
		case <-first:
			return true
		default:
			w.WriteHeader(http.StatusInternalServerError)

			return false
		}
	}

	g, _, lines := removalGate(t, d.removalDocker, true, ag17Scopes(time.Now().Add(-time.Minute)))
	lines.waitFor(t, func(l map[string]any) bool { return l["msg"] == "scope removal" && l["left"] == 1.0 })

	if got := d.left("container"); !slices.Equal(got, []string{"ag17-web-3"}) {
		t.Errorf("left: %v", got)
	}

	lines.waitFor(t, func(l map[string]any) bool { return l["msg"] == "not removed" && l["id"] == "c-3" })
	close(first)
	waitPhase(t, g, "ag17", "removed")
}

// A removal that may no longer go on, or whose process ends, starts no other stop; those that go on
// are waited for, and their containers removed or left as they are.
func TestARemovalStoppedHalfwayStartsNoOther(t *testing.T) {
	for name, end := range map[string]func(*Gate){
		"turned off":       func(g *Gate) { g.live.Swap(removalOff(g), "") },
		"the process ends": func(g *Gate) { g.removals.cancel() },
	} {
		t.Run(name, func(t *testing.T) {
			d := startStops(t, 33)
			goOn := make(chan struct{})
			d.stop = func(http.ResponseWriter, int, string) bool { <-goOn; return true }

			g, _, lines := removalGate(t, d.removalDocker, true, ag17Scopes(time.Now().Add(-time.Minute)))
			d.waitAsked(t, 8)
			end(g)
			close(goOn)
			g.removals.Wait()

			if n := d.asked(); n != 8 {
				t.Errorf("%d stops", n)
			}

			lines.mu.Lock()
			failed := strings.Count(strings.Join(lines.lines, "\n"), `"msg":"not removed"`)
			lines.mu.Unlock()

			// The process's own end also cuts the stops that go on
			left := len(d.left("container"))
			if left < 25 || failed > 8 {
				t.Errorf("%d left, %d failures logged", left, failed)
			}

			if name == "turned off" && (left != 25 || failed != 0) {
				t.Errorf("those being stopped weren't removed: %d left, %d failures logged", left, failed)
			}
		})
	}
}
