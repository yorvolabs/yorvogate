package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yorvolabs/yorvogate/internal/route"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

// waitsFor has a list wait for its scope's slot at most this long. Called before the gate is made: its
// server ends before this is undone.
func waitsFor(t *testing.T, d time.Duration) {
	t.Helper()

	old := largeWait
	largeWait = d

	t.Cleanup(func() { largeWait = old })
}

// janes is an entry of about size bytes, jane's.
func janes(size int) string {
	return `{"Id":"1","Name":"jane_x","Labels":{"com.docker.compose.project":"jane","a":"` + strings.Repeat("a", size) + `"}}`
}

// listsOf has the fake Docker answer a client's lists with n times entry, then end. It writes in small
// pieces, so what's held of an entry is the gate's.
func (d *docker) listsOf(entry string, n int, end string) {
	write := func(w io.Writer) {
		w = writtenTo{w, &d.written}

		for i := range n {
			before := ","
			if i == 0 {
				before = "["
			}

			if _, err := io.WriteString(w, before); err != nil {
				return
			}

			for rest := entry; rest != ""; {
				size := min(len(rest), 4<<10)
				if _, err := io.WriteString(w, rest[:size]); err != nil {
					return
				}

				rest = rest[size:]
			}
		}

		_, _ = io.WriteString(w, end)
	}

	d.mu.Lock()
	d.listWriter, d.imagesWriter = write, write
	d.mu.Unlock()
}

// open asks for a list on a connection of its own, and reads none of it.
func open(ctx context.Context, url string, headers map[string]string) (*http.Response, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	return (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
}

func mustOpen(t *testing.T, server *httptest.Server, path string, headers map[string]string) *http.Response {
	t.Helper()

	res, err := open(t.Context(), server.URL+path, headers)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("%s: %v %v", path, res, err)
	}

	t.Cleanup(func() { _ = res.Body.Close() })

	return res
}

// slotTaken tells whether a scope's slot is, waiting a while for it to be as wanted.
func slotTaken(g *Gate, scope string, want bool) bool {
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		g.large.mu.Lock()
		taken := g.large.taken[scope] != nil
		g.large.mu.Unlock()

		if taken == want || time.Now().After(deadline) {
			return taken
		}
	}
}

// writtenTo is a writer that adds what it writes to n.
type writtenTo struct {
	io.Writer
	n *atomic.Int64
}

func (c writtenTo) Write(p []byte) (int, error) {
	n, err := c.Writer.Write(p)
	c.n.Add(int64(n))

	return n, err
}

// settled waits until the fake Docker has written nothing for a while: every answer it gives is then
// as far as the gate lets it go. It gives up at the deadline.
func (d *docker) settled(deadline time.Time) {
	for last := d.written.Load(); time.Now().Before(deadline); {
		time.Sleep(300 * time.Millisecond)

		now := d.written.Load()
		if now == last {
			return
		}

		last = now
	}
}

// heldUnread is what 60 requests of jane's hold, whose answers she doesn't read: at rest, once their
// connections' buffers are full and Docker writes no more (30 seconds at most). It's measured a few
// times, until it's at most most, since what's let go may take a collection or two to free.
func heldUnread(t *testing.T, d *docker, server *httptest.Server, path string, most int64) int64 {
	t.Helper()

	var before, after runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&before)

	ctx, cancel := context.WithCancel(t.Context())

	var asked sync.WaitGroup
	for range 60 {
		asked.Go(func() {
			if res, err := open(ctx, server.URL+path, asJane); err == nil {
				<-ctx.Done()
				_ = res.Body.Close()
			}
		})
	}

	defer asked.Wait()
	defer cancel()

	d.settled(time.Now().Add(30 * time.Second))

	for tries := 1; ; tries++ {
		runtime.GC()
		runtime.ReadMemStats(&after)

		held := int64(after.HeapAlloc) - int64(before.HeapAlloc)
		t.Logf("%d KiB held by 60 unread answers", held>>10)

		if held <= most || tries == 10 {
			return held
		}

		d.settled(time.Now().Add(30 * time.Second))
	}
}

// What a scope's 60 unread lists cost, of the largest entries it can have Docker make with a body of
// 1 MiB (the default body_limit): one entry, not 60. Docker writes each "<" of a label in six bytes, so
// a container's has 6 MiB of its image's labels and 6 of its own.
func TestWhatUnreadListsCost(t *testing.T) {
	image := `{"Id":"sha256:1","RepoTags":["large:1"],"Labels":{"a":""}}`
	image = strings.Replace(image, `"a":""`, `"a":"`+strings.Repeat("a", int(maxImage)-len(image))+`"`, 1)

	for _, c := range []struct {
		name, path, entry string
		most              int64
	}{
		{"images of 1 MiB", "/v1.56/images/json", image, 24 << 20},
		{"containers of 12 MiB", "/v1.56/containers/json", janes(12 << 20), 48 << 20},
		{"containers under what the slot is for", "/v1.56/containers/json", janes(largeEntry - 200), 24 << 20},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := startDocker(t)
			// More than a connection's buffers take, so none ends unread
			d.listsOf(c.entry, 41+(64<<20)/len(c.entry), "]")
			server := gate(t, d, "sites")

			if held := heldUnread(t, d, server, c.path, c.most); held > c.most {
				t.Errorf("%d MiB held of entries of %d KiB, want at most %d", held>>20, len(c.entry)>>10, c.most>>20)
			}
		})
	}
}

// A scope's lists of large entries, all of them read, all end: each waits its turn, entry by entry.
func TestListsThatAreReadAllEnd(t *testing.T) {
	d := startDocker(t)
	d.listsOf(janes(300<<10), 12, "]")
	server := gate(t, d, "sites")

	var lists sync.WaitGroup
	for range 8 {
		lists.Go(func() {
			res, err := open(t.Context(), server.URL+"/v1.56/containers/json", asJane)
			if err != nil {
				t.Error(err)

				return
			}
			defer res.Body.Close()

			var list []json.RawMessage
			if err := json.NewDecoder(res.Body).Decode(&list); err != nil || res.StatusCode != http.StatusOK || len(list) != 12 {
				t.Errorf("%d: %d entries, %v", res.StatusCode, len(list), err)
			}
		})
	}

	lists.Wait()
}

// However a list ends, its scope's slot is free after it.
func TestAListsEndFreesItsSlot(t *testing.T) {
	d := startDocker(t)
	server, g, scopes := tokenGate(t, d)
	// More than a connection's buffers take: an unread list of these isn't read by them
	large := janes(12 << 20)
	path := server.URL + "/v1.56/containers/json"

	for name, c := range map[string]struct {
		end  string
		read int64
		n    int
	}{
		"closed unread":                 {"]", 0, 2},
		"closed within an entry":        {"]", 1 << 20, 2},
		"cut within an entry":           {"," + large[:200<<10], 1 << 30, 1},
		"not JSON after an entry":       {"x", 1 << 30, 1},
		"an entry that isn't an object": {`,"` + strings.Repeat("a", 100<<10) + `"]`, 1 << 30, 1},
	} {
		d.listsOf(large, c.n, c.end)

		var lists sync.WaitGroup
		for range 2 {
			lists.Go(func() {
				if res, err := open(t.Context(), path, asJane); err == nil {
					_, _ = io.CopyN(io.Discard, res.Body, c.read)
					_ = res.Body.Close()
				}
			})
		}

		lists.Wait()

		if slotTaken(g, "jane", false) {
			t.Fatalf("%s: the slot is still taken", name)
		}
	}

	// And one that waits, and goes
	d.listsOf(large, 2, "]")
	unread := mustOpen(t, server, "/v1.56/containers/json", asJane)

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()

	if res, err := open(ctx, path, asJane); err == nil {
		t.Errorf("a second list didn't wait: %s", res.Status)
	}

	_ = unread.Body.Close()

	if slotTaken(g, "jane", false) {
		t.Fatal("a list that waited: the slot is still taken")
	}

	// And a scope's that's revoked
	mustOpen(t, server, "/v1.56/containers/json", asJane)

	if !slotTaken(g, "jane", true) {
		t.Fatal("an unread list of large entries doesn't hold the slot")
	}

	_ = os.Remove(filepath.Join(scopes, "jane.json"))
	revoke(t, g)

	if slotTaken(g, "jane", false) {
		t.Fatal("revoked: the slot is still taken")
	}

	// And one whose connection YorvoGate closes, as it does when it stops
	writeScope(t, scopes, "jane", tokenScope("jane", token))
	revoke(t, g)
	mustOpen(t, server, "/v1.56/containers/json", asJane)

	if !slotTaken(g, "jane", true) {
		t.Fatal("an unread list of large entries doesn't hold the slot")
	}

	server.CloseClientConnections()

	if slotTaken(g, "jane", false) {
		t.Fatal("its connection closed: the slot is still taken")
	}
}

// A panic while an entry is used gives the slot back, on its way out.
func TestAPanicFreesTheSlot(t *testing.T) {
	slots := newLargeSlots()

	func() {
		defer func() { _ = recover() }()

		l := newListReader(t.Context(), strings.NewReader("["+janes(100<<10)+"]"), "container", maxEntry, failsList, slots.of("jane"))
		_, _ = l.list(func(json.RawMessage) error {
			if slots.taken["jane"] == nil {
				t.Error("a large entry is used without the slot")
			}

			panic("a fault")
		})
	}()

	if slots.taken["jane"] != nil {
		t.Error("the slot is still taken")
	}

	func() {
		defer func() { _ = recover() }()

		rule := answerRule{large: slots.of("jane"), change: func([]byte) ([]byte, error) {
			if slots.taken["jane"] == nil {
				t.Error("a large answer is changed without the slot")
			}

			panic("a fault")
		}}
		_, _ = rule.apply(t.Context(), io.NopCloser(strings.NewReader(janes(100<<10))))
	}()

	if slots.taken["jane"] != nil {
		t.Error("an answer's rule: the slot is still taken")
	}
}

// A list that waits too long is refused, saying why, or cut when its answer has started; the scope's
// own list of small entries isn't delayed.
func TestAnUnreadListDelaysItsScopeAlone(t *testing.T) {
	waitsFor(t, 300*time.Millisecond)

	d := startDocker(t)
	server, g, _ := tokenGate(t, d)
	d.listsOf(janes(12<<20), 5, "]")
	unread := mustOpen(t, server, "/v1.56/containers/json", asJane)

	if !slotTaken(g, "jane", true) {
		t.Fatal("an unread list of large entries doesn't hold the slot")
	}

	res, err := open(t.Context(), server.URL+"/v1.56/containers/json", asJane)
	if err != nil {
		t.Fatal(err)
	}

	answer, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()

	if res.StatusCode != http.StatusTooManyRequests || !strings.Contains(string(answer), string(CodeScopeLargeEntry)) || res.Header.Get("Retry-After") != "1" {
		t.Errorf("jane's second list: %d %s, Retry-After %q", res.StatusCode, answer, res.Header.Get("Retry-After"))
	}

	// Small entries need no slot
	d.longList(100, 1000, "]")

	if status, answer := send(t, server, "GET", "/v1.56/networks", "", asJane); status != http.StatusOK || len(names(t, answer)) != 100 {
		t.Errorf("jane's list of small entries: %d %.200s", status, answer)
	}

	// A large one after the answer has started
	d.longList(100, 1000, ","+janes(300<<10)+"]")

	cut := mustOpen(t, server, "/v1.56/networks", asJane)
	if _, err := io.ReadAll(cut.Body); err == nil {
		t.Error("a list that started and couldn't go on ends as if whole")
	}

	_ = unread.Body.Close()
}

// Another scope's list isn't delayed by a scope's unread one, even when it's given that scope's large
// entries. Its wait is long, so a list that waited for the other's slot shows in the time it took.
func TestAnUnreadListDoesntDelayAnotherScope(t *testing.T) {
	waitsFor(t, 10*time.Second)

	d := startDocker(t)
	server, g, _ := tokenGate(t, d)
	d.listsOf(janes(12<<20), 5, "]")
	unread := mustOpen(t, server, "/v1.56/containers/json", asJane)

	if !slotTaken(g, "jane", true) {
		t.Fatal("an unread list of large entries doesn't hold the slot")
	}

	// Large enough to need a slot, and no more: the race detector makes reading them slow
	d.listsOf(janes(2*largeEntry), 5, "]")

	started := time.Now()
	if status, answer := send(t, server, "GET", "/v1.56/containers/json", "", asBlog); status != http.StatusOK || strings.TrimSpace(answer) != "[]" {
		t.Errorf("blog's list of jane's entries: %d %.200s", status, answer)
	}

	if took := time.Since(started); took > largeWait/2 {
		t.Errorf("blog's list took %v", took)
	}

	_ = unread.Body.Close()
}

// The gate's own lists for a scope need its slot too: a prune that can't look at what it would remove
// isn't forwarded. Waiting isn't Docker's silence: once the slot is free the lookup goes on.
func TestAPruneWaitsForTheSlot(t *testing.T) {
	waitsFor(t, 300*time.Millisecond)

	stall := listStall
	listStall = 100 * time.Millisecond

	t.Cleanup(func() { listStall = stall })

	d := startDocker(t)
	d.onlyExtra = true
	d.addObjects(fakeObject{addedID, "jane-large-1", map[string]string{"com.docker.compose.project": "jane", "example.padding": strings.Repeat("p", 1<<20)}})

	server, g, _ := tokenGate(t, d)

	for _, kind := range []string{"containers", "networks", "volumes"} {
		give, err := g.large.of("jane").take(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		before := d.count()
		if status, answer := send(t, server, "POST", "/v1.56/"+kind+"/prune", "", asJane); status != http.StatusTooManyRequests || !strings.Contains(answer, string(CodeScopeLargeEntry)) || d.count() != before {
			t.Errorf("%s: a prune without the slot: %d %.300s, %d forwarded", kind, status, answer, d.count()-before)
		}

		time.AfterFunc(200*time.Millisecond, give)

		if status, answer := send(t, server, "POST", "/v1.56/"+kind+"/prune", "", asJane); status != http.StatusOK || d.count() != before+1 {
			t.Errorf("%s: a prune that waited: %d %.300s, %d forwarded", kind, status, answer, d.count()-before)
		}
	}

	if slotTaken(g, "jane", false) {
		t.Error("the slot is still taken")
	}
}

// A scope can't put its own end off: its removal at expiry needs no slot.
func TestARemovalNeedsNoSlot(t *testing.T) {
	world := ag17World()
	for i := range 3 {
		name := fmt.Sprintf("ag17-large-%d", i)
		world = append(world, kept{Kind: "volume", ID: name, Name: name, Labels: map[string]string{agentLabel: "ag17", "example.padding": strings.Repeat("p", 1<<20)}})
	}

	d := startRemovalDocker(t, world...)
	g, dir, _ := removalGate(t, d, true, ag17Scopes(time.Now().Add(time.Hour)))

	give, err := g.large.of("ag17").take(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer give()

	started := time.Now()

	writeScope(t, dir, "ag17", ag17Scopes(time.Now().Add(-time.Second))["ag17"])
	scan(t, g)
	waitPhase(t, g, "ag17", "removed")

	if took := time.Since(started); took > largeWait/2 {
		t.Errorf("it took %v", took)
	}
}

// answers has the fake Docker answer a client's inspections with this, in small pieces.
func (d *docker) answers(answer string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.answerWriter = func(w io.Writer) {
		w = writtenTo{w, &d.written}
		for rest := answer; rest != ""; {
			size := min(len(rest), 4<<10)
			if _, err := io.WriteString(w, rest[:size]); err != nil {
				return
			}

			rest = rest[size:]
		}
	}
}

// changedAnswers are the answers a rule changes, each with one it can change, of about size bytes.
func changedAnswers(size int) map[string]string {
	pad := strings.Repeat("a", size)

	return map[string]string{
		"/v1.56/networks/jane_default":                    `{"Name":"jane_default","Containers":{},"Labels":{"a":"` + pad + `"}}`,
		"/v1.56/images/quire-sites/jane/php-prod/json":    `{"RepoTags":[],"Config":{"Labels":{"a":"` + pad + `"}}}`,
		"/v1.56/images/quire-sites/jane/php-prod/history": `[{"Tags":null,"CreatedBy":"` + pad + `"}]`,
		"/v1.56/info":    `{"ServerVersion":"30.0.0","Labels":["` + pad + `"]}`,
		"/v1.56/version": `{"Version":"30.0.0","ApiVersion":"1.56","GitCommit":"` + pad + `"}`,
	}
}

// Inspections a scope asks for and doesn't read hold one answer of them, not each its own.
func TestWhatUnreadInspectionsCost(t *testing.T) {
	d := startDocker(t)
	d.answers(changedAnswers(12 << 20)["/v1.56/networks/jane_default"])
	server := gate(t, d, "sites")

	if held := heldUnread(t, d, server, "/v1.56/networks/jane_default", 64<<20); held > 64<<20 {
		t.Errorf("%d MiB held of 60 answers of 12 MiB, want at most 64", held>>20)
	}
}

// A large answer waits for its scope's slot, whatever it's of; a small one doesn't, and nor does
// another scope's. /info, which counts with the slot too, doesn't wait for itself.
func TestALargeAnswerNeedsItsScopesSlot(t *testing.T) {
	waitsFor(t, 300*time.Millisecond)

	d := startDocker(t)
	server, g, _ := tokenGate(t, d)
	// Its counts read a large entry, so they ask for the slot /info holds
	d.addObjects(fakeObject{addedID, "jane-large-1", map[string]string{"com.docker.compose.project": "jane", "example.padding": strings.Repeat("p", 2*largeEntry)}})

	large := changedAnswers(2 * largeEntry)
	for path, small := range changedAnswers(10) {
		give, err := g.large.of("jane").take(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		d.answers(large[path])

		if status, answer := send(t, server, "GET", path, "", asJane); status != http.StatusTooManyRequests || !strings.Contains(answer, string(CodeScopeLargeEntry)) {
			t.Errorf("%s without the slot: %d %.300s", path, status, answer)
		}

		// /info's counts need the slot, though its answer doesn't: they read a large entry
		want := http.StatusOK
		if strings.HasSuffix(path, "/info") {
			want = http.StatusTooManyRequests
		}

		d.answers(small)

		if status, answer := send(t, server, "GET", path, "", asJane); status != want {
			t.Errorf("%s, a small answer: %d %.300s, want %d", path, status, answer, want)
		}

		if d.answers(large[path]); strings.HasSuffix(path, "/version") {
			if status, answer := send(t, server, "GET", path, "", asBlog); status != http.StatusOK {
				t.Errorf("%s of another scope: %d %.300s", path, status, answer)
			}
		}

		give()

		if status, answer := send(t, server, "GET", path, "", asJane); status != http.StatusOK {
			t.Errorf("%s with the slot free: %d %.300s", path, status, answer)
		}

		if slotTaken(g, "jane", false) {
			t.Fatalf("%s: the slot is still taken", path)
		}
	}
}

// However a large answer ends, its scope's slot is free after it.
func TestALargeAnswersEndFreesItsSlot(t *testing.T) {
	old := maxAnswer
	maxAnswer = 13 << 20

	d := startDocker(t)
	// After the gate's server, which ends before this is undone
	t.Cleanup(func() { maxAnswer = old })

	server, g, scopes := tokenGate(t, d)
	path := "/v1.56/networks/jane_default"
	large := changedAnswers(12 << 20)[path]

	for name, c := range map[string]struct {
		answer string
		status int
	}{
		"not JSON":       {large[:len(large)-1], http.StatusBadGateway},
		"over the bound": {changedAnswers(14 << 20)[path], http.StatusBadGateway},
		"read":           {large, http.StatusOK},
	} {
		d.answers(c.answer)

		if status, answer := send(t, server, "GET", path, "", asJane); status != c.status {
			t.Errorf("%s: %d %.200s", name, status, answer)
		}

		if slotTaken(g, "jane", false) {
			t.Fatalf("%s: the slot is still taken", name)
		}
	}

	d.answers(large)

	for name, end := range map[string]func(*http.Response){
		"closed unread": func(res *http.Response) { _ = res.Body.Close() },
		"its scope's removal": func(*http.Response) {
			_ = os.Remove(filepath.Join(scopes, "jane.json"))
			revoke(t, g)
		},
	} {
		writeScope(t, scopes, "jane", tokenScope("jane", token))
		revoke(t, g)

		res := mustOpen(t, server, path, asJane)
		if !slotTaken(g, "jane", true) {
			t.Fatalf("%s: an unread answer doesn't hold the slot", name)
		}

		if end(res); slotTaken(g, "jane", false) {
			t.Fatalf("%s: the slot is still taken", name)
		}
	}
}

// A request takes its slot anew each time, and what it reads while it holds it changes nothing of it.
func TestARequestsSlotIsTakenEachTime(t *testing.T) {
	slots := newLargeSlots()
	mine := slots.of("jane")

	for i := range 3 {
		give, err := mine.take(t.Context())
		if err != nil || slots.taken["jane"] == nil {
			t.Fatalf("time %d: not taken (%v)", i, err)
		}

		within, err := mine.take(t.Context())
		if err != nil {
			t.Fatalf("time %d: within it: %v", i, err)
		}

		if within(); slots.taken["jane"] == nil {
			t.Fatalf("time %d: given back by what was read within it", i)
		}

		give()
		give()

		if slots.taken["jane"] != nil {
			t.Fatalf("time %d: still taken", i)
		}

		// Kept, for as many lookups as there are
		for range 3 {
			if err := mine.keep(t.Context()); err != nil || slots.taken["jane"] == nil {
				t.Fatalf("time %d: not kept (%v)", i, err)
			}
		}

		mine.drop()
		mine.drop()

		if slots.taken["jane"] != nil {
			t.Fatalf("time %d: still kept", i)
		}
	}
}

// look has the fake Docker answer YorvoGate's lookups of an object (by its path) with this.
func (d *docker) look(path, answer string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.objects == nil {
		d.objects = map[string]string{}
	}

	d.objects[path] = answer
}

// largeObjects are a scope's, as Docker describes them to YorvoGate: a container on its internal network, which is
// as large, and a volume.
func (d *docker) largeObjects(owner string, size int) {
	labels := `{"com.docker.compose.project":"` + owner + `","a":"` + strings.Repeat("a", size) + `"}`

	d.look("/containers/large/json", `{"Id":"`+strings.Repeat("a", 64)+`","Name":"/large","Config":{"Labels":`+labels+`},"HostConfig":{"NetworkMode":"large","MaskedPaths":`+encode(dockerMaskedPaths)+`,"ReadonlyPaths":`+encode(dockerReadonlyPaths)+`},"NetworkSettings":{"Networks":{"large":{"NetworkID":"large"}}}}`)
	d.look("/networks/large", `{"Id":"large","Name":"large","Internal":true,"Labels":`+labels+`}`)
	d.look("/volumes/large", `{"Name":"large","Driver":"local","Labels":`+labels+`}`)
}

// What a scope's 60 requests at once cost, each decided on with large objects of its own: about one
// decision's, not 60. Each answer is read, so nothing else holds them.
func TestWhatLargeLookupsCost(t *testing.T) {
	// Large enough to tell one from 60, and no larger: the race detector makes reading them slow
	const size = 4 << 20

	requests := 60
	if raceBuild {
		requests = 15
	}

	for _, c := range []struct{ listener, method, path string }{
		{"sites", "GET", "/v1.56/containers/large/json"},
		{"sites", "GET", "/v1.56/volumes/large"},
		// The container, kept while its network is looked up
		{"egress", "POST", "/v1.56/containers/large/start"},
	} {
		t.Run(c.listener+" "+c.path, func(t *testing.T) {
			d := startDocker(t)
			d.largeObjects("jane", size)
			server := gate(t, d, c.listener)

			var before, now runtime.MemStats

			runtime.GC()
			runtime.ReadMemStats(&before)

			var (
				peak  uint64
				asked sync.WaitGroup
				done  = make(chan struct{})
			)

			for range requests {
				asked.Go(func() {
					req, _ := http.NewRequestWithContext(t.Context(), c.method, server.URL+c.path, nil)
					for k, v := range asJane {
						req.Header.Set(k, v)
					}

					res, err := http.DefaultClient.Do(req)
					if err != nil {
						t.Error(err)

						return
					}
					defer res.Body.Close()

					// A slow machine may have some wait too long
					if _, _ = io.Copy(io.Discard, res.Body); res.StatusCode != http.StatusOK && res.StatusCode != http.StatusTooManyRequests {
						t.Errorf("answered %s", res.Status)
					}
				})
			}

			go func() {
				asked.Wait()
				close(done)
			}()

			for over := false; !over; {
				select {
				case <-done:
					over = true
				case <-time.After(5 * time.Millisecond):
				}

				runtime.ReadMemStats(&now)
				peak = max(peak, now.HeapAlloc)
			}

			const most = 120 << 20

			held := peak - min(peak, before.HeapAlloc)
			t.Logf("%d MiB at most, for %d requests at once", held>>20, requests)

			if held > most {
				t.Errorf("%d MiB at most, want %d", held>>20, most>>20)
			}
		})
	}
}

// A decision that looks up a large object waits for its scope's slot for those, and says so when it
// waited in vain. A small object's needs none, nor does another scope's decision; and an answer no one
// reads, which holds the other slot, delays none.
func TestALargeLookupNeedsItsScopesSlot(t *testing.T) {
	old := lookupWait
	lookupWait = 300 * time.Millisecond

	d := startDocker(t)

	t.Cleanup(func() { lookupWait = old })

	server, g, _ := tokenGate(t, d)

	free := func(name string) {
		t.Helper()

		g.lookups.mu.Lock()
		defer g.lookups.mu.Unlock()

		if len(g.lookups.taken) != 0 {
			t.Fatalf("%s: the slot is still taken", name)
		}
	}

	unread, err := g.large.of("jane").take(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer unread()

	for _, path := range []string{"/v1.56/containers/large/json", "/v1.56/volumes/large", "/v1.56/networks/large"} {
		d.largeObjects("jane", 2*largeEntry)

		give, err := g.lookups.of("jane").take(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		if status, answer := send(t, server, "GET", path, "", asJane); status != http.StatusTooManyRequests || !strings.Contains(answer, string(CodeScopeLargeEntry)) || !strings.Contains(answer, "yorvogate: other requests of this scope's are decided on") {
			t.Errorf("%s without the slot: %d %.300s", path, status, answer)
		}

		if status, answer := send(t, server, "GET", "/v1.56/containers/jane-php-1/json", "", asJane); status != http.StatusOK {
			t.Errorf("a small object: %d %.300s", status, answer)
		}

		// Another scope's large object is as one that isn't there
		if status, answer := send(t, server, "GET", path, "", asBlog); status != http.StatusNotFound {
			t.Errorf("%s of another scope: %d %.300s", path, status, answer)
		}

		give()

		if status, answer := send(t, server, "GET", path, "", asJane); status != http.StatusOK {
			t.Errorf("%s with the slot free: %d %.300s", path, status, answer)
		}

		free(path)

		// However a decision ends
		d.largeObjects("blog", 2*largeEntry)

		if status, answer := send(t, server, "GET", path, "", asJane); status != http.StatusNotFound {
			t.Errorf("%s, not its own: %d %.300s", path, status, answer)
		}

		free(path + ", not its own")

		d.look(strings.TrimPrefix(path, "/v1.56"), `{"a":"`+strings.Repeat("a", 2*largeEntry))

		if status, _ := send(t, server, "GET", path, "", asJane); status != http.StatusInternalServerError {
			t.Errorf("%s, cut: %d", path, status)
		}

		free(path + ", cut")
	}
}

// A network's inspection looks its containers up, large ones too, and gives the slot back.
func TestANetworksLargeContainersAreLookedUpWithTheSlot(t *testing.T) {
	d := startDocker(t)
	server, g, _ := tokenGate(t, d)
	d.largeObjects("jane", 2*largeEntry)
	d.answers(`{"Name":"jane_default","Containers":{"large":{"Name":"large"}},"Labels":{"a":"<>&"}}`)

	status, answer := send(t, server, "GET", "/v1.56/networks/jane_default", "", asJane)
	if status != http.StatusOK || !strings.Contains(answer, `"large":{"Name":"large"}`) {
		t.Errorf("%d %.300s", status, answer)
	}

	// As Docker wrote it: escaped, each of these would be six bytes
	if !strings.Contains(answer, `"a":"<>&"`) {
		t.Errorf("its labels were written anew: %.300s", answer)
	}

	if len(g.lookups.taken) != 0 {
		t.Error("the slot is still taken")
	}
}

// What a decision keeps of a container, once made, is its name: a person may take long to approve it.
func TestADecisionKeepsNoLargeObject(t *testing.T) {
	s := &scoped{target: &object{ID: "1", Name: "large", Labels: map[string]string{"a": "b"}}, req: route.Request{Endpoint: &route.Endpoint{Name: "none"}}, scope: &scope.Scope{}}
	_, _ = s.decide(nil)

	if s.target.Name != "large" || s.target.ID != "1" || s.target.Labels != nil || s.target.inspection != nil {
		t.Errorf("kept: %+v", s.target)
	}
}

// What YorvoGate writes anew keeps "<", ">" and "&" as they came: in what clients get, and in what
// Docker gets.
func TestWhatsWrittenAnewIsntEscaped(t *testing.T) {
	const pad = "<>&"

	d := startDocker(t)
	server := gate(t, d, "sites")
	label := map[string]any{"com.docker.compose.project": "jane", "a": pad}

	for path, answer := range map[string]string{
		"/v1.56/networks/jane_default":                    `{"Containers":{},"Name":"` + pad + `"}`,
		"/v1.56/images/quire-sites/jane/php-prod/json":    `{"RepoTags":[],"Comment":"` + pad + `"}`,
		"/v1.56/images/quire-sites/jane/php-prod/history": `[{"Tags":null,"Comment":"` + pad + `"}]`,
		"/v1.56/info":    `{"ServerVersion":"` + pad + `"}`,
		"/v1.56/version": `{"Version":"` + pad + `","ApiVersion":"1.56"}`,
	} {
		d.answers(answer)

		if status, got := send(t, server, "GET", path, "", asJane); status != http.StatusOK || !strings.Contains(got, `"`+pad+`"`) {
			t.Errorf("%s: %d %.300s", path, status, got)
		}
	}

	for path, body := range map[string]map[string]any{
		"/v1.56/containers/create?name=jane-php-1": set(compose(), "Labels", label),
		"/v1.56/networks/create":                   set(composeNetwork(), "Labels", label),
		"/v1.56/volumes/create":                    {"Name": "jane_new", "Labels": label},
		"/v1.56/containers/jane-php-1/exec":        {"Cmd": []string{"echo", pad}},
	} {
		var sent strings.Builder

		encoder := json.NewEncoder(&sent)
		encoder.SetEscapeHTML(false)
		_ = encoder.Encode(body)

		before := d.count()
		if status, answer := send(t, server, "POST", path, sent.String(), asJane); status != http.StatusOK || d.count() != before+1 {
			t.Errorf("%s: %d %.300s", path, status, answer)

			continue
		}

		if got := d.last().body; !strings.Contains(got, `"`+pad+`"`) {
			t.Errorf("%s: Docker got %.600s", path, got)
		}
	}
}
