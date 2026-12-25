package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yorvolabs/yorvogate/internal/route"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

// teamScope is a third scope with an owner key of its own, beside jane's and ci's.
const teamScope = `{"version": 1, "token_sha256": "` + "7171717171717171717171717171717171717171717171717171717171717171" + `", "owner": {"label": "example.team", "value": "blue"}, "prefixes": ["blue-"], "images": ["blue/"]}`

var (
	ofTeamToo = map[string]string{"com.docker.compose.project": "jane", "example.team": "blue"}
	ofThree   = map[string]string{"com.docker.compose.project": "jane", "example.ci.job": "job-7", "example.team": "blue"}
)

const addedID = "3333000000000000000000000000000000000000000000000000000000000021"

// ownedLists are the lists that show a scope its own, and what each object there is called.
var ownedLists = map[string]string{"container": "/v1.56/containers/json?all=1", "network": "/v1.56/networks", "volume": "/v1.56/volumes"}

// addObjects gives the fake Docker more of each kind.
func (d *docker) addObjects(objects ...fakeObject) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.extra = append(d.extra, objects...)
	d.extraNetworks = append(d.extraNetworks, objects...)
	d.extraVolumes = append(d.extraVolumes, objects...)
}

func names(t *testing.T, answer string) []string {
	t.Helper()

	var list []struct{ Name string }
	if strings.HasPrefix(answer, "{") {
		var volumes struct{ Volumes []struct{ Name string } }
		if err := json.Unmarshal([]byte(answer), &volumes); err != nil {
			t.Fatalf("%v: %s", err, answer)
		}

		list = volumes.Volumes
	} else if err := json.Unmarshal([]byte(answer), &list); err != nil {
		t.Fatalf("%v: %s", err, answer)
	}

	var names []string
	for _, o := range list {
		names = append(names, o.Name)
	}

	return names
}

// A list leaves out what another scope's label also marks, and passes on the scope's own as Docker
// wrote it, whatever Docker writes there.
func TestAListLeavesOutWhatAnotherScopeOwnsToo(t *testing.T) {
	d := startDocker(t)
	own := fakeObject{addedID, "jane-listed-1", ofJane}
	d.addObjects(own, fakeObject{"1" + addedID[1:], "jane-shared-1", ofBoth})
	server := gate(t, d, "sites")

	for kind, path := range ownedLists {
		status, answer := send(t, server, "GET", path, "", asJane)
		if status != http.StatusOK {
			t.Fatalf("%s: %d %s", kind, status, answer)
		}

		got := names(t, answer)
		if !slices.Contains(got, own.name) || slices.Contains(got, "jane-shared-1") || slices.Contains(got, "jane_both") {
			t.Errorf("%s: listed %v", kind, got)
		}

		if !strings.Contains(answer, own.listed()) {
			t.Errorf("%s: not as Docker wrote it: %s", kind, answer)
		}
	}

	if _, answer := send(t, server, "GET", ownedLists["volume"], "", asJane); !strings.HasSuffix(answer, `],"Warnings":null}`) {
		t.Errorf("the rest of a volume list: %s", answer)
	}
}

// An answer that isn't a list is Docker's own (an error), or YorvoGate's error, never half a list.
func TestAListThatIsntOne(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	for _, c := range []struct {
		name, path string
		status     int
		answer     string
		want       int
		same       bool
	}{
		{"Docker's error", "/v1.56/networks", http.StatusBadRequest, `{"message":"invalid filter 'x'"}`, http.StatusBadRequest, true},
		{"Docker's error, volumes", "/v1.56/volumes", http.StatusInternalServerError, `{"message":"no"}`, http.StatusInternalServerError, true},
		{"nothing", "/v1.56/networks", http.StatusOK, `null`, http.StatusOK, true},
		{"no volumes", "/v1.56/volumes", http.StatusOK, `{"Volumes":null,"Warnings":["w"]}`, http.StatusOK, true},
		{"empty", "/v1.56/containers/json", http.StatusOK, `[]`, http.StatusOK, true},
		{"an object", "/v1.56/containers/json", http.StatusOK, `{"a":1}`, http.StatusBadGateway, false},
		{"a list of volumes", "/v1.56/volumes", http.StatusOK, `[]`, http.StatusBadGateway, false},
		{"volumes that aren't a list", "/v1.56/volumes", http.StatusOK, `{"Volumes":1}`, http.StatusBadGateway, false},
		{"cut short", "/v1.56/networks", http.StatusOK, `[{"Labels":{"com.docker.compose.project":"jane"}}`, http.StatusBadGateway, false},
		{"volumes cut short", "/v1.56/volumes", http.StatusOK, `{"Volumes":[]`, http.StatusBadGateway, false},
		{"labels that aren't", "/v1.56/networks", http.StatusOK, `[{"Labels":[]}]`, http.StatusBadGateway, false},
		{"no labels", "/v1.56/networks", http.StatusOK, `[{"Name":"other"}]`, http.StatusOK, false},
	} {
		d.mu.Lock()
		d.listStatus, d.listAnswer = c.status, c.answer
		d.mu.Unlock()

		status, answer := send(t, server, "GET", c.path, "", asJane)
		if status != c.want || c.same && answer != c.answer || strings.Contains(answer, `"other"`) {
			t.Errorf("%s: %d %s", c.name, status, answer)
		}
	}
}

// janeLists is a list's decision as jane, whose own answer filters are tried alone.
func janeLists(t *testing.T, endpoint string) *scoped {
	t.Helper()

	return &scoped{
		scope: &scope.Scope{Name: "jane", Owner: scope.Label{Key: "com.docker.compose.project", Value: "jane"}},
		req:   route.Request{Endpoint: &route.Endpoint{Name: endpoint}},
	}
}

// A list is read as it comes: a long one passes though it's over the bound of one entry, and one entry
// over it is refused.
func TestAListIsBoundedByEntry(t *testing.T) {
	old := maxEntry
	maxEntry = 64 << 10

	defer func() { maxEntry = old }()

	entry := `{"Name":"jane_x","Labels":{"com.docker.compose.project":"jane"},"Pad":"` + strings.Repeat("a", 1000) + `"}`
	long := strings.TrimSuffix(strings.Repeat(entry+",", 500), ",")

	kept, err := filtered(janeLists(t, "network.list").ownFrom, strings.NewReader("["+long+"]"))
	if err != nil || kept != "["+long+"]" {
		t.Errorf("a list of %d bytes: %d kept, %v", len(long), len(kept), err)
	}

	kept, err = filtered(janeLists(t, "volume.list").ownVolumesFrom, strings.NewReader(`{"Volumes":[`+long+`],"Warnings":[]}`))
	if err != nil || kept != `{"Volumes":[`+long+`],"Warnings":[]}` {
		t.Errorf("a volume list of %d bytes: %d kept, %v", len(long), len(kept), err)
	}

	for endpoint, before := range map[string]string{"network.list": `[{"Pad":"`, "volume.list": `{"Volumes":[{"Pad":"`} {
		s := janeLists(t, endpoint)
		filter := s.ownFrom

		if endpoint == "volume.list" {
			filter = s.ownVolumesFrom
		}

		huge := &countedReader{r: io.MultiReader(strings.NewReader(before), strings.NewReader(strings.Repeat("a", 1<<20)), strings.NewReader(`"}]`))}
		if _, err := filtered(filter, huge); codeOf(err, "") != CodeAnswerTooLarge {
			t.Errorf("%s: an entry over the bound: %v", endpoint, err)
		}

		if huge.n > maxEntry+64<<10 {
			t.Errorf("%s: read %d bytes of an entry over the bound", endpoint, huge.n)
		}
	}
}

// planted are more than 16 MiB of objects that two scopes' labels mark, in entries of about 1 MiB.
func planted() []fakeObject {
	labels := maps.Clone(ofBoth)
	labels["example.padding"] = strings.Repeat("p", 1<<20)

	var objects []fakeObject
	for i := range 20 {
		objects = append(objects, fakeObject{fmt.Sprintf("4444%060d", i), fmt.Sprintf("jane-planted-%d", i), labels})
	}

	return objects
}

// However much one scope makes with another's label on it, the other still prunes its own, is told
// its counts, and the operator its status.
func TestOneScopeCantFailAnothersLookups(t *testing.T) {
	d, server, _ := pruneGate(t)
	d.addObjects(append(planted(), fakeObject{addedID, "jane-own-1", ofJane})...)

	for _, kind := range []string{"containers", "networks", "volumes"} {
		before := d.count()
		status, answer := send(t, server, "POST", "/v1.56/"+kind+"/prune", "", asJane)
		if status != http.StatusOK || d.count() != before+1 {
			t.Errorf("%s: %d %.200s", kind, status, answer)

			continue
		}

		if got := d.lastFilters(t)["label!"]; !slices.Equal(got, []string{"example.ci.job=job-7"}) {
			t.Errorf("%s: skipped %v", kind, got)
		}
	}

	status, answer := send(t, server, "GET", "/v1.56/info", "", asJane)
	if status != http.StatusOK || !strings.Contains(answer, `"Containers":1,`) {
		t.Errorf("counts: %d %.300s", status, answer)
	}

	taken := 0
	if err := NewDocker(d.socket).list(t.Context(), "1.56", "volume", "", nil, func(listed) { taken++ }); err != nil || taken != 21 {
		t.Errorf("every volume: %d, %v", taken, err)
	}
}

// longList has the fake Docker answer a client's list with n of jane's entries of about size bytes,
// written as they're read, and then end.
func (d *docker) longList(n, size int, end string) {
	entry := `{"Name":"jane_x","Labels":{"com.docker.compose.project":"jane"},"Pad":"` + strings.Repeat("a", size) + `"}`

	d.mu.Lock()
	defer d.mu.Unlock()

	d.listWriter = func(w io.Writer) {
		for i := range n {
			before := ","
			if i == 0 {
				before = "["
			}

			if _, err := io.WriteString(w, before+entry); err != nil {
				return
			}
		}

		_, _ = io.WriteString(w, end)
	}
}

// A list its client doesn't read isn't held: the gate reads Docker's only as far as the client does.
func TestAnUnreadListIsntHeld(t *testing.T) {
	d := startDocker(t)
	d.longList(20000, 1000, "]")
	server := gate(t, d, "sites")

	var before, after runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&before)

	var answers []*http.Response

	for range 8 {
		req, _ := http.NewRequest("GET", server.URL+"/v1.56/networks", nil)
		for k, v := range asJane {
			req.Header.Set(k, v)
		}

		res, err := (&http.Client{Transport: &http.Transport{}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}

		defer res.Body.Close()

		answers = append(answers, res)
	}

	// Long enough for a gate that holds the lists to have read them
	time.Sleep(time.Second)
	runtime.GC()
	runtime.ReadMemStats(&after)

	held := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("%d KiB held for 8 unread lists of 20 MB", held>>10)

	if held > 16<<20 {
		t.Errorf("%d MiB held for 8 unread lists of 20 MB", held>>20)
	}

	// And read, one is whole
	var list []json.RawMessage
	if err := json.NewDecoder(answers[0].Body).Decode(&list); err != nil || len(list) != 20000 {
		t.Errorf("%d entries, %v", len(list), err)
	}
}

// A fault once a list's answer has started reaches the client as an error, never as the list's end.
func TestAListCutShortIsAnError(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	for name, end := range map[string]string{"cut short": "", "in an entry": `,{"Name":`, "no list after all": "}", "labels that aren't": `,{"Labels":[]}]`} {
		d.longList(200, 1000, end)

		req, _ := http.NewRequest("GET", server.URL+"/v1.56/networks", nil)
		for k, v := range asJane {
			req.Header.Set(k, v)
		}

		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}

		read, err := io.ReadAll(res.Body)
		_ = res.Body.Close()

		if err == nil {
			t.Errorf("%s: %d, %d bytes read as a whole answer", name, res.StatusCode, len(read))
		}
	}

	// One that's short enough to be read before it's answered is YorvoGate's error
	d.longList(2, 100, "")

	if status, answer := send(t, server, "GET", "/v1.56/networks", "", asJane); status != http.StatusBadGateway || !strings.Contains(answer, "yorvogate: ") {
		t.Errorf("%d %s", status, answer)
	}
}

// Docker may take as long as it needs for a list, while it sends something.
func TestALookupWaitsForAListThatComes(t *testing.T) {
	old := listStall
	listStall = 200 * time.Millisecond

	defer func() { listStall = old }()

	silent := make(chan struct{})
	socket := filepath.Join(t.TempDir(), "docker.sock")

	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "volumes") {
			<-silent
		}

		_, _ = io.WriteString(w, `[{"Id":"1"}`)

		for range 10 {
			_ = http.NewResponseController(w).Flush()
			time.Sleep(50 * time.Millisecond)

			_, _ = io.WriteString(w, `,{"Id":"2"}`)
		}

		if strings.Contains(r.URL.Path, "networks") {
			_ = http.NewResponseController(w).Flush()
			<-silent
		}

		_, _ = io.WriteString(w, `]`)
	})}

	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	defer close(silent)

	n := 0
	if err := NewDocker(socket).list(t.Context(), "1.56", "container", "", nil, func(listed) { n++ }); err != nil || n != 11 {
		t.Errorf("a slow list: %d entries, %v", n, err)
	}

	if err := NewDocker(socket).list(t.Context(), "1.56", "network", "", nil, func(listed) {}); err == nil {
		t.Error("a list that stopped coming was waited for")
	}

	if err := NewDocker(socket).list(t.Context(), "1.56", "volume", "", nil, func(listed) {}); err == nil {
		t.Error("a list that never came was waited for")
	}
}

// pruneGate is a gate before a Docker that has only what the test adds, and the gate's log.
func pruneGate(t *testing.T) (*docker, *httptest.Server, *logChecker) {
	t.Helper()

	d := startDocker(t)
	d.onlyExtra = true
	logger, lines := checkedLog(t)

	return d, gateLogging(t, d, "sites", logger), lines
}

func log(lines *logChecker) string { return strings.Join(lines.Lines(), "\n") }

// lastFilters are the filters of the last request the fake Docker got.
func (d *docker) lastFilters(t *testing.T) map[string][]string {
	t.Helper()

	query, _ := url.ParseQuery(d.last().query)

	var filters map[string][]string
	if err := json.Unmarshal([]byte(query.Get("filters")), &filters); err != nil {
		t.Fatal(err)
	}

	return filters
}

// A prune never reaches what another scope's label also marks: Docker skips it by that label when one
// is on all of them, and otherwise nothing is pruned.
func TestAPruneSparesWhatAnotherScopeOwnsToo(t *testing.T) {
	ci, team := "example.ci.job=job-7", "example.team=blue"

	for _, c := range []struct {
		name    string
		objects []map[string]string
		filters string
		// The label Docker skips by ("" for none), or the refusal
		skips   string
		refused string
	}{
		{"one more owner", []map[string]string{ofBoth}, "", ci, ""},
		{"one more owner, of several objects", []map[string]string{ofBoth, ofJane, ofBoth}, "", ci, ""},
		{"a filter that hides it", []map[string]string{ofBoth}, `{"until":["1h"],"label":["x=y"]}`, ci, ""},
		{"two more owners of one object", []map[string]string{ofThree}, "", ci, ""},
		{"one common owner, listed first", []map[string]string{ofBoth, ofThree}, "", ci, ""},
		{"one common owner, listed last", []map[string]string{ofThree, ofTeamToo}, "", team, ""},
		{"no common owner", []map[string]string{ofBoth, ofTeamToo}, "", "", "no one label has Docker leave them all out"},
		{"no common owner of three", []map[string]string{ofThree, ofBoth, ofTeamToo}, "", "", "no one label has Docker leave them all out"},
		{"the request's own label!", []map[string]string{ofBoth}, `{"label!":["keep"]}`, "", "beside the request's own label! filter"},
		{"the request's own LABEL!, the older form", []map[string]string{ofBoth}, `{"LABEL!":{"keep":true}}`, "", "beside the request's own label! filter"},
	} {
		for _, kind := range []string{"container", "network", "volume"} {
			d, server, lines := pruneGate(t)

			for i, labels := range c.objects {
				d.addObjects(fakeObject{string(rune('a'+i)) + addedID[1:], "jane-x-" + string(rune('1'+i)), labels})
			}

			// Docker's volume prune has no until
			given, until := c.filters, []string{"1h"}
			if kind == "volume" {
				given, until = strings.Replace(given, `"until":["1h"],`, "", 1), nil
			}

			query := ""
			if given != "" {
				query = "?filters=" + url.QueryEscape(given)
			}

			before := d.count()
			status, answer := send(t, server, "POST", "/v1.56/"+kind+"s/prune"+query, "", asJane)

			if c.refused != "" {
				m := message(t, answer)
				if status != http.StatusForbidden || !strings.Contains(m, "yorvogate: "+kind+".prune: ") || !strings.Contains(m, c.refused) || d.count() != before {
					t.Errorf("%s, %s: %d %s, %d requests reached Docker", c.name, kind, status, answer, d.count()-before)
				}

				// Not whose, nor which: only the operator's log says
				for _, said := range []string{"jane-x-", "job-7", "blue", "scope ci", "scope team"} {
					if strings.Contains(answer, said) {
						t.Errorf("%s, %s: the answer says %q: %s", c.name, kind, said, answer)
					}
				}
			} else {
				if status != http.StatusOK || d.count() != before+1 {
					t.Fatalf("%s, %s: %d %s", c.name, kind, status, answer)
				}

				f := d.lastFilters(t)
				if !slices.Equal(f["label!"], []string{c.skips}) || !slices.Contains(f["label"], "com.docker.compose.project=jane") {
					t.Errorf("%s, %s: forwarded %v", c.name, kind, f)
				}

				if c.filters != "" && (!slices.Contains(f["label"], "x=y") || !slices.Equal(f["until"], until)) {
					t.Errorf("%s, %s: the request's filters: %v", c.name, kind, f)
				}
			}

			if l := log(lines); !strings.Contains(l, `"other_owners_objects":["jane-x-`) || !strings.Contains(l, `"other_owners_total":`) {
				t.Errorf("%s, %s: not logged: %s", c.name, kind, l)
			}
		}
	}
}

// With nothing another scope owns too, a prune is as it was: the scope's label, and the request's own
// filters, label! included.
func TestAPruneOfItsOwnAloneIsForwardedAsAsked(t *testing.T) {
	for _, kind := range []string{"container", "network", "volume"} {
		d, server, lines := pruneGate(t)
		d.addObjects(fakeObject{addedID, "jane-x-1", ofJane})

		status, answer := send(t, server, "POST", "/v1.56/"+kind+"s/prune?filters="+url.QueryEscape(`{"label!":["keep","also"]}`), "", asJane)
		if f := d.lastFilters(t); status != http.StatusOK || !slices.Equal(f["label!"], []string{"keep", "also"}) || !slices.Equal(f["label"], []string{"com.docker.compose.project=jane"}) {
			t.Errorf("%s: %d %s, forwarded %v", kind, status, answer, f)
		}

		if strings.Contains(log(lines), "other_owners") {
			t.Errorf("%s: logged: %s", kind, log(lines))
		}
	}
}

// When Docker can't say what a prune would reach, nothing is pruned.
func TestAPruneThatCantBeCheckedIsntForwarded(t *testing.T) {
	d, server, _ := pruneGate(t)
	before := d.count()

	d.mu.Lock()
	d.down = true
	d.mu.Unlock()

	if status, answer := send(t, server, "POST", "/v1.56/volumes/prune", "", asJane); status < 500 || d.count() != before {
		t.Errorf("%d %s", status, answer)
	}
}

// Nor is one whose lookup fails while Docker would still prune.
func TestAPruneWhoseLookupFailsIsntForwarded(t *testing.T) {
	d, server, _ := pruneGate(t)

	for _, c := range []struct {
		name   string
		status int
		answer string
	}{
		{"an error", http.StatusInternalServerError, `{"message":"no"}`},
		{"not found", http.StatusNotFound, `{"message":"no"}`},
		{"cut short", http.StatusOK, `[{"Id":"1","Labels":{"com.docker.compose.project":"jane"}}`},
		{"volumes cut short", http.StatusOK, `{"Volumes":[{"Name":"1","Labels":{"com.docker.compose.project":"jane"}}`},
	} {
		d.mu.Lock()
		d.lookupStatus, d.lookupAnswer = c.status, c.answer
		d.mu.Unlock()

		for _, kind := range []string{"containers", "networks", "volumes"} {
			before := d.count()
			if status, answer := send(t, server, "POST", "/v1.56/"+kind+"/prune", "", asJane); status < 500 || d.count() != before {
				t.Errorf("%s, %s: %d %s, %d forwarded", c.name, kind, status, answer, d.count()-before)
			}
		}
	}

	// And it's the lookup that held them back
	d.mu.Lock()
	d.lookupStatus = 0
	d.mu.Unlock()

	if status, answer := send(t, server, "POST", "/v1.56/volumes/prune", "", asJane); status != http.StatusOK {
		t.Errorf("once Docker lists again: %d %s", status, answer)
	}
}

// A scope's own container counts leave out what another scope's label also marks.
func TestCountsAreOfItsOwnAlone(t *testing.T) {
	counted := func(objects ...fakeObject) float64 {
		d := startDocker(t)
		d.addObjects(objects...)

		_, answer := send(t, gate(t, d, "sites"), "GET", "/v1.56/info", "", asJane)

		var info map[string]any
		if err := json.Unmarshal([]byte(answer), &info); err != nil {
			t.Fatal(err)
		}

		return info["Containers"].(float64)
	}

	usual := counted()
	if got := counted(fakeObject{addedID, "jane-x-1", ofBoth}); got != usual {
		t.Errorf("another scope's too: %v containers, want %v", got, usual)
	}

	if got := counted(fakeObject{addedID, "jane-x-1", ofJane}); got != usual+1 {
		t.Errorf("one more of its own: %v containers, want %v", got, usual+1)
	}
}

// An object a scope made and labelled for a scope that isn't there yet is its own until that scope's
// file is valid, and no scope's from then on: neither lists it nor prunes it, and the operator sees it
// in the maker's status. (What a scope may label isn't limited to keys no scope uses: a Compose
// project is created by a scope whose own key is another.)
func TestAnObjectLabelledForAScopeToCome(t *testing.T) {
	d := startDocker(t)
	d.onlyExtra = true
	trusted, sites, folder, scan := statusGateOn(t, d)
	first := map[string]string{"X-YorvoGate-Scope": "ci-1", "X-YorvoGate-Token": "one"}

	secretSum := func(secret string) string {
		sum := sha256.Sum256([]byte(secret))

		return hex.EncodeToString(sum[:])
	}

	ciFile := func(name, secret string) string {
		return `{"version": 1, "token_sha256": "` + secretSum(secret) + `", "owner": {"label": "example.ci.job", "value": "` + name + `"}, "prefixes": ["` + name + `-", "` + name + `_"]}`
	}

	write := func(name, file string) string {
		sum := writeAtomically(t, folder, name, file)
		scan()

		return sum
	}

	sum := write("ci-1", ciFile("ci-1", "one"))

	if code, answer := send(t, sites, "POST", "/v1.56/volumes/create", `{"Name":"ci-1_app","Labels":{"example.ci.job":"ci-1","com.docker.compose.project":"app"}}`, first); code != http.StatusOK {
		t.Fatalf("a Compose project of a scope with another key: %d %s", code, answer)
	}

	made := fakeObject{"ci-1_app", "ci-1_app", map[string]string{"example.ci.job": "ci-1", "com.docker.compose.project": "app"}}
	d.addObjects(made)

	if _, answer := send(t, sites, "GET", "/v1.56/volumes", "", first); !slices.Contains(names(t, answer), "ci-1_app") {
		t.Errorf("before, its own: %s", answer)
	}

	write("app", `{"version": 1, "token_sha256": "`+secretSum("two")+`", "owner": {"label": "com.docker.compose.project", "value": "app"}, "prefixes": ["app-", "app_"]}`)

	for name, as := range map[string]map[string]string{"ci-1": first, "app": {"X-YorvoGate-Scope": "app", "X-YorvoGate-Token": "two"}} {
		if _, answer := send(t, sites, "GET", "/v1.56/volumes", "", as); len(names(t, answer)) != 0 {
			t.Errorf("after, %s lists %s", name, answer)
		}

		if code, answer := send(t, sites, "POST", "/v1.56/volumes/prune", "", as); code != http.StatusOK || len(d.lastFilters(t)["label!"]) != 1 {
			t.Errorf("after, %s prunes: %d %s, forwarded %v", name, code, answer, d.lastFilters(t))
		}
	}

	_, a := status(t, trusted, "/_yorvogate/v1/scopes/ci-1?listener=sites&sha256="+sum)
	if want := (Taken{Kind: "volume", Name: "ci-1_app", Owner: "scope app"}); !slices.Contains(a.Taken, want) {
		t.Errorf("taken: %+v, want %+v among them", a.Taken, want)
	}
}

// selectsByOwner are the functions of this package that read a scope's owner label, or have Docker
// select by it. Docker matches an object that has the label whatever others it has, so each is
// reviewed: what it does about an object another scope's label also marks, and the test of it.
var selectsByOwner = map[string]string{
	"createContainer": "writes it on a volume a mount creates",
	"ownLabels":       "asks for it on what's created; another scope's is refused (labels_test.go)",
	"ownerLabel":      "the filter's value",
	"filterOwn":       "its callers: listOwn, listOwnVolumes (TestAListLeavesOutWhatAnotherScopeOwnsToo), pruneOwn",
	"pruneOwn":        "TestAPruneSparesWhatAnotherScopeOwnsToo",
	"counts":          "TestCountsAreOfItsOwnAlone",
	"warning":         "a Taken's owner, not the scope's label (taken_test.go)",
	"WithdrawnFrom":   "leaves out what another scope's label also marks (TestWhatWasWithdrawnIsListed)",
	"pass":            "removableBy (TestARemovalRemovesExactlyTheScopes)",
}

// A function that reads the owner label, or filters by it, is one that was reviewed.
func TestWhatSelectsByTheOwnerLabelIsReviewed(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	reads, filters := map[string]bool{}, map[string]bool{}

	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		f, err := parser.ParseFile(gotoken.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}

		for _, decl := range f.Decls {
			in := "a declaration in " + name
			if fn, ok := decl.(*ast.FuncDecl); ok {
				in = fn.Name.Name
			}

			ast.Inspect(decl, func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok {
					switch s.Sel.Name {
					case "Owner", "ownerLabel":
						reads[in] = true
					case "filterOwn":
						filters[in] = true
					}
				}

				return true
			})
		}
	}

	if got, want := slices.Sorted(maps.Keys(reads)), slices.Sorted(maps.Keys(selectsByOwner)); !slices.Equal(got, want) {
		t.Errorf("the owner label is read in %v, reviewed in %v", got, want)
	}

	if got := slices.Sorted(maps.Keys(filters)); !slices.Equal(got, []string{"listOwn", "listOwnVolumes", "pruneOwn"}) {
		t.Errorf("filterOwn is called by %v", got)
	}
}
