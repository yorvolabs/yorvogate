package scope

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A state file as a later release could write it: fields this build doesn't know, beside the
// file's own, a scope's claims, and its owner, some of them nested.
const laterState = `{"version": 2, "added": {"a": [1, {"b": null}], "c": "d"},
	"scopes": {
		"jane": {"owner": {"label": "com.docker.compose.project", "value": "jane", "since": "2027-01-01"},
			"prefixes": ["jane-", "jane_"], "images": ["quire-sites/jane/"], "ports": [80, {"udp": [53]}]},
		"x": {"owner": {"label": "com.docker.compose.project", "value": "x"}, "prefixes": ["x-"], "volumes": {"x_data": true}}
	}}`

// compact is a JSON value without its spaces, to compare one as written with one as read.
func compact(t *testing.T, raw json.RawMessage) string {
	t.Helper()

	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}

	return b.String()
}

// member is the JSON value at path in content: each step a member's name.
func member(t *testing.T, content []byte, path ...string) json.RawMessage {
	t.Helper()

	value := json.RawMessage(content)
	for _, name := range path {
		var members map[string]json.RawMessage
		if err := json.Unmarshal(value, &members); err != nil {
			t.Fatalf("%v: %v", path, err)
		}

		value = members[name]
	}

	return value
}

// A build rolled back to keeps a later release's fields and writes them back as they were, so the
// later release finds them again when it's back; and it says which they are.
func TestAStateFileKeepsALaterReleasesFields(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(t.TempDir(), "state.json")
	write(t, dir, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	write(t, dir, "x", "{")

	if err := os.WriteFile(state, []byte(laterState), 0o600); err != nil {
		t.Fatal(err)
	}

	r := NewRegistry([]Folder{{Listener: "sites", Dir: dir}}, state)
	reload(t, r)

	want := []string{"added", "scopes.jane.owner.since", "scopes.jane.ports", "scopes.x.volumes"}
	if got := r.StateKept(); !slices.Equal(got, want) || r.StateProblem() != nil {
		t.Errorf("kept %q (%v), want %q", got, r.StateProblem(), want)
	}

	// A new scope: the claims held change, and the file is written again
	write(t, dir, "bob", scopeFile("bob", "bob", "quire-sites/bob/"))
	reload(t, r)

	content, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range [][]string{{"added"}, {"scopes", "jane", "owner", "since"}, {"scopes", "jane", "ports"}, {"scopes", "x", "volumes"}} {
		if got, was := member(t, content, path...), member(t, []byte(laterState), path...); got == nil || compact(t, got) != compact(t, was) {
			t.Errorf("%v written as %s, was %s", path, got, was)
		}
	}

	if member(t, content, "scopes", "bob") == nil {
		t.Errorf("bob's claims aren't written: %s", content)
	}

	// As written, it's read the same: the claims, and what's kept
	held, _, extra, err := readState(state)
	if err != nil || !slices.Equal(extra.Names(), want) || !slices.Equal(held["jane"].Prefixes, []string{"jane-", "jane_"}) || held["x"].Owner.Value != "x" {
		t.Errorf("read again: %v, %q, %+v", err, extra.Names(), held)
	}

	// A scope whose file goes takes what was kept for it along, and it doesn't come back with a new
	// file of that name
	_ = os.Remove(filepath.Join(dir, "x.json"))
	reload(t, r)
	write(t, dir, "x", scopeFile("x", "x", "quire-sites/x/"))
	reload(t, r)

	content, _ = os.ReadFile(state)
	if member(t, content, "scopes", "x", "volumes") != nil || slices.Contains(r.StateKept(), "scopes.x.volumes") {
		t.Errorf("x's field stays after its file went: %s", content)
	}

	if member(t, content, "added") == nil {
		t.Errorf("the file's own field went with x: %s", content)
	}
}

// What a state file holds that this build doesn't know never changes a decision: a scope gets no
// name, image or label beyond its own file, and what the claims it knows reserve is all that's
// reserved.
func TestFieldsAStateFileKeepsNeverGrant(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	write(t, dir, "x", "{")

	known := `{"version": 2, "scopes": {
		"jane": {"owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"], "images": ["quire-sites/jane/"]},
		"x": {"owner": {"label": "com.docker.compose.project", "value": "x"}, "prefixes": ["jane-x-"]}}}`
	later := `{"version": 2, "grants": {"jane": ["other-", "quire-sites/"]}, "prefixes": ["other-"],
		"scopes": {
		"jane": {"owner": {"label": "com.docker.compose.project", "value": "jane", "also": "other"}, "prefixes": ["jane-"], "images": ["quire-sites/jane/"],
			"more_prefixes": ["other-"], "more_images": ["quire-sites/"], "release": ["jane-x-"]},
		"x": {"owner": {"label": "com.docker.compose.project", "value": "x"}, "prefixes": ["jane-x-"], "released": true}}}`

	answer := func(content string) string {
		state := filepath.Join(t.TempDir(), "state.json")
		if err := os.WriteFile(state, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		r := NewRegistry([]Folder{{Listener: "sites", Dir: dir}}, state)
		reload(t, r)

		jane := get(t, r, "sites", "jane")
		got := []bool{
			jane.Names("other-1"), jane.NamesContainer("other-1"), jane.OwnsImage("quire-sites/other/php"),
			jane.OwnedByAnother(map[string]string{"com.docker.compose.project": "other"}),
			// x reserves jane-x- names, not images
			jane.Names("jane-x-1"), jane.OwnsImage("quire-sites/jane/x/php"), jane.Names("jane-php-1"),
		}

		return string(must(json.Marshal(got)))
	}

	if got, want := answer(later), answer(known); got != want {
		t.Errorf("with fields this build doesn't know: %s, without: %s", got, want)
	}

	if got := answer(later); got != "[false,false,false,false,false,true,true]" {
		t.Errorf("jane: %s", got)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}

	return v
}
