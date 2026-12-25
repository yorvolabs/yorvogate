package scope

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func refusedFor(t *testing.T, r *Registry, listener, name, want string) {
	t.Helper()

	if _, invalid, _ := r.Store(listener).Scopes(); invalid[name] == nil || !strings.Contains(invalid[name].Error(), want) {
		t.Errorf("%s on %s: %v, want %q", name, listener, invalid[name], want)
	}
}

// One name with two owners in two folders: the owner held keeps the name, whichever file is newer, also
// while its own file can't be read; the other's prefixes aren't its.
func TestOneNameHasOneOwner(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	r, one, two := twoListeners(t, state)
	write(t, one, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	reload(t, r)

	write(t, two, "jane", scopeFile("mallory", "mal", "quire-sites/mal/"))
	reload(t, r)

	if s := get(t, r, "one", "jane"); s.Owner.Value != "jane" || s.NamesContainer("mal-web") {
		t.Errorf("jane: %+v", s)
	}

	refusedFor(t, r, "two", "jane", "owner: the scope jane has another owner (com.docker.compose.project=jane in "+filepath.Join(one, "jane.json")+")")

	// Her file broken: what's held for her still decides
	write(t, one, "jane", "{")
	reload(t, r)
	refusedFor(t, r, "two", "jane", "com.docker.compose.project=jane is held for it")

	// The same after a restart, by the state file
	again := NewRegistry([]Folder{{Listener: "one", Dir: one}, {Listener: "two", Dir: two, Tokenless: true}}, state)
	reload(t, again)
	refusedFor(t, again, "two", "jane", "is held for it")

	// Hers gone: the name is the other's
	_ = os.Remove(filepath.Join(one, "jane.json"))
	reload(t, r)

	if s := get(t, r, "two", "jane"); s.Owner.Value != "mallory" {
		t.Errorf("the name let go: %+v", s)
	}
}

// Two owners and none held: both are refused, whatever the order. The same owner in both is one scope.
func TestTwoNewOwnersOfOneNameAreBothRefused(t *testing.T) {
	r, one, two := twoListeners(t, "")
	write(t, one, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	write(t, two, "jane", scopeFile("mallory", "mal", "quire-sites/mal/"))
	reload(t, r)
	refusedFor(t, r, "one", "jane", "=mallory in "+two)
	refusedFor(t, r, "two", "jane", "=jane in "+one)

	write(t, two, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	reload(t, r)
	get(t, r, "one", "jane")
	get(t, r, "two", "jane")

	// A new owner in both, one file after the other: refused until the second says it too
	write(t, one, "jane", scopeFile("jane-new", "jane", "quire-sites/jane/"))
	reload(t, r)
	refusedFor(t, r, "one", "jane", "has another owner")
	write(t, two, "jane", scopeFile("jane-new", "jane", "quire-sites/jane/"))
	reload(t, r)

	if s := get(t, r, "one", "jane"); s.Owner.Value != "jane-new" {
		t.Errorf("both files changed: %+v", s)
	}
}

// A scope in one folder may change its owner.
func TestAScopesOwnerMayChange(t *testing.T) {
	r, one, _ := twoListeners(t, "")
	write(t, one, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	reload(t, r)
	write(t, one, "jane", scopeFile("jane-new", "jane", "quire-sites/jane/"))
	reload(t, r)

	if s := get(t, r, "one", "jane"); s.Owner.Value != "jane-new" {
		t.Errorf("%+v", s)
	}
}
