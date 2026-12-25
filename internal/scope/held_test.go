package scope

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Docker's DNS takes names in any case, so a name in another scope's longer prefix is that scope's
// in any case; a scope's own prefix still matches only as written.
func TestAnothersNamesInAnyCase(t *testing.T) {
	r, one, two := twoListeners(t, "")
	write(t, one, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	write(t, two, "jane-blog", scopeFile("jane-blog", "jane-blog", "quire-sites/jane/blog/"))
	reload(t, r)

	jane, blog := get(t, r, "one", "jane"), get(t, r, "two", "jane-blog")

	for name, want := range map[string][2]bool{
		"jane-blog-php-1": {false, true},
		"jane-BLOG-php-1": {false, false},
		"jane-Blog_data":  {false, false},
		"jane-blog-PHP-1": {false, true},
		"jane-WEB-1":      {true, false},
		"jane-blogger-1":  {true, false},
		"JANE-web-1":      {false, false},
		"Jane-blog-php-1": {false, false},
	} {
		if got := [2]bool{jane.Names(name), blog.Names(name)}; got != want {
			t.Errorf("%s: jane's, jane-blog's: %v, want %v", name, got, want)
		}
	}

	if jane.NamesContainer("0123456789ab_jane-BLOG-php-1") {
		t.Error("the name Compose gives a container it recreates")
	}
}

// One scope's files in two folders: while one isn't valid, what only it claimed stays the scope's.
func TestOneOfAScopesFilesTurnsInvalid(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	r, one, two := twoListeners(t, state)
	write(t, one, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	write(t, two, "jane", scopeFile("jane", "shop", "quire-sites/shop/"))
	reload(t, r)

	write(t, two, "jane", "{")
	reload(t, r)

	taker := scopeFile("bob", "shop", "quire-sites/bob/")
	write(t, one, "bob", taker)
	reload(t, r)

	refused := func(r *Registry, when string) {
		t.Helper()

		if _, err := r.Store("one").Get("bob"); err == nil || !strings.Contains(err.Error(), `"shop-"`) {
			t.Errorf("%s: bob took jane's prefix: %v", when, err)
		}
	}
	refused(r, "one file invalid")

	if get(t, r, "one", "jane").Names("shop-web-1") {
		t.Error("the valid file grants what only the other one says")
	}

	folders := []Folder{{Listener: "one", Dir: one}, {Listener: "two", Dir: two, Tokenless: true}}
	again := NewRegistry(folders, state)
	reload(t, again)
	refused(again, "after a restart")

	// The other file's folder missing at a start, as good as its file invalid
	if err := os.Rename(two, two+".away"); err != nil {
		t.Fatal(err)
	}

	away := NewRegistry(folders, state)
	reload(t, away)
	refused(away, "its folder missing")

	// Its file gone, what only it claimed is free
	if err := os.Rename(two+".away", two); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(filepath.Join(two, "jane.json")); err != nil {
		t.Fatal(err)
	}

	reload(t, again)

	if !get(t, again, "one", "bob").Names("shop-web-1") {
		t.Error("the file gone, and bob still can't have its prefix")
	}
}

// A state file that couldn't be written is written at a later read, though no scope file changed; the
// same failure reads the same each time.
func TestAFailedStateWriteIsTriedAgain(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes anywhere")
	}

	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	r, one, _ := twoListeners(t, state)
	mode := func(m os.FileMode) {
		t.Helper()

		if err := os.Chmod(dir, m); err != nil {
			t.Fatal(err)
		}
	}

	mode(0o500)
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	write(t, one, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	reload(t, r)

	first := r.StateProblem()
	if first == nil {
		t.Fatal("a folder that can't be written")
	}

	reload(t, r)

	if again := r.StateProblem(); again == nil || again.Error() != first.Error() {
		t.Errorf("the same failure reads %q, then %q", first, again)
	}

	mode(0o700)
	reload(t, r)

	if content, err := os.ReadFile(state); err != nil || !strings.Contains(string(content), `"jane-"`) || r.StateProblem() != nil {
		t.Errorf("writable again, and not written: %s, %v, %v", content, err, r.StateProblem())
	}
}

// The same, when a scope file did change, though not what it claims.
func TestAFailedStateWriteIsTriedAgainWithAChange(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes anywhere")
	}

	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	r, one, _ := twoListeners(t, state)

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	content := scopeFile("jane", "jane", "quire-sites/jane/")
	write(t, one, "jane", content)
	reload(t, r)

	if r.StateProblem() == nil {
		t.Fatal("a folder that can't be written")
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	write(t, one, "jane", content+"\n")
	reload(t, r)

	if written, err := os.ReadFile(state); err != nil || !strings.Contains(string(written), `"jane-"`) || r.StateProblem() != nil {
		t.Errorf("writable again, and not written: %s, %v, %v", written, err, r.StateProblem())
	}
}

// A change of only a scope's owner is kept in the state file; a change of nothing it claims doesn't
// write the file again.
func TestTheStateFileFollowsTheOwner(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	r, one, two := twoListeners(t, state)
	content := scopeFile("jane", "jane", "quire-sites/jane/")
	write(t, one, "jane", content)
	reload(t, r)

	info := func() os.FileInfo {
		t.Helper()

		i, err := os.Stat(state)
		if err != nil {
			t.Fatal(err)
		}

		return i
	}

	// (each write is a new file renamed over it)
	before := info()

	write(t, one, "jane", content+"\n")
	reload(t, r)

	if !os.SameFile(before, info()) {
		t.Error("written again, with the same claims")
	}

	changed := strings.Replace(content, `"value": "jane"`, `"value": "jane-two"`, 1)
	if changed == content {
		t.Fatal("the owner isn't where this test changes it")
	}

	write(t, one, "jane", changed)
	reload(t, r)

	if os.SameFile(before, info()) {
		t.Error("the new owner isn't written")
	}

	// After a restart, with its file half-written: the scope still has its new owner, and no other
	// scope can take it
	write(t, one, "jane", changed[:len(changed)/2])
	write(t, two, "bob", strings.Replace(scopeFile("bob", "bob", "quire-sites/bob/"), `"value": "bob"`, `"value": "jane-two"`, 1))

	again := NewRegistry([]Folder{{Listener: "one", Dir: one}, {Listener: "two", Dir: two, Tokenless: true}}, state)
	reload(t, again)

	if _, err := again.Store("two").Get("bob"); err == nil || !strings.Contains(err.Error(), "is scope jane's already") {
		t.Errorf("the new owner isn't held after a restart: %v", err)
	}
}

// yorvogate check never writes the state file, whatever a read before said.
func TestAReadOnlyRegistryNeverWrites(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	r, one, _ := twoListeners(t, state)
	r.ReadOnly()
	write(t, one, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	reload(t, r)
	reload(t, r)

	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("written: %v", err)
	}
}
