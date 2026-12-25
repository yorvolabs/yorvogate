package scope

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A folder that can't be read keeps its scopes and their claims, also when its files were to be parsed
// again; the others' changes are taken all the same.
func TestAnUnreadableFolderHoldsNoOther(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	r, one, two := twoListeners(t, state)
	write(t, one, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	write(t, one, "gone", scopeFile("gone", "gone", "quire-sites/gone/"))
	write(t, two, "kate", scopeFile("kate", "kate", "quire-sites/kate/"))
	reload(t, r)

	if r.Unread("one") || r.Unread("two") {
		t.Fatal("a folder unread")
	}

	away := two + ".away"
	if err := os.Rename(two, away); err != nil {
		t.Fatal(err)
	}

	_ = os.Remove(filepath.Join(one, "gone.json"))
	// Another scope wants what kate has
	write(t, one, "mallory", scopeFile("mallory", "kate", "quire-sites/kate/"))
	r.SetExpiryRemoval(map[string]bool{"two": true})

	for range 2 {
		if err := r.Reload(); err == nil || !strings.Contains(err.Error(), "listener two") {
			t.Errorf("the folder gone: %v", err)
		}

		if _, err := r.Store("one").Get("gone"); err == nil {
			t.Error("a scope removed from the folder that can be read is still there")
		}

		if s := get(t, r, "two", "kate"); s.Owner.Value != "kate" {
			t.Errorf("kate: %+v", s)
		}

		if _, err := r.Store("one").Get("mallory"); err == nil {
			t.Error("a claim was released for a folder that can't be read")
		}
	}

	if r.Unread("one") || !r.Unread("two") {
		t.Errorf("unread: %v %v", r.Unread("one"), r.Unread("two"))
	}

	// Back, with kate's file gone: her claims go to who asks for them
	_ = os.Remove(filepath.Join(away, "kate.json"))

	if err := os.Rename(away, two); err != nil {
		t.Fatal(err)
	}

	reload(t, r)

	if _, err := r.Store("two").Get("kate"); err == nil || r.Unread("two") {
		t.Error("the folder is back, and kate too")
	}

	get(t, r, "one", "mallory")
}

// A folder that wasn't there at the start holds every claim until it's read, whatever changes elsewhere.
func TestAFolderNeverReadReleasesNothing(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	r, one, two := twoListeners(t, state)
	write(t, two, "kate", scopeFile("kate", "kate", "quire-sites/kate/"))
	reload(t, r)

	if err := os.Rename(two, two+".away"); err != nil {
		t.Fatal(err)
	}

	again := NewRegistry([]Folder{{Listener: "one", Dir: one}, {Listener: "two", Dir: two, Tokenless: true}}, state)
	reload(t, again)
	write(t, one, "mallory", scopeFile("mallory", "kate", "quire-sites/kate/"))

	if err := again.Reload(); err == nil {
		t.Error("the folder still away, and no error")
	}

	if _, err := again.Store("one").Get("mallory"); err == nil {
		t.Error("kate's claims were released")
	}
}
