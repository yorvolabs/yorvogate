package scope

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// agentFile is scope agent's file, expiring at a time, asking for removal.
func agentFile(expires time.Time, onExpiry string) string {
	return `{"version": 1, "token_sha256": "` + digest(tok("a")) + `", "expires": "` + expires.UTC().Format(time.RFC3339) + `", "on_expiry": "` + onExpiry + `", "owner": {"label": "org.example.agent", "value": "agent"}, "prefixes": ["agent-"]}`
}

// on_expiry: remove only where the listener allows it (expiry_removal).
func TestRemovalIsTheListenersToAllow(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "agent", agentFile(time.Now().Add(time.Hour), "remove"))

	off := reloading{t, NewRegistry([]Folder{{Listener: "agents", Dir: dir}}, "").Store("agents")}
	if _, err := off.Get("agent"); err == nil || !strings.Contains(err.Error(), "on_expiry: remove needs the listener's expiry_removal (listener agents,") {
		t.Errorf("not allowed: %v", err)
	}

	on := reloading{t, NewRegistry([]Folder{{Listener: "agents", Dir: dir, ExpiryRemoval: true}}, "").Store("agents")}

	s, err := on.Get("agent")
	if err != nil || !s.Removes() {
		t.Errorf("allowed: %v", err)
	}

	write(t, dir, "agent", agentFile(time.Now().Add(time.Hour), "refuse"))
	if s, err := on.Get("agent"); err != nil || s.Removes() {
		t.Errorf("refuse: %v", err)
	}
}

// Turning expiry_removal off refuses the files that ask for removal at the next read; on, they load.
func TestExpiryRemovalChangesOnReload(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "agent", agentFile(time.Now().Add(time.Hour), "remove"))
	r := NewRegistry([]Folder{{Listener: "agents", Dir: dir, ExpiryRemoval: true}}, "")
	store := reloading{t, r.Store("agents")}

	if _, err := store.Get("agent"); err != nil {
		t.Fatal(err)
	}

	r.SetExpiryRemoval(map[string]bool{"agents": false})
	if _, err := store.Get("agent"); err == nil {
		t.Error("still loaded with expiry_removal off")
	}

	r.SetExpiryRemoval(map[string]bool{"agents": true})
	if _, err := store.Get("agent"); err != nil {
		t.Errorf("on again: %v", err)
	}
}

// Once its removal has started, a scope stays expired whatever its file says next, across reloads
// and restarts (the state file keeps it), until its file is removed.
func TestARemovalStartedKeepsTheScopeExpired(t *testing.T) {
	dir, stateDir := t.TempDir(), t.TempDir()
	state := filepath.Join(stateDir, "state.json")
	folders := []Folder{{Listener: "agents", Dir: dir, ExpiryRemoval: true}}
	expires := time.Now().Add(-time.Minute).Truncate(time.Second)
	write(t, dir, "agent", agentFile(expires, "remove"))

	r := NewRegistry(folders, state)
	reload(t, r)

	if err := r.StartRemoval("agent"); err != nil {
		t.Fatal(err)
	}

	if !r.Removing("agent") || r.Removing("other") {
		t.Error("Removing")
	}

	var written struct {
		Version  int
		Removing map[string]string
	}

	content, _ := os.ReadFile(state)
	if err := json.Unmarshal(content, &written); err != nil || written.Version != 2 || written.Removing["agent"] == "" {
		t.Errorf("the state file: %s %v", content, err)
	}

	// A later expires: still expired, now and after a restart
	write(t, dir, "agent", agentFile(time.Now().Add(time.Hour), "remove"))

	for _, r := range []*Registry{r, NewRegistry(folders, state)} {
		reload(t, r)

		s, err := r.Store("agents").Get("agent")
		if err != nil || !s.Expired(time.Now()) || !r.Removing("agent") {
			t.Errorf("a later expires: %v", err)
		}
	}

	// Its file removed: the record goes with its claims, and a new file of that name starts afresh
	_ = os.Remove(filepath.Join(dir, "agent.json"))
	reload(t, r)

	if r.Removing("agent") {
		t.Error("still removing without a file")
	}

	content, _ = os.ReadFile(state)
	if strings.Contains(string(content), `"agent"`) {
		t.Errorf("the state file keeps it: %s", content)
	}

	write(t, dir, "agent", agentFile(time.Now().Add(time.Hour), "remove"))
	reload(t, r)

	if s, err := r.Store("agents").Get("agent"); err != nil || s.Expired(time.Now()) {
		t.Errorf("a new file: %v", err)
	}
}

// Every scope whose removal has started stays expired, not only the last: a removal's start keeps the
// records of those before it, in the process and in the state file.
func TestRemovalsStartedKeepEachOther(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(t.TempDir(), "state.json")
	folders := []Folder{{Listener: "agents", Dir: dir, ExpiryRemoval: true}}
	names := []string{"agent", "second", "third"}
	file := func(name string, expires time.Time) string {
		return strings.NewReplacer(digest(tok("a")), digest(tok(name)), `"agent"`, `"`+name+`"`, "agent-", name+"-").Replace(agentFile(expires, "remove"))
	}

	for _, name := range names {
		write(t, dir, name, file(name, time.Now().Add(-time.Minute)))
	}

	r := NewRegistry(folders, state)
	reload(t, r)

	for _, name := range names {
		if err := r.StartRemoval(name); err != nil {
			t.Fatal(err)
		}
	}

	// Later expires, which only the records withstand
	for _, name := range names {
		write(t, dir, name, file(name, time.Now().Add(time.Hour)))
	}

	for which, r := range map[string]*Registry{"running": r, "restarted": NewRegistry(folders, state)} {
		reload(t, r)

		for _, name := range names {
			if s, err := r.Store("agents").Get(name); err != nil || !s.Expired(time.Now()) || !r.Removing(name) {
				t.Errorf("%s: %s is back: %v", which, name, err)
			}
		}
	}
}

// A removal isn't started when its record can't be kept: a restart would bring the scope back.
func TestARemovalStartsOnlyOnceRecorded(t *testing.T) {
	dir, stateDir := t.TempDir(), t.TempDir()
	write(t, dir, "agent", agentFile(time.Now().Add(-time.Minute), "remove"))
	r := NewRegistry([]Folder{{Listener: "agents", Dir: dir, ExpiryRemoval: true}}, filepath.Join(stateDir, "gone", "state.json"))
	reload(t, r)

	if err := r.StartRemoval("agent"); err == nil || r.Removing("agent") {
		t.Errorf("started without its record: %v", err)
	}
}

// A state file of version 1 (before removals were kept) isn't trusted: nothing it holds is kept.
func TestAVersion1StateFileIsntTrusted(t *testing.T) {
	dir, stateDir := t.TempDir(), t.TempDir()
	state := filepath.Join(stateDir, "state.json")
	_ = os.WriteFile(state, []byte(`{"version": 1, "scopes": {"jane": {"owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"]}}}`), 0o600)

	r := NewRegistry([]Folder{{Listener: "sites", Dir: dir}}, state)
	reload(t, r)

	if err := r.StateProblem(); err == nil || !strings.Contains(err.Error(), "version 1 isn't one this build reads (2)") || !OnlyOlderState(err) {
		t.Errorf("%v", err)
	}
}

// Only an earlier release's format is the expected problem: a newer or unknown version, a file
// that isn't valid, or one others can write is not, alone or joined with the expected one.
func TestOnlyAnEarlierReleasesStateFileIsExpected(t *testing.T) {
	for name, c := range map[string]struct {
		content string
		mode    os.FileMode
		older   bool
	}{
		"version 1":  {`{"version": 1, "scopes": {}}`, 0o600, true},
		"version 3":  {`{"version": 3, "scopes": {}}`, 0o600, false},
		"no version": {`{"scopes": {}}`, 0o600, false},
		"version -1": {`{"version": -1, "scopes": {}}`, 0o600, false},
		"not JSON":   {`{"version": 1,`, 0o600, false},
		"version 1, with a field this build doesn't know": {`{"version": 1, "scopes": {}, "extra": 1}`, 0o600, true},
		"version 3, with a field this build doesn't know": {`{"version": 3, "scopes": {}, "extra": 1}`, 0o600, false},
		"others can write": {`{"version": 1, "scopes": {}}`, 0o622, false},
	} {
		t.Run(name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(state, []byte(c.content), 0o600); err != nil {
				t.Fatal(err)
			}

			if err := os.Chmod(state, c.mode); err != nil {
				t.Fatal(err)
			}

			_, _, _, err := readState(state)
			if err == nil || OnlyOlderState(err) != c.older {
				t.Errorf("OnlyOlderState(%v) = %v, want %v", err, OnlyOlderState(err), c.older)
			}
		})
	}

	older := olderStateError{"state file x: version 1 isn't one this build reads (2); nothing it holds is kept"}
	if OnlyOlderState(nil) || !OnlyOlderState(errors.Join(older, nil)) || OnlyOlderState(errors.Join(older, errors.New("state file x: can't be written"))) {
		t.Error("a write error joined with an earlier release's file isn't only the expected problem")
	}
}
