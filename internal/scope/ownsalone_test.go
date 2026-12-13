package scope

import (
	"slices"
	"strings"
	"testing"
)

// OwnsAlone is the one rule every ownership decision uses: it owns the object and no other scope
// does. Having its own label is not enough when another scope's label is also present (Docker merges
// an image's labels into a container, and scopes may use different owner keys). Owns on its own still
// reports only "carries my label", which is why the deciding call sites use OwnsAlone.
func TestOwnsAlone(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	write(t, dir, "ci", strings.Replace(scopeFile("job-7", "ci", "ci/"), "com.docker.compose.project", "example.ci.job", 1))

	jane, err := testStore(t, dir, false).Get("jane")
	if err != nil {
		t.Fatal(err)
	}

	for labels, want := range map[*map[string]string]bool{
		// Its own only.
		{"com.docker.compose.project": "jane"}: true,
		// Its own and ci's at once (the merge case): not alone.
		{"com.docker.compose.project": "jane", "example.ci.job": "job-7"}: false,
		// Its own and an owner no scope has: alone.
		{"com.docker.compose.project": "jane", "example.ci.job": "job-8"}: true,
		// ci's only.
		{"example.ci.job": "job-7"}: false,
		// No owner at all.
		{}: false,
	} {
		if got := jane.OwnsAlone(*labels); got != want {
			t.Errorf("%v: OwnsAlone=%v, want %v (Owns=%v, OwnedByAnother=%v)", *labels, got, want, jane.Owns(*labels), jane.OwnedByAnother(*labels))
		}
	}
}

// What else owns an object is every other scope's owner label on it, in one order whatever the map's;
// another scope is named as its owner even beside the scope's own label.
func TestOtherOwners(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "jane", scopeFile("jane", "jane", "quire-sites/jane/"))
	write(t, dir, "ci", strings.Replace(scopeFile("job-7", "ci", "ci/"), "com.docker.compose.project", "example.ci.job", 1))
	write(t, dir, "team", strings.Replace(scopeFile("blue", "team", "team/"), "com.docker.compose.project", "example.team", 1))

	jane, err := testStore(t, dir, false).Get("jane")
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		labels map[string]string
		others []Label
		owner  string
	}{
		{map[string]string{"com.docker.compose.project": "jane"}, nil, ""},
		{map[string]string{"com.docker.compose.project": "jane", "example.ci.job": "job-8"}, nil, ""},
		{map[string]string{"com.docker.compose.project": "jane", "example.ci.job": "job-7"}, []Label{{"example.ci.job", "job-7"}}, "scope ci"},
		{map[string]string{"example.team": "blue", "com.docker.compose.project": "jane", "example.ci.job": "job-7"}, []Label{{"example.ci.job", "job-7"}, {"example.team", "blue"}}, "scope ci"},
		{map[string]string{"example.team": "blue"}, []Label{{"example.team", "blue"}}, "scope team"},
		{map[string]string{"com.docker.compose.project": "gone"}, nil, "com.docker.compose.project=gone"},
		{nil, nil, ""},
	} {
		for range 10 {
			if got := jane.OtherOwners(c.labels); !slices.Equal(got, c.others) {
				t.Fatalf("%v: other owners %v, want %v", c.labels, got, c.others)
			}
		}

		if got := jane.OtherOwner(c.labels); got != c.owner {
			t.Errorf("%v: owner %q, want %q", c.labels, got, c.owner)
		}
	}
}
