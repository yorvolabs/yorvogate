package config

import (
	"slices"
	"testing"
)

// deprecate makes keys deprecated for one test: none is in 1.0, so the path is tested before the
// first one.
func deprecate(t *testing.T, keys map[string]string) {
	t.Helper()

	was := deprecated
	deprecated = keys

	t.Cleanup(func() { deprecated = was })
}

// A deprecated key still works, and is named once, however many times it's used, in its path's
// order; a key whose path only begins like one isn't it.
func TestADeprecatedKeyIsNamedOnce(t *testing.T) {
	deprecate(t, map[string]string{
		"api.min":                        "use api.lowest",
		"listeners[].containers.egress":  "use containers.network",
		"listeners[].containers.egres":   "a path no key has",
		"listeners[].containers.egress2": "a path no key has",
	})

	c, err := Parse([]byte(`version: 1
upstream: unix:///var/run/docker.sock
api: {min: "1.44"}
listeners:
  - {name: one, address: unix:///run/one.sock, mode: scoped, scopes: /etc/one, containers: {egress: none}}
  - {name: two, address: unix:///run/two.sock, mode: scoped, scopes: /etc/two, containers: {egress: none}}
`))
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"api.min is deprecated, and works until 2.0: use api.lowest",
		"listeners[].containers.egress is deprecated, and works until 2.0: use containers.network",
	}
	if got := c.Deprecations(); !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}

	if low, _ := c.Versions(); low.String() != "1.44" {
		t.Errorf("a deprecated key no longer works: api.min %s", low)
	}

	// None used, none named
	c, err = Parse([]byte("version: 1\nupstream: unix:///var/run/docker.sock\nlisteners:\n  - {name: one, address: unix:///run/one.sock, mode: scoped, scopes: /etc/one}\n"))
	if err != nil || len(c.Deprecations()) != 0 {
		t.Errorf("%v, %q", err, c.Deprecations())
	}
}

// 1.0 deprecates nothing: a key added here is named by check and every load from then on.
func TestNothingIsDeprecated(t *testing.T) {
	if len(deprecated) != 0 {
		t.Errorf("deprecated: %v", deprecated)
	}
}
