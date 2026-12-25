package config

import (
	"strings"
	"testing"
)

// A list that lets everyone in when it's left out is refused when it's written with nothing in it,
// however it's written; one with an entry, or left out, is taken.
func TestAnEmptiedRestrictionIsRefused(t *testing.T) {
	const pin = "a111111111111111111111111111111111111111111111111111111111111111"

	base := func(clients, pulls string) string {
		return `version: 1
upstream: unix:///var/run/docker.sock
listeners:
  - name: panel
    address: tcp://127.0.0.1:2376
    mode: trusted
    allow: {system: read}
    tls: {certificate: /a.crt, key: /a.key, client_ca: /ca.crt}
    ` + clients + `
  - name: sites
    address: unix:///run/s.sock
    mode: scoped
    scopes: /etc/s
    ` + pulls + `
`
	}

	for name, x := range map[string]struct{ content, says string }{
		"both left out":        {base("", ""), ""},
		"both listed":          {base("clients: [{sha256: "+pin+"}]", "pulls: {registries: [ghcr.io]}"), ""},
		"platforms alone":      {base("", "pulls: {platforms: [linux/arm64]}"), ""},
		"clients []":           {base("clients: []", ""), "listeners[].clients"},
		"clients, no value":    {base("clients:\n    # - sha256: "+pin, ""), "listeners[].clients"},
		"clients null":         {base("clients: null", ""), "listeners[].clients"},
		"clients ~":            {base("clients: ~", ""), "listeners[].clients"},
		"registries []":        {base("", "pulls: {registries: []}"), "listeners[].pulls.registries"},
		"registries, no value": {base("", "pulls:\n      registries:"), "listeners[].pulls.registries"},
		"clients [null]":       {base("clients: [null]", ""), "listeners[].clients:"},
		"clients [~, null]":    {base("clients: [~, null]", ""), "listeners[].clients:"},
		"clients, a bare -":    {base("clients:\n    - # "+pin, ""), "listeners[].clients:"},
		"clients, one null":    {base("clients: [{sha256: "+pin+"}, null]", ""), "listeners[].clients:"},
		"registries [null]":    {base("", "pulls: {registries: [null]}"), "listeners[].pulls.registries:"},
		"registries, one null": {base("", "pulls: {registries: [ghcr.io, null]}"), "listeners[].pulls.registries:"},
		"another list's null":  {base("", "containers: {capabilities: [CHOWN, null]}"), "listeners[].containers.capabilities:"},
		"a null's alias":       {base("", "pulls: {platforms: &n [linux/arm64, null], registries: *n}"), "listeners[].pulls.platforms:"},
		"a listener's null":    {base("", "") + "  - null\n", "listeners:"},
		"egress none":          {base("", "containers: {egress: none}"), ""},
		"egress, empty":        {base("", `containers: {egress: ""}`), "listeners[].containers.egress"},
		"egress, no value":     {base("", "containers: {egress: }"), "listeners[].containers.egress"},
		"a merge": {base("", `limits: {requests: 5}
    <<: {pulls: {registries: []}}`), "listeners[].pulls.registries"},
		"a list of merges": {base("", `limits: {requests: 5}
    <<: [{expiry_removal: false}, {pulls: {registries: []}}]`), "listeners[].pulls.registries"},
	} {
		_, err := Parse([]byte(x.content))
		if x.says == "" && err != nil {
			t.Errorf("%s: %v", name, err)
		}

		if x.says != "" && (err == nil || !strings.HasPrefix(err.Error(), strings.TrimSuffix(x.says, ":")+map[bool]string{false: ": written with nothing in it", true: ": an item with no value"}[strings.HasSuffix(x.says, ":")])) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for _, empty := range []string{`""`, "", "null", "''"} {
		content := strings.Replace(base("", ""), "client_ca: /ca.crt", "client_ca: "+empty, 1)
		if _, err := Parse([]byte(content)); err == nil || !strings.HasPrefix(err.Error(), "listeners[].tls.client_ca: written with nothing in it") {
			t.Errorf("client_ca: %s: %v", empty, err)
		}
	}

	// An alias to a listener's own part elsewhere
	aliased := base("", "pulls: &p {registries: []}") + "  - {name: more, address: 'unix:///run/m.sock', mode: scoped, scopes: /etc/m, pulls: *p}\n"
	if _, err := Parse([]byte(aliased)); err == nil || !strings.Contains(err.Error(), "written with nothing in it") {
		t.Errorf("an alias: %v", err)
	}
}

// The admin socket's group is one by the form a listener's has.
func TestTheAdminSocketsGroup(t *testing.T) {
	for group, taken := range map[string]bool{"docker": true, "999": true, "_a-b": true, "a b": false, "-x": false, "a/b": false, "Docker": false} {
		_, err := Parse([]byte("version: 1\nupstream: unix:///d.sock\nadmin: {address: 'unix:///run/a.sock', socket_group: \"" + group + "\"}\nlisteners: [{name: a, address: 'unix:///run/b.sock', mode: trusted, allow: {system: read}}]\n"))
		if (err == nil) != taken || !taken && !strings.HasPrefix(err.Error(), "admin.socket_group") {
			t.Errorf("%q: %v", group, err)
		}
	}
}
