package config

import (
	"strings"
	"testing"
)

// An address in a scope_sockets folder, a listener's or the admin's, is refused; one beside it isn't.
func TestAnAddressInAScopeSocketsFolderIsRefused(t *testing.T) {
	for _, c := range []struct {
		trusted, admin string
		refused        string
	}{
		{"unix:///run/yg/sites/trusted.sock", "", "listeners[0]: address: unix:///run/yg/sites/trusted.sock is in listener sites's scope_sockets folder"},
		{"unix:///run/yg/sites/deep/er/trusted.sock", "", "listeners[0]: address"},
		{"unix:///run/yg/x/../sites/trusted.sock", "", "listeners[0]: "},
		{"unix:///run/yg/sites-ops/trusted.sock", "unix:///run/yg/sites/admin.sock", "admin.address: unix:///run/yg/sites/admin.sock is in"},
		{"unix:///run/yg/sites-ops/trusted.sock", "unix:///run/yg/x/../sites/admin.sock", "admin.address: "},
		{"unix:///run/yg/sites-ops/trusted.sock", "unix:///run/yg/admin.sock", ""},
		{"unix:///run/yg/sites.sock", "tcp://127.0.0.1:9100", ""},
		{"tcp://127.0.0.1:2375", "", ""},
	} {
		file := "version: 1\nupstream: unix:///var/run/docker.sock\nlisteners:\n  - {name: ops, address: '" + c.trusted + "', mode: trusted, allow: {system: read}}\n  - {name: sites, scope_sockets: /run/yg/sites, mode: scoped, scopes: /etc/yg/scopes}\n"
		if c.admin != "" {
			file += "admin: {address: '" + c.admin + "'}\n"
		}

		_, err := Parse([]byte(file))
		if c.refused == "" && err != nil || c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused)) {
			t.Errorf("%s, %s: %v", c.trusted, c.admin, err)
		}
	}
}
