package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yorvolabs/yorvogate/internal/config"
)

// A symbolic link into a scope_sockets folder, or the folder's own, hides nothing.
func TestASocketReallyInAScopeSocketsFolderIsRefused(t *testing.T) {
	dir := t.TempDir()
	real, link, beside := filepath.Join(dir, "real"), filepath.Join(dir, "link"), filepath.Join(dir, "beside")
	_ = os.MkdirAll(filepath.Join(real, "sub"), 0o700)
	_ = os.Mkdir(beside, 0o700)

	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		sockets, trusted, admin string
		refused                 string
	}{
		{real, link + "/trusted.sock", beside + "/admin.sock", "listener ops"},
		{real, link + "/sub/trusted.sock", beside + "/admin.sock", "listener ops"},
		{link, real + "/trusted.sock", beside + "/admin.sock", "listener ops"},
		{real, beside + "/trusted.sock", link + "/admin.sock", "listener admin"},
		{link, beside + "/trusted.sock", beside + "/admin.sock", ""},
		{real, dir + "/none/trusted.sock", beside + "/admin.sock", ""},
	} {
		conf, err := config.Parse([]byte("version: 1\nupstream: unix:///var/run/docker.sock\nadmin: {address: 'unix://" + c.admin + "'}\nlisteners:\n  - {name: ops, address: 'unix://" + c.trusted + "', mode: trusted, allow: {system: read}}\n  - {name: sites, scope_sockets: " + c.sockets + ", mode: scoped, scopes: /etc/yg/scopes}\n"))
		if err != nil {
			t.Fatal(err)
		}

		if err := CheckSocketFolders(conf); c.refused == "" && err != nil || c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused+":")) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
