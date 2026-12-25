package gate

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/yorvolabs/yorvogate/internal/config"
)

// CheckSocketFolders refuses a listener's unix address, the admin's included, that is really in a
// scope_sockets folder, whatever symbolic links its path or the folder's goes through: a scope of its
// name would have its socket there. (The configuration refuses those its paths show.)
func CheckSocketFolders(c *config.Config) error {
	listeners := c.Listeners
	if c.Admin != nil {
		listeners = append(listeners[:len(listeners):len(listeners)], c.Admin.AdminListener())
	}

	for _, l := range listeners {
		path, ok := strings.CutPrefix(l.Address, "unix://")
		if !ok {
			continue
		}

		// Its folder: the socket itself isn't there yet, or is replaced
		dir, err := filepath.EvalSymlinks(filepath.Dir(path))
		if err != nil {
			continue // opening it says so
		}

		for _, bound := range c.Listeners {
			if bound.ScopeSockets == "" {
				continue
			}

			folder, err := filepath.EvalSymlinks(bound.ScopeSockets)
			if err != nil {
				continue // the listener's start says so
			}

			if config.Under(dir, folder) {
				return fmt.Errorf("listener %s: %s is in listener %s's scope_sockets folder (%s), where a scope's socket could take its place: use another folder", l.Name, l.Address, bound.Name, folder)
			}
		}
	}

	return nil
}
