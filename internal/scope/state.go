package scope

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// stateVersion is the state file's format: 2 keeps the scopes whose removal has started.
const stateVersion = 2

// state is the state file: each scope's last accepted claims. It only ever keeps claims out of
// other scopes' reach. A scope acts on its own file alone, so a stale or edited state file can
// refuse names (it can deny service) but never gives any scope a name, label or image its own file
// doesn't claim.
type state struct {
	Version int               `json:"version"`
	Scopes  map[string]claims `json:"scopes"`
	// Removing is when each scope's removal started (RFC 3339): it stays expired until its file goes.
	Removing map[string]string `json:"removing,omitempty"`
}

// readState reads the held claims, and the removals started. No file is none; a file that can't be
// trusted is none too, and the error says why.
func readState(path string) (map[string]claims, map[string]time.Time, error) {
	held, removing := map[string]claims{}, map[string]time.Time{}
	if path == "" {
		return held, removing, nil
	}

	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return held, removing, nil
	} else if err != nil {
		return held, removing, fmt.Errorf("state file %s: %w", path, err)
	}

	if !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		return held, removing, fmt.Errorf("state file %s: must be a plain file, writable by its owner only; nothing it holds is kept", path)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		return held, removing, fmt.Errorf("state file %s: %w", path, err)
	}

	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()

	var s state
	if err := decoder.Decode(&s); err != nil {
		return held, removing, fmt.Errorf("state file %s: %w; nothing it holds is kept", path, err)
	}

	if s.Version != stateVersion {
		return held, removing, fmt.Errorf("state file %s: version %d isn't one this build reads (%d); nothing it holds is kept", path, s.Version, stateVersion)
	}

	var bad []string

	for name, at := range s.Removing {
		started, err := time.Parse(time.RFC3339, at)
		if !validName.MatchString(name) || err != nil {
			bad = append(bad, name)

			continue
		}

		removing[name] = started
	}

	for name, c := range s.Scopes {
		if !validName.MatchString(name) || !c.valid() {
			bad = append(bad, name)

			continue
		}

		// Each claim once, as a scope file's are (union): what's held is a set
		held[name] = c.once()
	}

	if len(bad) > 0 {
		sort.Strings(bad)

		return held, removing, fmt.Errorf("state file %s: records not valid, not kept: %q", path, bad)
	}

	return held, removing, nil
}

func (c claims) valid() bool {
	if !validLabel.MatchString(c.Owner.Key) || !validValue.MatchString(c.Owner.Value) || len(c.Prefixes) == 0 {
		return false
	}

	for _, p := range c.Prefixes {
		if !validPrefix.MatchString(p) {
			return false
		}
	}

	for _, i := range c.Images {
		if !validImage.MatchString(i) {
			return false
		}
	}

	for _, b := range c.Builders {
		if !validObject.MatchString(b) {
			return false
		}
	}

	for _, a := range c.Aliases {
		network, alias, ok := strings.Cut(a, "/")
		if !ok || !validObject.MatchString(network) || !validAlias.MatchString(alias) || len(alias) > 253 || idLike(alias) {
			return false
		}
	}

	return true
}

// writeState replaces the state file at once (a new file renamed over it), readable by its owner
// only.
func writeState(path string, held map[string]claims, removing map[string]time.Time) error {
	started := make(map[string]string, len(removing))
	for name, at := range removing {
		started[name] = at.UTC().Format(time.RFC3339)
	}

	content, err := json.MarshalIndent(state{Version: stateVersion, Scopes: held, Removing: started}, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)

	tmp, err := os.CreateTemp(dir, ".yorvogate-state-*")
	if err != nil {
		return fmt.Errorf("state file %s: %w", path, err)
	}

	defer func() { _ = os.Remove(tmp.Name()) }()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()

		return fmt.Errorf("state file %s: %w", path, err)
	}

	if _, err := tmp.Write(append(content, '\n')); err != nil {
		_ = tmp.Close()

		return fmt.Errorf("state file %s: %w", path, err)
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()

		return fmt.Errorf("state file %s: %w", path, err)
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("state file %s: %w", path, err)
	}

	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("state file %s: %w", path, err)
	}

	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}

	return nil
}
