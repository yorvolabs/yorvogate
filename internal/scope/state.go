package scope

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// stateVersion is the state file's format: 2 keeps the scopes whose removal has started. A field
// added to version 2 may only add to what a scope keeps from the others: a build that doesn't know
// it keeps it (stateExtra) without acting on it, so it must never be what lets a scope do anything.
// Any other change is a new version.
const stateVersion = 2

// ErrOlderState marks a state file an earlier release wrote, in a format this build replaces: the
// expected, one-time loss at an upgrade, not a fault. Every other state file this build can't trust
// (others can write it, it isn't valid, its version is newer or unknown) is not it.
var ErrOlderState = errors.New("a state file of an earlier release")

type olderStateError struct{ message string }

func (e olderStateError) Error() string { return e.message }

func (olderStateError) Is(target error) bool { return target == ErrOlderState }

// OnlyOlderState tells whether every problem err joins is an earlier release's state file: the one
// state file problem that is expected.
func OnlyOlderState(err error) bool {
	if err == nil {
		return false
	}

	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		errs := joined.Unwrap()
		for _, e := range errs {
			if !OnlyOlderState(e) {
				return false
			}
		}

		return len(errs) > 0
	}

	return errors.Is(err, ErrOlderState)
}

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

// stateExtra is what a version 2 state file holds that this build doesn't know: fields a later
// release added, beside the file's own, a scope's claims or its owner. They're written back as they
// were, so a build rolled back to doesn't drop what the later one keeps, and rolling forward again
// finds it. This build doesn't act on them. Before, a field it didn't know made it keep nothing at
// all, so keeping the claims it knows is never less than it kept.
type stateExtra struct {
	file   map[string]json.RawMessage
	scopes map[string]map[string]json.RawMessage
	owners map[string]map[string]json.RawMessage
}

// The fields this build knows, as encoding/json matches them (case-insensitively)
var (
	stateFields  = []string{"version", "scopes", "removing"}
	claimsFields = []string{"owner", "prefixes", "images", "builders", "aliases"}
	labelFields  = []string{"label", "value"}
)

// unknown is the members of an object whose names aren't among known; nil for none, or for what
// isn't an object.
func unknown(raw json.RawMessage, known []string) map[string]json.RawMessage {
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil {
		return nil
	}

	for name := range members {
		if slices.ContainsFunc(known, func(k string) bool { return strings.EqualFold(k, name) }) {
			delete(members, name)
		}
	}

	if len(members) == 0 {
		return nil
	}

	return members
}

// readExtra is the fields of a state file's content that this build doesn't know. Those of a
// record not kept go with it (stateExtra.only).
func readExtra(content []byte) stateExtra {
	extra := stateExtra{file: unknown(content, stateFields), scopes: map[string]map[string]json.RawMessage{}, owners: map[string]map[string]json.RawMessage{}}

	var file struct {
		Scopes map[string]json.RawMessage `json:"scopes"`
	}

	if json.Unmarshal(content, &file) != nil {
		return extra
	}

	for name, raw := range file.Scopes {
		var scope struct {
			Owner json.RawMessage `json:"owner"`
		}

		if json.Unmarshal(raw, &scope) != nil {
			continue
		}

		if members := unknown(raw, claimsFields); members != nil {
			extra.scopes[name] = members
		}

		if members := unknown(scope.Owner, labelFields); members != nil {
			extra.owners[name] = members
		}
	}

	return extra
}

// Names tells the fields kept that this build doesn't know: "<field>", "scopes.<scope>.<field>",
// "scopes.<scope>.owner.<field>".
func (e stateExtra) Names() []string {
	var names []string
	for name := range e.file {
		names = append(names, name)
	}

	for scope, members := range e.scopes {
		for name := range members {
			names = append(names, "scopes."+scope+"."+name)
		}
	}

	for scope, members := range e.owners {
		for name := range members {
			names = append(names, "scopes."+scope+".owner."+name)
		}
	}

	sort.Strings(names)

	return names
}

// only is e for the scopes held alone: a scope whose claims go takes what was kept for it along.
func (e stateExtra) only(held map[string]claims) stateExtra {
	kept := stateExtra{file: e.file, scopes: map[string]map[string]json.RawMessage{}, owners: map[string]map[string]json.RawMessage{}}

	for name := range held {
		if members, ok := e.scopes[name]; ok {
			kept.scopes[name] = members
		}

		if members, ok := e.owners[name]; ok {
			kept.owners[name] = members
		}
	}

	return kept
}

// readState reads the held claims, the removals started, and the fields kept that this build
// doesn't know. No file is none; a file that can't be trusted is none too, and the error says why.
func readState(path string) (map[string]claims, map[string]time.Time, stateExtra, error) {
	held, removing := map[string]claims{}, map[string]time.Time{}
	if path == "" {
		return held, removing, stateExtra{}, nil
	}

	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return held, removing, stateExtra{}, nil
	} else if err != nil {
		return held, removing, stateExtra{}, fmt.Errorf("state file %s: %w", path, err)
	}

	if !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		return held, removing, stateExtra{}, fmt.Errorf("state file %s: must be a plain file, writable by its owner only; nothing it holds is kept", path)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		return held, removing, stateExtra{}, fmt.Errorf("state file %s: %w", path, err)
	}

	// Fields this build doesn't know are kept (stateExtra), never refused: a later release may add
	// them within version 2.
	var s state
	if err := json.NewDecoder(bytes.NewReader(content)).Decode(&s); err != nil {
		return held, removing, stateExtra{}, fmt.Errorf("state file %s: %w; nothing it holds is kept", path, err)
	}

	if s.Version != stateVersion {
		message := fmt.Sprintf("state file %s: version %d isn't one this build reads (%d); nothing it holds is kept", path, s.Version, stateVersion)
		if s.Version >= 1 && s.Version < stateVersion {
			return held, removing, stateExtra{}, olderStateError{message}
		}

		return held, removing, stateExtra{}, errors.New(message)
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

	extra := readExtra(content).only(held)

	if len(bad) > 0 {
		sort.Strings(bad)

		return held, removing, extra, fmt.Errorf("state file %s: records not valid, not kept: %q", path, bad)
	}

	return held, removing, extra, nil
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
// only. What extra kept is written back beside the fields this build writes, for the scopes held.
func writeState(path string, held map[string]claims, removing map[string]time.Time, extra stateExtra) error {
	started := make(map[string]string, len(removing))
	for name, at := range removing {
		started[name] = at.UTC().Format(time.RFC3339)
	}

	content, err := marshalState(state{Version: stateVersion, Scopes: held, Removing: started}, extra.only(held))
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)

	tmp, err := os.CreateTemp(dir, ".yorvogate-state-*")
	if err != nil {
		return fmt.Errorf("state file %s: %w", path, cause(err))
	}

	defer func() { _ = os.Remove(tmp.Name()) }()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()

		return fmt.Errorf("state file %s: %w", path, cause(err))
	}

	if _, err := tmp.Write(append(content, '\n')); err != nil {
		_ = tmp.Close()

		return fmt.Errorf("state file %s: %w", path, cause(err))
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()

		return fmt.Errorf("state file %s: %w", path, cause(err))
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("state file %s: %w", path, cause(err))
	}

	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("state file %s: %w", path, cause(err))
	}

	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}

	return nil
}

// cause is a file operation's error without its file's name: a temporary file has another each time, and
// the same failure must read the same (it's logged when it changes).
func cause(err error) error {
	var path *os.PathError
	if errors.As(err, &path) {
		return fmt.Errorf("%s: %w", path.Op, path.Err)
	}

	var link *os.LinkError
	if errors.As(err, &link) {
		return fmt.Errorf("%s: %w", link.Op, link.Err)
	}

	return err
}

// marshalState is s as JSON, with the members extra kept beside its own. Its own win a clash, which
// only a field this build doesn't know with the name of one it does could make (it isn't kept).
func marshalState(s state, extra stateExtra) ([]byte, error) {
	file, err := merged(s, extra.file)
	if err != nil {
		return nil, err
	}

	scopes := make(map[string]json.RawMessage, len(s.Scopes))
	for name, c := range s.Scopes {
		owner, err := merged(c.Owner, extra.owners[name])
		if err != nil {
			return nil, err
		}

		scope, err := merged(c, extra.scopes[name])
		if err != nil {
			return nil, err
		}

		if scope["owner"], err = json.Marshal(owner); err != nil {
			return nil, err
		}

		if scopes[name], err = json.Marshal(scope); err != nil {
			return nil, err
		}
	}

	if file["scopes"], err = json.Marshal(scopes); err != nil {
		return nil, err
	}

	return json.MarshalIndent(file, "", "  ")
}

// merged is v's members, as JSON, over extra's.
func merged(v any, extra map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	own, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}

	members := map[string]json.RawMessage{}
	if err := json.Unmarshal(own, &members); err != nil {
		return nil, err
	}

	for name, value := range extra {
		if _, ok := members[name]; !ok {
			members[name] = value
		}
	}

	return members, nil
}
