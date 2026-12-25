package scope

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Folder is one scoped listener's folder of scope files.
type Folder struct {
	// Listener is the listener's name, for messages.
	Listener string
	// Dir is the folder.
	Dir string
	// Tokenless: each scope has its own socket, or its client certificate is the scope (mTLS), so a
	// token is optional.
	Tokenless bool
	// Certificates: an mTLS listener serves the folder, so a scope may pin its certificates.
	Certificates bool
	// PeerUIDs: every listener serving the folder is on a unix address, so a scope may list the
	// users its connections must come from.
	PeerUIDs bool
	// RequirePeerUIDs: a listener serving the folder requires every scope to list them.
	RequirePeerUIDs bool
	// ExpiryRemoval: every listener serving the folder allows on_expiry: remove.
	ExpiryRemoval bool
}

// Registry holds the scopes of every scoped listener in front of one Docker, as one immutable
// snapshot. The listeners share that Docker, so a scope's claims (its owner label, prefixes, image
// namespaces and builders) are decided across all of them: no two scopes share a claim, and a name
// belongs to the scope with the longest prefix it starts with, whichever listener that scope is on.
// A scope name is one scope: the same name in two folders (one folder served by token and by
// socket) is the same client either way.
//
// Reload reads the folders and swaps in a new snapshot; a request reads the snapshot and touches no
// file. A scope's claims are held for as long as its file exists: a file that becomes invalid, or
// is refused, keeps its last valid claims reserved (no other scope gets its names), so a half-written
// file never hands its names to a neighbour. With a state file the held claims survive a restart.
type Registry struct {
	folders []Folder
	state   string
	// Whether the state file is only read (yorvogate check), never written
	readOnly bool

	mu sync.Mutex
	// Per folder, what each file held when it was last read
	loaded []map[string]entry
	read   []folderRead
	// Whether a file changed since the last snapshot
	dirty bool
	// Each scope's last accepted claims, by name; read from the state file once
	held     map[string]claims
	heldRead bool
	// The scopes whose removal has started, by name, and when: read from the state file once, kept
	// there, gone with the scope's last file
	removing map[string]time.Time
	// What the state file holds that this build doesn't know, kept and written back as it was
	extra    stateExtra
	stateErr error
	writeErr error
	missing  []string
	snapshot atomic.Pointer[snapshot]
	// Snapshots swapped in so far
	generation uint64

	// What Status answers: the snapshot whose sockets are in line with it too (Publish), and a
	// channel closed when the next is published
	published struct {
		sync.Mutex
		snap *snapshot
		next chan struct{}
		// Why each scope's socket couldn't be opened, by listener: as published, and as last told
		sockets, told map[string]map[string]string
	}
	// Asks for a reload now (one pending at most)
	requests chan struct{}
}

type entry struct {
	// The SHA-256 of what was read ("" when nothing could be), and the mode it was read with: what a
	// scope file says and whether it may say it. Nothing of when it was written: a file rewritten
	// within one tick of the clock, or copied with its times kept, has the old time.
	digest string
	mode   os.FileMode
	scope  *Scope
	err    error
}

// claims are what a scope has that no other scope may have.
type claims struct {
	Owner    Label    `json:"owner"`
	Prefixes []string `json:"prefixes"`
	Images   []string `json:"images,omitempty"`
	Builders []string `json:"builders,omitempty"`
	// Its aliases on shared networks, "<network>/<alias>" (normalised): each a claim when it's
	// dotted (an FQDN, which names one site), and checked against every scope's prefixes
	Aliases []string `json:"aliases,omitempty"`
}

type snapshot struct {
	// How many snapshots were swapped in before this one, and it
	generation uint64
	folders    []folderView
	reserved   []string
}

type folderView struct {
	views  map[string]*Scope
	errors map[string]error
	// Each error as Authenticate gives it: ErrUnknown, wrapping it
	unknown map[string]error
	// The SHA-256 of each scope file, as read
	digests map[string]string
}

// index is every claim of the snapshot (accepted and reserved), by what is claimed: whose it is.
type index struct {
	owners   map[Label]string
	prefixes map[string]string
	images   map[string]string
	builders map[string]string
}

// NewRegistry holds the scopes of folders. A state file (optional, "" for none) keeps the claims
// held across restarts; it's YorvoGate's own, outside every scopes folder.
func NewRegistry(folders []Folder, state string) *Registry {
	loaded := make([]map[string]entry, len(folders))
	for i := range loaded {
		loaded[i] = map[string]entry{}
	}

	r := &Registry{folders: folders, state: state, loaded: loaded, read: make([]folderRead, len(folders)), dirty: true, requests: make(chan struct{}, 1)}
	r.published.next = make(chan struct{})

	return r
}

// ReadOnly makes the registry read its state file but never write it (for yorvogate check, which
// must not change what a running gate holds).
func (r *Registry) ReadOnly() *Registry {
	r.readOnly = true

	return r
}

// Store is one listener's view of the registry.
func (r *Registry) Store(listener string) *Store {
	for i, f := range r.folders {
		if f.Listener == listener {
			return &Store{registry: r, folder: i}
		}
	}

	return nil
}

// Reload reads the scope files that changed and, when any did, swaps in a new snapshot. A folder that
// can't be read keeps the scopes and claims it had, and the error says why; the others' are swapped in
// all the same. At the start, a folder that's there and can't be read is an error, and nothing is loaded.
// A state file that can't be written isn't an error here: StateProblem tells it.
func (r *Registry) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.heldRead {
		r.held, r.removing, r.extra, r.stateErr = readState(r.state)
		r.heldRead = true
	}

	first := r.snapshot.Load() == nil
	r.missing = nil

	var unread []error

	for i, f := range r.folders {
		// Into a map of its own when its files are to be parsed again, so what's loaded stays if the
		// folder can't be read now
		loaded := r.loaded[i]
		if r.read[i].again {
			loaded = map[string]entry{}
		}

		changed, err := scanFolder(f, loaded)
		if err != nil && first && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("listener %s: %w", f.Listener, err)
		}

		r.read[i].failed = err != nil

		if err != nil {
			// A folder never read (not there at the start) has no scopes yet. One that goes away later
			// keeps those it had, and their claims: they aren't released for it.
			if !r.read[i].once {
				r.missing = append(r.missing, f.Dir)
			}

			if !first {
				unread = append(unread, fmt.Errorf("listener %s: %w", f.Listener, err))
			}

			continue
		}

		r.loaded[i] = loaded
		r.dirty = r.dirty || changed || r.read[i].again
		r.read[i] = folderRead{once: true}
	}

	if !r.dirty {
		// Nothing changed, but what's held may still not be on disk: a write that failed is tried again
		// at every read until one works, or a restart would forget it.
		if r.writeErr != nil {
			r.write()
		}

		return errors.Join(unread...)
	}

	// A removal's record goes with the scope's last file (while a folder is missing, which scopes it
	// had is unknown: every record stays)
	removed := false

	if len(r.missing) == 0 {
		for name := range r.removing {
			if !slices.ContainsFunc(r.loaded, func(files map[string]entry) bool { _, ok := files[name]; return ok }) {
				delete(r.removing, name)

				removed = true
			}
		}
	}

	// While a folder is missing, which scopes it had is unknown: every claim held stays reserved.
	snap, held := resolve(r.folders, r.loaded, r.held, len(r.missing) > 0, r.removing)
	r.generation++
	snap.generation = r.generation
	r.snapshot.Store(snap)
	r.dirty = false

	if !equalHeld(held, r.held) || removed || r.writeErr != nil {
		r.held = held
		// What was kept for a scope whose claims went goes with them
		r.extra = r.extra.only(held)

		r.write()
	}

	return errors.Join(unread...)
}

// write keeps what's held in the state file, if there's one to write. The snapshot is in use either
// way; StateProblem tells the error until a write works.
func (r *Registry) write() {
	if r.state != "" && !r.readOnly {
		r.writeErr = writeState(r.state, r.held, r.removing, r.extra)
	}
}

// StartRemoval records that a scope's removal has started, in the state file, before anything is
// removed: from then on the scope stays expired until its last file is removed, across reloads and
// restarts. A removal whose record can't be written isn't started (an error).
func (r *Registry) StartRemoval(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, ok := r.removing[name]; ok {
		return nil
	}

	if r.state == "" || r.readOnly {
		return errors.New("no state file to keep the removal's start in")
	}

	if r.removing == nil {
		r.removing = map[string]time.Time{}
	}

	r.removing[name] = time.Now().UTC().Truncate(time.Second)

	if err := writeState(r.state, r.held, r.removing, r.extra); err != nil {
		delete(r.removing, name)

		return err
	}

	r.writeErr = nil

	// The next reload pins the scope expired
	r.dirty = true

	return nil
}

// Removing tells whether a scope's removal has started.
func (r *Registry) Removing(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	_, ok := r.removing[name]

	return ok
}

// SetExpiryRemoval changes which listeners allow on_expiry: remove (a reload): their folders' files
// are checked again at the next read.
func (r *Registry) SetExpiryRemoval(allowed map[string]bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for i, f := range r.folders {
		if f.ExpiryRemoval != allowed[f.Listener] {
			r.folders[i].ExpiryRemoval = allowed[f.Listener]
			r.read[i].again = true
			r.dirty = true
		}
	}
}

// StateProblem tells why the state file couldn't be read or written, if it couldn't: held claims
// then last only as long as the process.
func (r *Registry) StateProblem() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	return errors.Join(r.stateErr, r.writeErr)
}

// StateKept names the fields of the state file read at the start that this build doesn't know,
// which it keeps and writes back as they were (a later release's, after a rollback).
func (r *Registry) StateKept() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.extra.only(r.held).Names()
}

// Reserved names the scopes whose files exist but aren't valid now, whose last valid claims are
// held for them.
func (r *Registry) Reserved() []string {
	snap := r.snapshot.Load()
	if snap == nil {
		return nil
	}

	return slices.Clone(snap.reserved)
}

// Files are the SHA-256 (hex) of the scope files in effect, by listener and scope: of those valid and
// not expired at a time.
func (r *Registry) Files(now time.Time) map[string]map[string]string {
	files := map[string]map[string]string{}

	snap := r.snapshot.Load()
	if snap == nil {
		return files
	}

	for i, f := range r.folders {
		of := map[string]string{}

		for name, s := range snap.folders[i].views {
			if !s.Expired(now) {
				of[name] = s.file
			}
		}

		files[f.Listener] = of
	}

	return files
}

// Unread tells whether a listener's folder couldn't be read at the last reload: its scopes are the ones it
// had before.
func (r *Registry) Unread(listener string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	for i, f := range r.folders {
		if f.Listener == listener {
			return r.read[i].failed
		}
	}

	return false
}

// folderRead is how a folder's reading went.
type folderRead struct {
	// Whether it was ever read, and whether it couldn't be at the last reload
	once, failed bool
	// Its files are to be parsed again, though they didn't change
	again bool
}

// Missing names the scopes folders that didn't exist at the start (read as empty).
func (r *Registry) Missing() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return slices.Clone(r.missing)
}

// scanFolder reads a folder's scope files, every one, every scan: a file is parsed again when what
// it says (its SHA-256) or its mode changed since it was last read.
func scanFolder(f Folder, loaded map[string]entry) (bool, error) {
	files, err := os.ReadDir(f.Dir)
	if err != nil {
		return false, err
	}

	changed := false
	present := map[string]bool{}

	for _, file := range files {
		name, ok := strings.CutSuffix(file.Name(), ".json")
		if !ok || !validName.MatchString(name) {
			continue
		}

		path := filepath.Join(f.Dir, file.Name())

		content, info, err := read(path)
		if errors.Is(err, os.ErrNotExist) {
			// Removed since the folder was read
			continue
		}

		present[name] = true

		digest, mode := "", os.FileMode(0)
		if err == nil {
			sum := sha256.Sum256(content)
			digest, mode = hex.EncodeToString(sum[:]), info.Mode()
		}

		old, known := loaded[name]
		if known && digest != "" && old.digest == digest && old.mode == mode {
			continue
		}

		// A file that still can't be read, for the same reason, is no change either
		if known && err != nil && old.digest == "" && old.err != nil && old.err.Error() == err.Error() {
			continue
		}

		var scope *Scope
		if err == nil {
			scope, err = parse(path, content, info, f)
		}

		if scope != nil {
			scope.Name = name
		}

		loaded[name] = entry{digest: digest, mode: mode, scope: scope, err: err}
		changed = true
	}

	for name := range loaded {
		if !present[name] {
			delete(loaded, name)

			changed = true
		}
	}

	return changed, nil
}

// kinds are the kinds of claim, in the order a refusal looks at them.
var kinds = []string{"builders", "owner", "prefixes", "images", "aliases"}

// claim is one thing a scope claims: its kind ("owner", "prefixes", "images", "builders",
// "aliases") and key.
type claim struct{ kind, key string }

func (c claims) each(yield func(claim)) {
	yield(claim{"owner", c.Owner.Key + "=" + c.Owner.Value})

	for _, p := range c.Prefixes {
		yield(claim{"prefixes", p})
	}

	for _, i := range c.Images {
		yield(claim{"images", i})
	}

	for _, b := range c.Builders {
		yield(claim{"builders", b})
	}

	// A bare alias (a Compose service's name, "web") is every tenant's on a shared network: only a
	// dotted one is claimed by name. One under a scope's prefix is that scope's (overlaps).
	for _, a := range c.Aliases {
		if _, alias, _ := strings.Cut(a, "/"); strings.Contains(alias, ".") {
			yield(claim{"aliases", a})
		}
	}
}

// once is c with each claim listed once, in its first place: a set, as union makes a scope file's.
func (c claims) once() claims {
	unique := func(xs []string) []string {
		var out []string

		for _, x := range xs {
			if !slices.Contains(out, x) {
				out = append(out, x)
			}
		}

		return out
	}

	c.Prefixes, c.Images, c.Builders, c.Aliases = unique(c.Prefixes), unique(c.Images), unique(c.Builders), unique(c.Aliases)

	return c
}

// aliasClaims are a scope's aliases on its shared networks, as claims' keys.
func aliasClaims(s *Scope) []string {
	var keys []string

	for _, network := range slices.Sorted(maps.Keys(s.Networks)) {
		for _, a := range s.Networks[network].Aliases {
			if alias, ok := NormaliseAlias(a); ok {
				keys = append(keys, network+"/"+alias)
			}
		}
	}

	return keys
}

func (c claims) has(want claim) bool {
	found := false

	c.each(func(x claim) { found = found || x == want })

	return found
}

// claimed are the claims a scope's file makes.
func claimed(s *Scope) claims {
	return claims{Owner: s.Owner, Prefixes: s.Prefixes, Images: s.Images, Builders: s.Builders, Aliases: aliasClaims(s)}
}

// union adds other claims of the same scope to c (one name's files in two folders are one scope).
func (c claims) union(o claims) claims {
	if c.Owner == (Label{}) {
		c.Owner = o.Owner
	}

	add := func(to []string, from []string) []string {
		for _, x := range from {
			if !slices.Contains(to, x) {
				to = append(to, x)
			}
		}

		return to
	}

	c.Prefixes = add(slices.Clone(c.Prefixes), o.Prefixes)
	c.Images = add(slices.Clone(c.Images), o.Images)
	c.Builders = add(slices.Clone(c.Builders), o.Builders)
	c.Aliases = add(slices.Clone(c.Aliases), o.Aliases)

	return c
}

// resolve decides which scopes are valid, and the claims held from now on.
//
// Each name with a valid file claims what its files say; a name whose files exist but none is
// valid keeps the claims held for it (reserved: it can't act, but no one else gets them). A name with
// a valid file and one that isn't (or whose folder is missing) claims both: what its valid files say,
// and what's held for it, since what the other file said last is only there. Where
// names collide on a claim, the one that already held it keeps it and the others are refused; where
// none held it (two new scopes, or a restart without a state file), all of them are refused. A
// refused scope's held claims stay reserved. Nothing depends on files' times, so the same files and
// the same held claims always resolve the same way.
func resolve(folders []Folder, loaded []map[string]entry, held map[string]claims, keepHeld bool, removing map[string]time.Time) (*snapshot, map[string]claims) {
	present := map[string]bool{}
	valid := map[string]claims{}

	if keepHeld {
		for name := range held {
			present[name] = true
		}
	}

	owned := ownersApart(folders, loaded, held, keepHeld)

	for i, files := range loaded {
		for name, e := range files {
			present[name] = true

			if e.err == nil && owned[i][name] == nil {
				valid[name] = valid[name].union(claimed(e.scope))
			}
		}
	}

	for name, c := range valid {
		unread := keepHeld || slices.ContainsFunc(loaded, func(files map[string]entry) bool { return files[name].err != nil }) ||
			slices.ContainsFunc(owned, func(files map[string]error) bool { return files[name] != nil })
		if h, ok := held[name]; ok && unread {
			valid[name] = c.union(h)
		}
	}

	names := make([]string, 0, len(present))
	for name := range present {
		names = append(names, name)
	}

	sort.Strings(names)

	refused := map[string]error{}

	var proposed map[string]claims

	for {
		proposed = map[string]claims{}

		for _, name := range names {
			if c, ok := valid[name]; ok && refused[name] == nil {
				proposed[name] = c
			} else if h, ok := held[name]; ok {
				proposed[name] = h
			}
		}

		claimants := map[claim][]string{}

		for _, name := range names {
			if c, ok := proposed[name]; ok {
				// Once each: a state record may list a claim twice, which isn't two claimants
				c.each(func(x claim) {
					if who := claimants[x]; len(who) == 0 || who[len(who)-1] != name {
						claimants[x] = append(who, name)
					}
				})
			}
		}

		more := false

		// In a fixed order, so a scope's refusal always names the same claim (its first in the file)
		keys := slices.SortedFunc(maps.Keys(claimants), func(a, b claim) int {
			if a.kind != b.kind {
				return slices.Index(kinds, a.kind) - slices.Index(kinds, b.kind)
			}

			return strings.Compare(a.key, b.key)
		})

		for _, x := range keys {
			who := claimants[x]
			if len(who) < 2 {
				continue
			}

			var incumbents []string

			for _, name := range who {
				if h, ok := held[name]; ok && h.has(x) {
					incumbents = append(incumbents, name)
				}
			}

			for _, name := range who {
				if _, ok := valid[name]; !ok || refused[name] != nil {
					continue // reserved, or refused already: it only keeps others out
				}

				if len(incumbents) == 1 && incumbents[0] == name {
					continue
				}

				refused[name] = collision(x, name, who, incumbents)
				more = true
			}
		}

		if overlaps(names, proposed, valid, held, refused) {
			more = true
		}

		if !more {
			break
		}
	}

	idx := &index{owners: map[Label]string{}, prefixes: map[string]string{}, images: map[string]string{}, builders: map[string]string{}}
	next := map[string]claims{}
	snap := &snapshot{folders: make([]folderView, len(folders))}

	for _, name := range names {
		c, ok := proposed[name]
		if !ok {
			continue
		}

		next[name] = c

		if _, accepted := valid[name]; !accepted || refused[name] != nil {
			snap.reserved = append(snap.reserved, name)
		}

		first := func(m map[string]string, key string) {
			if _, taken := m[key]; !taken {
				m[key] = name
			}
		}

		if _, taken := idx.owners[c.Owner]; !taken {
			idx.owners[c.Owner] = name
		}

		for _, p := range c.Prefixes {
			first(idx.prefixes, p)
		}

		for _, i := range c.Images {
			first(idx.images, i)
		}

		for _, b := range c.Builders {
			first(idx.builders, b)
		}
	}

	for i, files := range loaded {
		view := folderView{views: map[string]*Scope{}, errors: map[string]error{}, unknown: map[string]error{}, digests: map[string]string{}}

		for name, e := range files {
			view.digests[name] = e.digest

			switch {
			case e.err != nil:
				view.errors[name] = e.err
			case owned[i][name] != nil:
				view.errors[name] = owned[i][name]
			case refused[name] != nil:
				view.errors[name] = fmt.Errorf("scope file %s: %w", filepath.Join(folders[i].Dir, name+".json"), refused[name])
			default:
				s := *e.scope
				s.index, s.file = idx, e.digest
				_, s.removing = removing[name]
				view.views[name] = &s
			}
		}

		for name, err := range view.errors {
			view.unknown[name] = fmt.Errorf("%w: %w", ErrUnknown, err)
		}

		snap.folders[i] = view
	}

	return snap, next
}

// ownersApart refuses the files of one scope name that say different owners in different folders: one name is
// one scope, so what one of them may do the other's client would do too. The file with the owner held for
// the name keeps working and the others are refused; where none is held, all are. A file that can't be read
// now still counts, by the owner held.
func ownersApart(folders []Folder, loaded []map[string]entry, held map[string]claims, keepHeld bool) []map[string]error {
	apart := make([]map[string]error, len(loaded))
	owners := map[string]map[Label][]string{}
	unread := map[string]bool{}

	for i, files := range loaded {
		apart[i] = map[string]error{}

		for name, e := range files {
			if e.err != nil {
				unread[name] = true

				continue
			}

			if owners[name] == nil {
				owners[name] = map[Label][]string{}
			}

			owners[name][e.scope.Owner] = append(owners[name][e.scope.Owner], filepath.Join(folders[i].Dir, name+".json"))
		}
	}

	for i, files := range loaded {
		for name, e := range files {
			if e.err != nil {
				continue
			}

			h, isHeld := held[name]
			if e.scope.Owner == h.Owner || len(owners[name]) == 1 && !(isHeld && (keepHeld || unread[name])) {
				continue
			}

			own := filepath.Join(folders[i].Dir, name+".json")

			var others []string

			for owner, files := range owners[name] {
				if owner != e.scope.Owner {
					others = append(others, fmt.Sprintf("%s=%s in %s", owner.Key, owner.Value, strings.Join(files, ", ")))
				}
			}

			sort.Strings(others)

			why := "the scope " + name + " has another owner"
			if len(others) > 0 {
				why += " (" + strings.Join(others, "; ") + ")"
			}

			if _, there := owners[name][h.Owner]; isHeld && !there {
				why += fmt.Sprintf(", and %s=%s is held for it while its other file, or a scopes folder, can't be read", h.Owner.Key, h.Owner.Value)
			}

			apart[i][name] = fmt.Errorf("scope file %s: owner: %s: a name is one scope on every listener, with one owner. Give this scope another name, or both files the same owner", own, why)
		}
	}

	return apart
}

// overlaps refuses a scope whose builder's name a scope's prefix covers (its own, or another's): a
// builder is named exactly, a container of a scope's by its prefixes, and one name would be both.
// So too a scope whose alias on a shared network is under another scope's prefix: Docker's DNS would
// answer that scope's container's name with this one's address. As
// with a claim two scopes want, the one that held its claim before keeps it and the other is refused;
// if both or neither held theirs, both are. A scope reserved, or refused already, only keeps others
// out. It tells whether it refused any.
func overlaps(names []string, proposed map[string]claims, valid map[string]claims, held map[string]claims, refused map[string]error) bool {
	byPrefix := map[string][]string{}

	for _, name := range names {
		if c, ok := proposed[name]; ok {
			for _, p := range c.Prefixes {
				byPrefix[p] = append(byPrefix[p], name)
			}
		}
	}

	more := false

	refuse := func(name string, err error) {
		if _, ok := valid[name]; ok && refused[name] == nil {
			refused[name] = err
			more = true
		}
	}

	// contest refuses, of a scope's name and another's prefix that covers it, the one that didn't
	// hold its claim before; both if both or neither did.
	contest := func(name, other string, nameHeld, prefixHeld bool, err error) {
		switch {
		case nameHeld && !prefixHeld:
			refuse(other, err)
		case prefixHeld && !nameHeld:
			refuse(name, err)
		default:
			refuse(name, err)
			refuse(other, err)
		}
	}

	for _, name := range names {
		c, ok := proposed[name]
		if !ok {
			continue
		}

		for _, b := range c.Builders {
			// A prefix covers a name it starts and that goes beyond it (Names)
			for n := 1; n < len(b); n++ {
				p := b[:n]

				for _, other := range byPrefix[p] {
					if name == other {
						refuse(name, fmt.Errorf("builders: %q is under its own prefix %q: a builder's name can't be one of its containers' names", b, p))

						continue
					}

					err := fmt.Errorf("builders: scope %s's builder %q is under scope %s's prefix %q: a builder's name can't be a scope's container's name", name, b, other, p)

					contest(name, other, held[name].has(claim{"builders", b}), held[other].has(claim{"prefixes", p}), err)
				}
			}
		}

		// An alias under a scope's prefix is that scope's, as a container's name is: the longest
		// prefix that covers it decides whose (Names). One under no prefix is shared, or claimed by
		// name if it's dotted (each).
		for _, key := range c.Aliases {
			network, alias, _ := strings.Cut(key, "/")

			for n := len(alias) - 1; n > 0; n-- {
				p := alias[:n]

				owners := byPrefix[p]
				if len(owners) == 0 {
					continue
				}

				if !slices.Contains(owners, name) {
					for _, other := range owners {
						err := fmt.Errorf("aliases: scope %s's alias %q on %s is under scope %s's prefix %q: it's that scope's name", name, alias, network, other, p)
						contest(name, other, slices.Contains(held[name].Aliases, key), held[other].has(claim{"prefixes", p}), err)
					}
				}

				break
			}
		}
	}

	return more
}

// collision says why a scope is refused: a claim another scope has, or that several want.
func collision(x claim, name string, who, incumbents []string) error {
	key := fmt.Sprintf("%q", x.key)

	switch x.kind {
	case "owner":
		key = x.key
	case "aliases":
		network, alias, _ := strings.Cut(x.key, "/")
		key = fmt.Sprintf("%q on %s", alias, network)
	}

	if len(incumbents) == 1 {
		return fmt.Errorf("%s: %s is scope %s's already", x.kind, key, incumbents[0])
	}

	others := slices.DeleteFunc(slices.Clone(who), func(n string) bool { return n == name })

	return fmt.Errorf("%s: %s is also scope %s's, and no one held it before: each is refused until only one claims it", x.kind, key, strings.Join(others, ", "))
}

func equalHeld(a, b map[string]claims) bool {
	if len(a) != len(b) {
		return false
	}

	for name, x := range a {
		y, ok := b[name]
		if !ok || x.Owner != y.Owner || !slices.Equal(x.Prefixes, y.Prefixes) || !slices.Equal(x.Images, y.Images) || !slices.Equal(x.Builders, y.Builders) || !slices.Equal(x.Aliases, y.Aliases) {
			return false
		}
	}

	return true
}

// SocketsFailed tells why a listener's scopes' sockets couldn't be opened, at its last scan: Status says so
// from the next Publish on.
func (r *Registry) SocketsFailed(listener string, why map[string]string) {
	r.published.Lock()
	defer r.published.Unlock()

	told := maps.Clone(r.published.told)
	if told == nil {
		told = map[string]map[string]string{}
	}

	told[listener] = why
	r.published.told = told
}

// Publish makes the snapshot in use the one Status answers from. Serve calls it once the sockets are
// in line with the snapshot, so a scope Status says is loaded has its socket open, or SocketError says why
// not.
func (r *Registry) Publish() {
	snap := r.snapshot.Load()

	r.published.Lock()
	defer r.published.Unlock()

	if snap == nil || snap == r.published.snap && maps.EqualFunc(r.published.sockets, r.published.told, maps.Equal[map[string]string]) {
		return
	}

	r.published.snap, r.published.sockets = snap, r.published.told
	close(r.published.next)
	r.published.next = make(chan struct{})
}

// RequestReload asks for a reload and a Publish as soon as possible (Requests), rather than at the
// next scan.
func (r *Registry) RequestReload() {
	select {
	case r.requests <- struct{}{}:
	default:
	}
}

// Requests gives a value when a reload was asked for.
func (r *Registry) Requests() <-chan struct{} {
	return r.requests
}

// Status is what the last published snapshot has of one scope on one listener.
type Status struct {
	Generation uint64
	Listener   string
	Scope      string
	// The SHA-256 of the scope file the state is about ("" when there is none)
	FileSHA256 string
	// "loaded", "refused" (its file isn't valid, or collides, and it holds no claims), "reserved"
	// (refused, but its last valid claims are held for it) or "unknown" (no file)
	State  string
	Reason string
	// When it's loaded: when it expires (zero: never), what happens then, and whether its removal
	// has started
	Expires  time.Time
	OnExpiry string
	Removing bool
	// When it's loaded: why its socket couldn't be opened ("" when it's open, closed at its expiry, or its
	// listener has none)
	SocketError string
}

// Status tells a scope's state on a listener, from the last published snapshot, and gives a channel
// closed when another is published. ok is false for a listener the registry doesn't have.
func (r *Registry) Status(listener, name string) (status Status, next <-chan struct{}, ok bool) {
	folder := -1

	for i, f := range r.folders {
		if f.Listener == listener {
			folder = i
		}
	}

	if folder < 0 {
		return Status{}, nil, false
	}

	r.published.Lock()
	snap, next, sockets := r.published.snap, r.published.next, r.published.sockets
	r.published.Unlock()

	status = Status{Listener: listener, Scope: name, State: "unknown"}
	if snap == nil {
		return status, next, true
	}

	status.Generation = snap.generation
	view := snap.folders[folder]
	digest, present := view.digests[name]

	switch {
	case !present:
	case view.views[name] != nil:
		s := view.views[name]
		status.State, status.FileSHA256 = "loaded", digest
		status.Expires, status.OnExpiry, status.Removing = s.Expires(), cmp.Or(s.OnExpiry, "refuse"), s.removing
		status.SocketError = sockets[listener][name]
	case slices.Contains(snap.reserved, name):
		status.State, status.FileSHA256, status.Reason = "reserved", digest, view.errors[name].Error()
	default:
		status.State, status.FileSHA256, status.Reason = "refused", digest, view.errors[name].Error()
	}

	return status, next, true
}

// NextExpiry is the earliest expiry after a time of the scopes the last reload found, every
// listener's; zero when none expires after it.
func (r *Registry) NextExpiry(after time.Time) time.Time {
	snap := r.snapshot.Load()
	if snap == nil {
		return time.Time{}
	}

	var next time.Time

	for _, f := range snap.folders {
		for _, s := range f.views {
			if at := s.Expires(); at.After(after) && (next.IsZero() || at.Before(next)) {
				next = at
			}
		}
	}

	return next
}

// Listeners names the listeners whose scopes the registry holds.
func (r *Registry) Listeners() []string {
	names := make([]string, len(r.folders))
	for i, f := range r.folders {
		names[i] = f.Listener
	}

	return names
}
