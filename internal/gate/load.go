package gate

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// loadLimiter lets a scope load one image archive at a time. Reading an archive decompresses it,
// which is CPU-bound and uncapped by the on-disk limit (a small archive can decompress to a huge
// one): without this, a scope could run many loads at once and starve the others of CPU. One in
// flight per scope leaves the others' loads (one each) running as before.
type loadLimiter struct {
	mu  sync.Mutex
	sem map[string]*loadSlot
}

// loadSlot is one scope's: its one load at a time, and how many hold it or wait for it. The scope's
// entry goes when the last one releases, so the map holds only scopes loading now.
type loadSlot struct {
	ch      chan struct{}
	holders int
}

func newLoadLimiter() *loadLimiter {
	return &loadLimiter{sem: map[string]*loadSlot{}}
}

// acquireBy blocks until the scope has no other load in flight, and returns a function that releases
// the slot; it gives up when expired fires or ctx ends (then it holds nothing). A load is counted
// before it waits, so a waiting one keeps the entry.
func (l *loadLimiter) acquireBy(ctx context.Context, expired <-chan time.Time, scope string) (func(), error) {
	l.mu.Lock()
	slot, ok := l.sem[scope]
	if !ok {
		slot = &loadSlot{ch: make(chan struct{}, 1)}
		l.sem[scope] = slot
	}
	slot.holders++
	l.mu.Unlock()

	leave := func() {
		l.mu.Lock()
		slot.holders--
		if slot.holders == 0 {
			delete(l.sem, scope)
		}
		l.mu.Unlock()
	}

	select {
	case slot.ch <- struct{}{}:
	case <-expired:
		leave()

		return nil, errors.New("the scope's other load didn't end in time")
	case <-ctx.Done():
		leave()

		return nil, ctx.Err()
	}

	return func() {
		<-slot.ch
		leave()
	}, nil
}

// load checks an image archive before Docker loads it: the names it gives its images must be in the
// scope's own namespaces, or loading it would replace what another scope (or anything else) runs
// under that name. The archive is kept in the spool while it's read, then forwarded from there.
//
// What a load may hold is bounded before it holds it: one load per scope, its bytes on disk
// (spool.limit, reserved as they come), its turn once it's all in (spool.loads), what the archive
// decompresses to and how many entries it has (refused as soon as it passes them, before any name is
// checked), and time (an upload that goes silent or trickles, a check that runs long).
func (s *scoped) load() (err error) {
	// A refused load gives back its file, bytes and turn at once, not after its refusal is answered
	// (and held, see longestHold): another scope's load may need them now.
	defer func() {
		if err != nil && s.cleanup != nil {
			s.cleanup()
			s.cleanup = nil
		}
	}()

	if s.length > s.loadLimit {
		return refuse(http.StatusRequestEntityTooLarge, CodeLoadTooLarge, at(inBody, ""), allowAtMost(s.loadLimit, "bytes"), "image.load: the archive is larger than %d bytes", s.loadLimit)
	}

	if s.length > s.spoolConfig.Limit {
		return refuse(http.StatusRequestEntityTooLarge, CodeLoadTooLarge, at(inBody, ""), allowAtMost(s.spoolConfig.Limit, "bytes"), "image.load: the archive is larger than the image spool (spool.limit, %d bytes)", s.spoolConfig.Limit)
	}

	held := &reservation{spool: s.spool, scope: s.scope.Name, limit: s.spoolConfig.Limit}

	release, err := s.spool.alone(s.ctx, s.scope.Name)
	if err != nil {
		return err
	}

	s.cleanup = release

	file, err := s.spool.spoolFile()
	if err != nil {
		return err
	}

	endTurn := func() {}

	s.cleanup = func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
		held.release()
		endTurn()
		release()
		onUnspool(s.scope.Name)
	}

	onSpool(s.scope.Name)

	stream := newStalled(s.stream, s.stream.Close, readDeadline(s.ctx))
	defer stream.stop()

	held.uploads(stream.end)

	n, err := s.spoolTo(file, stream, held)
	if ended := held.uploaded(); ended != nil {
		return ended
	}

	if err != nil {
		return err
	}

	// All in: its turn to be checked and forwarded
	if endTurn, err = s.takeTurn(); err != nil {
		return err
	}

	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}

	names, contents, err := archiveNames(file, archiveBounds{unpacked: s.unpacked(n), deadline: time.Now().Add(loadCheck), ctx: s.ctx})

	var bound *boundError

	switch {
	case err != nil && s.ctx.Err() != nil:
		return refuse(http.StatusBadRequest, CodeLoadUnreadable, at(inBody, ""), nothingAllowed, "image.load: the client went while its archive was checked")
	case errors.As(err, &bound):
		return refuse(http.StatusRequestEntityTooLarge, bound.code, at(inBody, ""), nothingAllowed, "image.load: %v", bound)
	case err != nil:
		return refuse(http.StatusBadRequest, CodeLoadInvalid, at(inBody, ""), nothingAllowed, "image.load: %v", err)
	}

	for _, name := range names {
		if err := s.ownsImageName(name, "image.load", at(inBody, "")); err != nil {
			return err
		}
	}

	// And it holds everything it refers to, each blob with its digest: else its names could be given
	// to content Docker already has, which may be another scope's.
	if err := contents.complete(); err != nil {
		return refuse(http.StatusBadRequest, CodeLoadInvalid, at(inBody, ""), nothingAllowed, "image.load: %v", err)
	}

	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}

	s.forwardBody, s.forwardLength = file, n

	return nil
}

// takeTurn waits for the load's turn; what it gives ends the turn, and is never nil.
func (s *scoped) takeTurn() (func(), error) {
	end, err := s.spool.turn(s.ctx, s.spoolConfig.Loads)
	if err != nil {
		return func() {}, err
	}

	return end, nil
}

// spoolTo copies the archive into its file, reserving each piece of the budget before it's written. It
// gives the archive's size.
func (s *scoped) spoolTo(file *os.File, stream io.Reader, held *reservation) (int64, error) {
	buf := make([]byte, 256<<10)
	since, came := time.Now(), int64(0)

	var n int64

	for {
		got, err := stream.Read(buf)
		if got > 0 {
			if n+int64(got) > s.loadLimit {
				return n, refuse(http.StatusRequestEntityTooLarge, CodeLoadTooLarge, at(inBody, ""), allowAtMost(s.loadLimit, "bytes"), "image.load: the archive is larger than %d bytes", s.loadLimit)
			}

			if err := held.reserve(int64(got)); err != nil {
				return n, err
			}

			if _, err := file.Write(buf[:got]); err != nil {
				return n, err
			}

			n += int64(got)
			came += int64(got)
		}

		if time.Since(since) >= loadWindow && err == nil {
			if came < loadLeast {
				return n, refuse(http.StatusBadRequest, CodeLoadStalled, at(inBody, ""), nothingAllowed, "image.load: the archive arrives too slowly (under %d bytes in %v)", loadLeast, loadWindow)
			}

			since, came = time.Now(), 0
		}

		switch {
		case errors.Is(err, io.EOF):
			return n, nil
		case errors.Is(err, errStalled):
			return n, refuse(http.StatusBadRequest, CodeLoadStalled, at(inBody, ""), nothingAllowed, "image.load: %v (nothing for %v)", err, loadStall)
		case err != nil:
			return n, refuse(http.StatusBadRequest, CodeLoadUnreadable, at(inBody, ""), nothingAllowed, "image.load: the archive couldn't be read: %v", err)
		}
	}
}

// unpacked is what an archive of n bytes may decompress to.
func (s *scoped) unpacked(n int64) int64 {
	return s.spoolConfig.UnpackedLimit(n)
}

// The most entries an archive may have, as many as the blobs it may refer to: a docker save writes
// about one per blob, and a few more (four per layer on the classic store), so an image of 2,500
// layers still loads.
const maxEntries = maxDescriptors

// archiveBounds are what reading an archive may cost.
type archiveBounds struct {
	unpacked int64
	deadline time.Time
	// Its request's: nothing is read once its client has gone (nil: never)
	ctx context.Context
}

// boundError is an archive past one of its bounds.
type boundError struct {
	code   Code
	reason string
}

func (e *boundError) Error() string { return e.reason }

// bounded counts what the decompressed archive gives, and fails once it passes its bound, or the
// check its deadline.
type bounded struct {
	r      io.Reader
	bounds archiveBounds
	read   int64
}

func (b *bounded) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.read += int64(n)

	switch {
	case b.bounds.ctx != nil && b.bounds.ctx.Err() != nil:
		return n, b.bounds.ctx.Err()
	case b.read > b.bounds.unpacked:
		return n, &boundError{CodeLoadUnpacked, fmt.Sprintf("the archive decompresses to more than %d bytes (spool.unpacked, spool.ratio)", b.bounds.unpacked)}
	case !b.bounds.deadline.IsZero() && time.Now().After(b.bounds.deadline):
		return n, &boundError{CodeLoadUnpacked, fmt.Sprintf("the archive took longer than %v to check", loadCheck)}
	}

	return n, err
}

// archiveNames reads the names an image archive gives its images, wherever a Docker reads them,
// whichever its image store: a Docker archive's manifest.json (RepoTags) and repositories (the
// classic store's legacy format, until Docker 28), an OCI archive's index.json (the containerd
// store). Every name any of them would give is checked, so the store Docker has doesn't matter. Docker loads plain, gzip and bzip2 archives (and xz and zstd, which are refused
// here: YorvoGate can't read them). Only what Docker reads as the same format, to its end, is taken.
//
// It also reads every plain file, hashing it (contents), so the caller can check the archive holds
// everything it refers to.
func archiveNames(r io.Reader, bounds archiveBounds) ([]string, *contents, error) {
	buffered := bufio.NewReader(r)
	magic, _ := buffered.Peek(6)

	var archive io.Reader = buffered

	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(buffered)
		if err != nil {
			return nil, nil, err
		}

		archive = gz
	case bytes.HasPrefix(magic, []byte("BZh")):
		archive = bzip2.NewReader(buffered)
	case bytes.HasPrefix(magic, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}), isZstd(magic):
		return nil, nil, errors.New("xz and zstd archives aren't allowed (send it plain, or gzip)")
	}

	if bounds.unpacked > 0 {
		archive = &bounded{r: archive, bounds: bounds}
	}

	plain := bufio.NewReader(archive)
	if err := startsAsTar(plain); err != nil {
		return nil, nil, err
	}

	reader := tar.NewReader(plain)
	entries := 0
	held := newContents()
	paths := map[string]bool{}
	var names []string

	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return nil, nil, notArchive(err)
		}

		// Before its entry is kept: the maps of what the archive holds grow by one per entry.
		if entries++; entries > maxEntries {
			return nil, nil, &boundError{CodeLoadEntries, fmt.Sprintf("the archive has more than %d entries", maxEntries)}
		}

		// A name is relative and goes nowhere up: an extractor that joins "/manifest.json" or
		// "a/../manifest.json" onto its folder gets the manifest.json this check would read as
		// another file. Docker's own save writes neither.
		if strings.HasPrefix(header.Name, "/") || slices.Contains(strings.Split(header.Name, "/"), "..") {
			return nil, nil, fmt.Errorf("the archive's %q isn't a plain relative path", header.Name)
		}

		name := path.Clean(strings.TrimPrefix(header.Name, "./"))
		named := name == "manifest.json" || name == "index.json" || name == "repositories"

		// Every path once, whatever it is: where the last entry of a name wins, a second one would
		// put other content under a name than what was hashed.
		if paths[name] {
			return nil, nil, fmt.Errorf("the archive has %s twice", name)
		}

		paths[name] = true

		// One of each, a plain file: any other and Docker could read another than this check.
		if named && (held.digests[name] != "" || header.Typeflag != tar.TypeReg) {
			return nil, nil, fmt.Errorf("the archive's %s isn't one plain file", name)
		}

		// Only a regular file or a directory. A docker save archive holds nothing else; a link,
		// device or fifo entry could redirect a later entry to a path this check never recognized,
		// so Docker would read names (and blobs) the check never saw. Docker 24 and earlier wrote a
		// symlink for a layer.tar shared between layers; Docker 25 and later save without links, so
		// re-saving the image with a current Docker produces an archive this accepts.
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir {
			return nil, nil, fmt.Errorf("the archive's %q is a link or special entry; save the image with Docker 25 or later, which writes none", header.Name)
		}

		// A directory holds no content of its own.
		if header.Typeflag == tar.TypeDir {
			continue
		}

		if err := held.add(name, header.Size, reader); err != nil {
			var bound *boundError
			if errors.As(err, &bound) {
				return nil, nil, bound
			}

			return nil, nil, err
		}

		if !named {
			continue
		}

		content, ok := held.json[name]
		if !ok {
			return nil, nil, fmt.Errorf("the archive's %s is larger than %d bytes, or not JSON", name, maxJSON)
		}

		found, err := namesIn(name, content)
		if err != nil {
			return nil, nil, fmt.Errorf("the archive's %s: %w", name, err)
		}

		names = append(names, found...)
	}

	if err := endsAsTar(plain); err != nil {
		return nil, nil, err
	}

	return names, held, nil
}

// isZstd tells whether an archive starts as Docker recognizes zstd: with a frame, or a skippable one
// (0x184D2A50 to 0x184D2A5F, little-endian; RFC 8878, section 3).
func isZstd(magic []byte) bool {
	return bytes.HasPrefix(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}) ||
		len(magic) >= 4 && magic[0]&0xf0 == 0x50 && bytes.Equal(magic[1:4], []byte{0x2a, 0x4d, 0x18})
}

// startsAsTar checks that what will be read as a tar can't be anything else to Docker, which tells
// an archive's format by its first bytes: a tar header (its magic), whose name, those first bytes,
// starts with printable characters only. The compressed formats' magics have others (bzip2's hasn't,
// and is read as bzip2 before). That holds for the outer stream only; inside gzip, a first entry name
// starting "BZh" is read as a tar and accepted, which is safe because Docker decompresses once.
func startsAsTar(r *bufio.Reader) error {
	header, err := r.Peek(tarBlock)
	if err != nil && !errors.Is(err, io.EOF) {
		return notArchive(err)
	}

	if len(header) < tarBlock || !bytes.Equal(header[257:262], []byte("ustar")) {
		return errors.New("not an image archive: it isn't a tar (plain, gzip or bzip2)")
	}

	for _, c := range header[:formatBytes] {
		if c != 0 && (c < ' ' || c > '~') {
			return errors.New("not an image archive: its first entry's name doesn't start with printable characters")
		}
	}

	return nil
}

// A tar's header block, and how many of an archive's first bytes Docker tells its format by.
const (
	tarBlock    = 512
	formatBytes = 10
)

// endsAsTar checks that nothing but padding follows a tar's end: this check wouldn't have read it.
func endsAsTar(r io.Reader) error {
	buf := make([]byte, 32<<10)

	for {
		n, err := r.Read(buf)
		if len(bytes.Trim(buf[:n], "\x00")) > 0 {
			return errors.New("the archive holds data after its end")
		}

		if errors.Is(err, io.EOF) {
			return nil
		}

		if err != nil {
			return notArchive(err)
		}
	}
}

// notArchive is why an archive couldn't be read: the bound it passed, or that it isn't one.
func notArchive(err error) error {
	var bound *boundError
	if errors.As(err, &bound) {
		return bound
	}

	return fmt.Errorf("not an image archive: %w", err)
}

func namesIn(file string, content []byte) ([]string, error) {
	var names []string

	switch file {
	case "manifest.json":
		var manifest []struct {
			RepoTags []string
		}
		if err := json.Unmarshal(content, &manifest); err != nil {
			return nil, err
		}

		for _, m := range manifest {
			names = append(names, m.RepoTags...)
		}
	case "repositories":
		var repositories map[string]map[string]string
		if err := json.Unmarshal(content, &repositories); err != nil {
			return nil, err
		}

		for repo, tags := range repositories {
			for tag := range tags {
				names = append(names, repo+":"+tag)
			}
		}
	case "index.json":
		var index struct {
			Manifests []struct {
				Annotations map[string]string
			}
		}
		if err := json.Unmarshal(content, &index); err != nil {
			return nil, err
		}

		// As containerd names what it imports (Docker 25 to 29 give it no name translator): each
		// image the index lists by its io.containerd.image.name, or else by its
		// org.opencontainers.image.ref.name as it is, a bare one ("latest", "postgres") too. Only the
		// index.json's own entries are named, never those of an index it lists.
		for _, m := range index.Manifests {
			name := m.Annotations["io.containerd.image.name"]
			if name == "" {
				name = m.Annotations["org.opencontainers.image.ref.name"]
			}

			if name != "" {
				names = append(names, name)
			}
		}
	}

	return names, nil
}
