package differential

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"path/filepath"
	"sort"
	"testing"

	archive "github.com/moby/go-archive"
)

// smuggleArchive reaches a manifest through an intermediate link, so a flat reader of the tar sees
// the manifest at "d/manifest.json" (a name the gate doesn't recognize) while the real extractor
// resolves the link and writes it at the root.
func smuggleArchive(t testing.TB, hiddenTag string) []byte {
	t.Helper()

	legacy, _ := json.Marshal([]any{map[string]any{"Config": "config.json", "RepoTags": []string{hiddenTag}, "Layers": []string{"layer.tar"}}})

	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	_ = w.WriteHeader(&tar.Header{Name: "d", Typeflag: tar.TypeSymlink, Linkname: ".", Mode: 0o777})
	_ = w.WriteHeader(&tar.Header{Name: "d/manifest.json", Mode: 0o644, Size: int64(len(legacy)), Typeflag: tar.TypeReg})
	_, _ = w.Write(legacy)
	_ = w.Close()

	return buf.Bytes()
}

// regularPaths is the set of regular-file paths the pinned extractor writes when it unpacks the
// archive into a fresh root — what Docker's classic store actually reads.
func regularPaths(t testing.TB, body []byte) map[string]bool {
	t.Helper()

	dest := t.TempDir()
	if err := archive.Untar(bytes.NewReader(body), dest, &archive.TarOptions{NoLchown: true}); err != nil {
		t.Fatalf("extract: %v", err)
	}

	out := map[string]bool{}
	_ = filepath.WalkDir(dest, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}

		rel, _ := filepath.Rel(dest, p)
		out[filepath.ToSlash(rel)] = true

		return nil
	})

	return out
}

// tarRegularPaths is the set of regular-file paths the archive literally contains, cleaned the way
// the gate cleans them.
func tarRegularPaths(t testing.TB, body []byte) map[string]bool {
	t.Helper()

	out := map[string]bool{}
	tr := tar.NewReader(bytes.NewReader(body))

	for {
		h, err := tr.Next()
		if err != nil {
			break
		}

		if h.Typeflag == tar.TypeReg {
			out[filepath.ToSlash(filepath.Clean(h.Name))] = true
		}
	}

	return out
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}

	sort.Strings(out)

	return out
}

// The gate refuses an archive whose manifest is reachable only through a link: the extractor would
// otherwise read a name the gate never checked.
func TestTheGateRefusesALinkSmuggledManifest(t *testing.T) {
	s := newSuite(t)

	o := s.send(asJane("POST", "/v1.56/images/load", "application/x-tar", smuggleArchive(t, "quire-sites/blog/app:2")))
	if o.kind != refusedByGate {
		t.Fatalf("the gate forwarded a link-smuggled archive: %s", o)
	}

	// The gap it closes: extracted to a root, the archive surfaces a manifest the flat tar never
	// showed at a recognized path, so the gate had to refuse rather than read names flatly.
	extracted := regularPaths(t, smuggleArchive(t, "quire-sites/blog/app:2"))
	flat := tarRegularPaths(t, smuggleArchive(t, "quire-sites/blog/app:2"))
	if extracted["manifest.json"] && flat["manifest.json"] {
		t.Fatalf("the archive isn't a smuggle: manifest.json is a literal entry too")
	}
}

// readEntries / writeEntries let a case transform a valid archive (prefix names, prepend directory
// entries) without re-deriving its blobs.
type tentry struct {
	h    *tar.Header
	body []byte
}

func readEntries(t testing.TB, body []byte) []tentry {
	t.Helper()

	var out []tentry
	tr := tar.NewReader(bytes.NewReader(body))

	for {
		h, err := tr.Next()
		if err != nil {
			break
		}

		var b []byte
		if h.Typeflag == tar.TypeReg {
			b, _ = io.ReadAll(tr)
		}

		out = append(out, tentry{h, b})
	}

	return out
}

func writeEntries(t testing.TB, entries []tentry) []byte {
	t.Helper()

	var buf bytes.Buffer
	w := tar.NewWriter(&buf)

	for _, e := range entries {
		if err := w.WriteHeader(e.h); err != nil {
			t.Fatal(err)
		}

		if e.h.Typeflag == tar.TypeReg {
			_, _ = w.Write(e.body)
		}
	}

	_ = w.Close()

	return buf.Bytes()
}

// The invariant over the whole class: whatever the archive, the gate either refuses it or forwards
// one that extracts to exactly the regular files it literally contains. A name or blob Docker reads
// that the gate never checked would break it. This holds against future extractor behaviour: it
// compares the real extractor's output, not a model of it.
func TestWhatTheExtractorWritesIsWhatTheArchiveContains(t *testing.T) {
	s := newSuite(t)

	valid := imageArchive(t, "quire-sites/jane/app:2")

	dotSlash := readEntries(t, valid)
	for i := range dotSlash {
		dotSlash[i].h.Name = "./" + dotSlash[i].h.Name
	}

	withDirs := append([]tentry{
		{h: &tar.Header{Name: "blobs", Typeflag: tar.TypeDir, Mode: 0o755}},
		{h: &tar.Header{Name: "blobs/sha256", Typeflag: tar.TypeDir, Mode: 0o755}},
	}, readEntries(t, valid)...)

	cases := map[string][]byte{
		"a legitimate archive":           valid,
		"names with a ./ prefix":         writeEntries(t, dotSlash),
		"a directory entry before files": writeEntries(t, withDirs),
		"a symlink parent":               smuggleArchive(t, "quire-sites/blog/app:2"),
		"a chain of two symlinks":        writeEntries(t, []tentry{{h: &tar.Header{Name: "a", Typeflag: tar.TypeSymlink, Linkname: ".", Mode: 0o777}}, {h: &tar.Header{Name: "a/b", Typeflag: tar.TypeSymlink, Linkname: ".", Mode: 0o777}}, {h: &tar.Header{Name: "a/b/manifest.json", Typeflag: tar.TypeReg, Size: 2}, body: []byte("[]")}}),
		"a hardlink to manifest.json":    writeEntries(t, []tentry{{h: &tar.Header{Name: "manifest.json", Typeflag: tar.TypeReg, Size: 2}, body: []byte("[]")}, {h: &tar.Header{Name: "x", Typeflag: tar.TypeLink, Linkname: "manifest.json"}}}),
		"a directory, then a file by it": writeEntries(t, []tentry{{h: &tar.Header{Name: "x", Typeflag: tar.TypeDir, Mode: 0o755}}, {h: &tar.Header{Name: "x", Typeflag: tar.TypeReg, Size: 2}, body: []byte("[]")}}),
	}

	// The benign cases must be forwarded, so the comparison below isn't vacuous.
	forwarded := map[string]bool{"a legitimate archive": true, "names with a ./ prefix": true, "a directory entry before files": true}

	for name, body := range cases {
		o := s.send(asJane("POST", "/v1.56/images/load", "application/x-tar", body))
		if o.kind != read {
			if forwarded[name] {
				t.Errorf("%s: expected the gate to forward it, got %s", name, o)
			}

			continue // refused by the gate: the invariant can't be broken
		}

		extracted := regularPaths(t, body)
		literal := tarRegularPaths(t, body)

		if !equalSet(extracted, literal) {
			t.Errorf("%s: gate forwarded it, but the extractor wrote %v while the archive contains %v", name, keys(extracted), keys(literal))
		}
	}
}

func equalSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}

	for k := range a {
		if !b[k] {
			return false
		}
	}

	return true
}
