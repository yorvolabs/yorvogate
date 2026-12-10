package gate

import (
	"archive/tar"
	"bytes"
	"net/http"
	"strings"
	"testing"
)

// linkArchive builds a tar from headers, so a test can place a symlink entry and a file reached
// through it, which the shared archive() helper can't express.
func linkArchive(t testing.TB, headers ...*tar.Header) []byte {
	t.Helper()

	var buf bytes.Buffer
	w := tar.NewWriter(&buf)

	for _, h := range headers {
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}

		if h.Typeflag == tar.TypeReg {
			_, _ = w.Write([]byte(h.Linkname)) // Linkname carries the content for a regular entry here
		}
	}

	_ = w.Close()

	return buf.Bytes()
}

func reg(name, content string) *tar.Header {
	return &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg, Linkname: content}
}

func symlink(name, target string) *tar.Header {
	return &tar.Header{Name: name, Linkname: target, Mode: 0o777, Typeflag: tar.TypeSymlink}
}

// A manifest reached only through an intermediate link entry is refused: without this, the gate
// recognizes no manifest (the cleaned name is "d/manifest.json"), forwards the archive, and the
// extractor resolves the link so Docker reads a RepoTag the gate never checked.
func TestALoadArchiveWithASmuggledManifestIsRefused(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	before := d.count()

	hidden := `[{"RepoTags":["quire-sites/blog/app:2"]}]` // another scope's namespace
	body := linkArchive(t, symlink("d", "."), reg("d/manifest.json", hidden))

	status, answer := send(t, server, "POST", "/v1.56/images/load", string(body), asJane)
	if status != http.StatusBadRequest {
		t.Fatalf("status %d %s", status, answer)
	}

	if m := message(t, answer); !strings.Contains(m, "image.load: ") || !strings.Contains(m, "is a link or special entry") {
		t.Errorf("message %q", m)
	}

	if d.count() != before {
		t.Errorf("%d archives reached Docker", d.count()-before)
	}
}

// A Docker 24 save archive that shares a layer writes "<id>/layer.tar" as a symlink to an earlier
// layer's. The gate refuses it, naming the cause and the fix.
func TestALoadArchiveShapedLikeDocker24SharedLayerIsRefused(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	before := d.count()

	manifest := `[{"Config":"a.json","RepoTags":["quire-sites/jane/app:1"],"Layers":["id-a/layer.tar","id-b/layer.tar"]}]`
	body := linkArchive(t,
		reg("manifest.json", manifest),
		reg("a.json", "{}"),
		&tar.Header{Name: "id-a", Typeflag: tar.TypeDir, Mode: 0o755},
		reg("id-a/layer.tar", "layer bytes"),
		&tar.Header{Name: "id-b", Typeflag: tar.TypeDir, Mode: 0o755},
		symlink("id-b/layer.tar", "../id-a/layer.tar"),
	)

	status, answer := send(t, server, "POST", "/v1.56/images/load", string(body), asJane)
	if status != http.StatusBadRequest {
		t.Fatalf("status %d %s", status, answer)
	}

	if m := message(t, answer); !strings.Contains(m, "is a link or special entry") || !strings.Contains(m, "Docker 25") {
		t.Errorf("message %q", m)
	}

	if d.count() != before {
		t.Errorf("%d archives reached Docker", d.count()-before)
	}
}

// A directory entry a legitimate archive carries (the containerd exporter writes them) is read, not
// refused: archiveNames skips it and keeps the names the archive gives.
func TestALoadArchiveWithADirectoryEntryIsAllowed(t *testing.T) {
	body := linkArchive(t,
		&tar.Header{Name: "blobs", Typeflag: tar.TypeDir, Mode: 0o755},
		&tar.Header{Name: "blobs/sha256", Typeflag: tar.TypeDir, Mode: 0o755},
		reg("manifest.json", `[{"RepoTags":["quire-sites/jane/app:1"]}]`),
	)

	names, _, err := archiveNames(bytes.NewReader(body), archiveBounds{})
	if err != nil {
		t.Fatalf("a directory entry was refused: %v", err)
	}

	if len(names) != 1 || names[0] != "quire-sites/jane/app:1" {
		t.Errorf("names %v", names)
	}
}
