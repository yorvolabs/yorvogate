package gate

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

// startingWith is an archive whose first entry's name starts with these bytes.
func startingWith(t *testing.T, first ...byte) []byte {
	t.Helper()

	return archive(t, entry{name: string(first) + "layer", content: "x"})
}

// rawStart is an archive whose first bytes are these, its header's checksum made right.
func rawStart(t *testing.T, first ...byte) []byte {
	t.Helper()

	body := startingWith(t, []byte("entry-name")...)
	copy(body, first)
	copy(body[148:156], "        ")

	sum := 0
	for _, c := range body[:512] {
		sum += int(c)
	}

	for i := 5; i >= 0; i-- {
		body[148+i] = byte('0' + sum&7)
		sum >>= 3
	}

	body[154], body[155] = 0, ' '

	return body
}

// An archive is taken only when its first bytes make it the same format to Docker as to YorvoGate.
func TestAnArchivesFormatIsCertain(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	refused := func(name string, body []byte, words string) {
		t.Helper()

		before := d.count()

		status, answer := send(t, server, "POST", "/v1.56/images/load", string(body), asJane)
		if status != http.StatusBadRequest || !strings.Contains(message(t, answer), "image.load: ") || !strings.Contains(message(t, answer), words) {
			t.Errorf("%s: %d %s, want %q", name, status, answer, words)
		}

		if d.count() != before {
			t.Errorf("%s reached Docker", name)
		}
	}

	for first := 0x50; first <= 0x5f; first++ {
		refused("a skippable zstd frame", rawStart(t, byte(first), 0x2a, 0x4d, 0x18), "xz and zstd archives aren't allowed")
	}

	// Compressed once, it's what is inside that has to be a tar
	refused("zstd in gzip", gzipped(rawStart(t, 0x50, 0x2a, 0x4d, 0x18)), "printable characters")
	refused("a name of other bytes", rawStart(t, 0x1f), "printable characters")
	refused("the last of the first bytes", rawStart(t, []byte("abcdefghi\x7f")...), "printable characters")
	refused("no tar", bytes.Repeat([]byte("x"), 1024), "isn't a tar")
	refused("nothing", make([]byte, 1024), "isn't a tar")
	refused("less than a header", []byte("short"), "isn't a tar")

	for name, first := range map[string][]byte{
		"near a skippable frame, below": {0x4f, 0x2a, 0x4d, 0x30},
		"near a skippable frame, above": {0x60, 0x2a, 0x4d, 0x30},
		"the first printable one":       []byte(" ~"),
		"other bytes past the first":    []byte("abcdefghij\x7f"),
	} {
		if status, answer := send(t, server, "POST", "/v1.56/images/load", string(rawStart(t, first...)), asJane); status != http.StatusOK {
			t.Errorf("%s: %d %s", name, status, answer)
		}
	}
}

// Nothing but padding follows an archive's end: what does was never checked.
func TestAnArchiveEndsWhereItsTarDoes(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")
	own := ociArchive(t, "quire-sites/jane/app:1")
	after := func(more ...byte) []byte { return append(bytes.Clone(own), more...) }

	for name, body := range map[string][]byte{
		"padded":               after(make([]byte, 100<<10)...),
		"padded, compressed":   gzipped(after(make([]byte, 100<<10)...)),
		"compressed in pieces": append(gzipped(own[:700]), gzipped(own[700:])...),
	} {
		if status, answer := send(t, server, "POST", "/v1.56/images/load", string(body), asJane); status != http.StatusOK {
			t.Errorf("%s: %d %s", name, status, answer)
		}
	}

	before := d.count()

	for name, c := range map[string]struct {
		body  []byte
		words string
	}{
		"another archive":             {after(ociArchive(t, "postgres:18")...), "data after its end"},
		"a byte":                      {after('x'), "data after its end"},
		"a byte after padding":        {after(append(make([]byte, 100<<10), 'x')...), "data after its end"},
		"another archive, compressed": {gzipped(after(ociArchive(t, "postgres:18")...)), "data after its end"},
		"a second compressed one":     {append(gzipped(own), gzipped(ociArchive(t, "postgres:18"))...), "data after its end"},
		"other data after the gzip":   {append(gzipped(own), "other"...), "not an image archive"},
	} {
		status, answer := send(t, server, "POST", "/v1.56/images/load", string(c.body), asJane)
		if status != http.StatusBadRequest || !strings.Contains(message(t, answer), c.words) {
			t.Errorf("%s: %d %s, want %q", name, status, answer, c.words)
		}
	}

	if d.count() != before {
		t.Errorf("%d archives reached Docker", d.count()-before)
	}

	// What follows the end counts as what the archive decompresses to
	if _, _, err := archiveNames(bytes.NewReader(gzipped(after(make([]byte, 1<<20)...))), archiveBounds{unpacked: 512 << 10}); err == nil || !strings.Contains(err.Error(), "decompresses to more") {
		t.Errorf("padding past the bound: %v", err)
	}
}
