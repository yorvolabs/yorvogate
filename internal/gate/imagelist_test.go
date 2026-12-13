package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

// smallEntries has an image, or another list's entry, be too large over limit bytes.
func smallEntries(t *testing.T, limit int64) {
	t.Helper()

	image, entry := maxImage, maxEntry
	maxImage, maxEntry = limit, limit

	t.Cleanup(func() { maxImage, maxEntry = image, entry })
}

const janesImage = `{"Id":"sha256:2","RepoTags":["quire-sites/jane/app:1"]}`

// listImagesAs is what jane gets of an image list.
func listImagesAs(docker io.Reader) (string, error) { return filtered(janeImages().imagesFrom, docker) }

// An image too large to list is left out, wherever it is and whoever's it is, and the others are
// listed.
func TestAnImageTooLargeIsLeftOut(t *testing.T) {
	smallEntries(t, 200)

	large := `{"Id":"sha256:1","RepoTags":["quire-sites/jane/large:1"],"Labels":{"a":"` + strings.Repeat("a", 200) + `"}}`
	other := `{"Id":"sha256:3","RepoTags":["quire-sites/jane/app:2"]}`

	for name, c := range map[string]struct {
		list []string
		want string
	}{
		"first":         {[]string{large, janesImage, other}, "[" + janesImage + "," + other + "]"},
		"in the middle": {[]string{janesImage, large, other}, "[" + janesImage + "," + other + "]"},
		"last":          {[]string{janesImage, other, large}, "[" + janesImage + "," + other + "]"},
		"two":           {[]string{large, large, other}, "[" + other + "]"},
		"alone":         {[]string{large}, "[]"},
	} {
		for _, between := range []string{",", " ,\n\t"} {
			if got, err := listImagesAs(strings.NewReader("[" + strings.Join(c.list, between) + "]")); err != nil || got != c.want {
				t.Errorf("%s: %s, %v", name, got, err)
			}
		}
	}
}

// An entry is listed up to the bound, and left out from the next byte on.
func TestAnImagesBoundIsExact(t *testing.T) {
	smallEntries(t, int64(len(janesImage)))

	if got, err := listImagesAs(strings.NewReader("[ " + janesImage + " ]")); err != nil || got != "["+janesImage+"]" {
		t.Errorf("at the bound: %s, %v", got, err)
	}

	maxImage--

	if got, err := listImagesAs(strings.NewReader("[ " + janesImage + " ]")); err != nil || got != "[]" {
		t.Errorf("over it: %s, %v", got, err)
	}
}

// Where an entry ends isn't told by what its strings hold, however the answer is cut into reads.
func TestAnImagesStringsDontEndIt(t *testing.T) {
	for _, label := range []string{`"`, `\`, `\\"`, `"},{`, `]`, `[[{{`, `}}]]`, `\"]}`, `,`, "é <", strings.Repeat(`\`, 7), strings.Repeat(`"\`, 300)} {
		encoded, _ := json.Marshal(map[string]string{label: label})
		tricky := `{"Id":"sha256:1","RepoTags":["quire-sites/jane/t:1"],"Labels":` + string(encoded) + `,"N":[1,-2.5e3,true,null,{"a":[]}]}`
		answer := "[" + tricky + "," + janesImage + "]"

		for _, limit := range []int64{32 << 20, int64(len(tricky)) - 1} {
			smallEntries(t, limit)

			want := []string{"sha256:1", "sha256:2"}
			if limit < int64(len(tricky)) {
				want = want[1:]
			}

			for name, r := range map[string]io.Reader{"whole": strings.NewReader(answer), "byte by byte": iotest.OneByteReader(strings.NewReader(answer)), "with its end": iotest.DataErrReader(strings.NewReader(answer))} {
				got, err := listImagesAs(r)

				var list []struct {
					ID     string `json:"Id"`
					Labels map[string]string
				}

				var ids []string
				if json.Unmarshal([]byte(got), &list) == nil {
					for _, i := range list {
						ids = append(ids, i.ID)
					}
				}

				if err != nil || !slices.Equal(ids, want) || len(ids) == 2 && list[0].Labels[label] != label {
					t.Errorf("%q, %s, at most %d: %s, %v", label, name, limit, got, err)
				}
			}
		}
	}
}

// An answer that ends, or fails, anywhere before its list does is an error, inside an image too large
// to list too; and so is an entry that isn't JSON.
func TestAnImageListCutShortIsAnError(t *testing.T) {
	smallEntries(t, 60)

	large := `{"Id":"sha256:1","Labels":{"a":"` + strings.Repeat("a", 200) + `\""}}`
	answer := "[" + janesImage + "," + large + "]"

	for n := range len(answer) {
		if got, err := listImagesAs(strings.NewReader(answer[:n])); err == nil {
			t.Fatalf("cut at %d of %d: %s", n, len(answer), got)
		}

		failed := errors.New("the connection failed")
		if got, err := listImagesAs(io.MultiReader(strings.NewReader(answer[:n]), iotest.ErrReader(failed))); !errors.Is(err, failed) {
			t.Fatalf("failed at %d of %d: %s, %v", n, len(answer), got, err)
		}
	}

	for _, answer := range []string{`[{"a":}]`, `[{]]`, `[,]`, `[` + janesImage + `,]`, `[` + janesImage + janesImage + `]`, `[` + large + large + `]`, `[` + large + `}`, `[nope]`, `[1]`, `"x"`, `1`, `nul`} {
		if got, err := listImagesAs(strings.NewReader(answer)); err == nil {
			t.Errorf("%s: %s", answer, got)
		}
	}

	for _, answer := range []string{`null`, " null\n", `[]`, ` [ ] `} {
		if got, err := listImagesAs(strings.NewReader(answer)); err != nil || got != strings.TrimSpace(strings.ReplaceAll(answer, "[ ]", "[]")) {
			t.Errorf("%q: %s, %v", answer, got, err)
		}
	}
}

// An image far over the bound is read past without being held.
func TestAnImageFarTooLargeIsntHeld(t *testing.T) {
	var before, most runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&before)

	peak := int64(0)
	measured := func(r io.Reader) io.Reader {
		return io.MultiReader(r, readerFunc(func([]byte) (int, error) {
			runtime.GC()
			runtime.ReadMemStats(&most)
			peak = max(peak, int64(most.HeapAlloc)-int64(before.HeapAlloc))

			return 0, io.EOF
		}))
	}

	pad := strings.Repeat("a", 1<<20)
	parts := []io.Reader{strings.NewReader(`[{"Id":"sha256:1","Labels":{"a":"`)}

	for i := range 200 {
		parts = append(parts, strings.NewReader(pad))
		if i%20 == 0 {
			parts = append(parts, measured(strings.NewReader("")))
		}
	}

	parts = append(parts, strings.NewReader(`"}},`+janesImage+`]`))

	got, err := listImagesAs(io.MultiReader(parts...))
	if err != nil || got != "["+janesImage+"]" {
		t.Fatalf("%.200s, %v", got, err)
	}

	t.Logf("at most %d MiB held of an image of 200 MiB", peak>>20)

	if peak > 4*maxImage {
		t.Errorf("%d MiB held of an image of 200 MiB", peak>>20)
	}
}

// Through the gate: the list and /info's count have the others, and the log has one warning for each
// answer, without what the image's labels say.
func TestAnotherScopesLargeImageFailsNothing(t *testing.T) {
	d := startDocker(t)
	logger, lines := checkedLog(t)
	server := gateLogging(t, d, "sites", logger)

	_, usual := send(t, server, "GET", "/v1.56/images/json", "", asJane)
	_, usualInfo := send(t, server, "GET", "/v1.56/info", "", asJane)

	if strings.Contains(log(lines), "images left out") {
		t.Fatal("a warning with nothing left out")
	}

	smallEntries(t, 4<<10)

	large := `{"Id":"sha256:1","RepoTags":["quire-sites/blog/app:9"],"Labels":{"secret":"` + strings.Repeat("s", 8<<10) + `"}}`

	d.mu.Lock()
	d.imagesBefore = large + "," + large + ","
	d.mu.Unlock()

	if status, answer := send(t, server, "GET", "/v1.56/images/json", "", asJane); status != http.StatusOK || answer != usual {
		t.Errorf("the list: %d %s, want %s", status, answer, usual)
	}

	if n := strings.Count(log(lines), `"images left out"`); n != 1 {
		t.Errorf("%d warnings for one list", n)
	}

	if status, answer := send(t, server, "GET", "/v1.56/info", "", asJane); status != http.StatusOK || answer != usualInfo {
		t.Errorf("/info: %d %s, want %s", status, answer, usualInfo)
	}

	line := lines.waitFor(t, func(l map[string]any) bool { return l["msg"] == "images left out" })
	if line["level"] != "WARN" || line["scope"] != "jane" || fmt.Sprint(line["images_left_out"]) != "2" || line["endpoint"] != "image.list" {
		t.Errorf("the warning: %v", line)
	}

	if n := strings.Count(log(lines), `"images left out"`); n != 2 {
		t.Errorf("%d warnings for a list and an info", n)
	}

	if strings.Contains(log(lines), "sss") {
		t.Error("the log has a label's value")
	}
}

// Only images are left out: a container, network or volume too large still fails its list, and the
// lookup a prune is checked by, so the prune isn't forwarded.
func TestNothingElseTooLargeIsLeftOut(t *testing.T) {
	d, server, _ := pruneGate(t)
	smallEntries(t, 4<<10)

	labels := map[string]string{"com.docker.compose.project": "jane", "example.padding": strings.Repeat("p", 8<<10)}
	d.addObjects(fakeObject{addedID, "jane-large-1", labels})

	for kind, path := range ownedLists {
		if status, answer := send(t, server, "GET", path, "", asJane); status != http.StatusBadGateway || !strings.Contains(answer, string(CodeAnswerTooLarge)) {
			t.Errorf("%s: %d %.200s", kind, status, answer)
		}

		before := d.count()
		if status, answer := send(t, server, "POST", "/v1.56/"+kind+"s/prune", "", asJane); status < 500 || d.count() != before {
			t.Errorf("%s: pruned: %d %.200s", kind, status, answer)
		}
	}
}

// An image YorvoGate would hold too much of isn't used, saying why: not listed, not counted, and a
// container isn't created from it. One within the bound is.
func TestAnImagesBoundIsTheSameEverywhere(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	listed := func() (n int, counted string) {
		_, answer := send(t, server, "GET", "/v1.56/images/json", "", asJane)

		var list []any
		if err := json.Unmarshal([]byte(answer), &list); err != nil {
			t.Fatal(err)
		}

		_, info := send(t, server, "GET", "/v1.56/info", "", asJane)

		var counts struct{ Images int }
		_ = json.Unmarshal([]byte(info), &counts)

		return len(list), fmt.Sprint(counts.Images)
	}

	usual, _ := listed()

	for _, c := range []struct {
		name string
		size int
		fits bool
	}{{"at the bound", int(maxImage), true}, {"over it", int(maxImage) + 1, false}} {
		entry := `{"Id":"sha256:1","RepoTags":["large:1"],"Labels":{"a":""}}`
		entry = strings.Replace(entry, `"a":""`, `"a":"`+strings.Repeat("a", c.size-len(entry))+`"`, 1)

		d.mu.Lock()
		d.imagesBefore, d.imagePad = entry+",", c.size
		d.mu.Unlock()

		want := usual
		if c.fits {
			want++
		}

		if n, counted := listed(); n != want || counted != fmt.Sprint(want) {
			t.Errorf("%s: %d listed, %s counted, want %d", c.name, n, counted, want)
		}

		before := d.count()
		status, answer := send(t, server, "POST", "/v1.56/containers/create?name=jane-php-1", encode(compose()), asJane)

		if c.fits && (status != http.StatusOK || d.count() != before+1) {
			t.Errorf("%s: not created: %d %.300s", c.name, status, answer)
		}

		if !c.fits && (status != http.StatusBadGateway || d.count() != before || !strings.Contains(answer, "YorvoGate doesn't use an image that large")) {
			t.Errorf("%s: created: %d %.300s", c.name, status, answer)
		}
	}
}

// FuzzListEntries: what a list reader gives as an entry is what encoding/json reads as one.
func FuzzListEntries(f *testing.F) {
	for _, seed := range []string{`[]`, `null`, `[{"a":"\\\""},{"b":[1,2,{"c":"]}"}]}]`, `[1,"x",true]`, `[{"a":1},`, `[[],[[]]]`, " [ 1 , 2 ] "} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, answer string) {
		var want []json.RawMessage
		if json.Unmarshal([]byte(answer), &want) != nil {
			return
		}

		var got []json.RawMessage

		l := newImageListReader(t.Context(), iotest.HalfReader(strings.NewReader(answer)), nil)

		null, err := l.list(func(raw json.RawMessage) error {
			got = append(got, slices.Clone(raw))

			return nil
		})

		if err != nil || l.left != 0 || null != (want == nil) || len(got) != len(want) {
			t.Fatalf("%q: %d entries, want %d; %v", answer, len(got), len(want), err)
		}

		// And as a volume list's
		var volumes []json.RawMessage

		v := newListReader(t.Context(), iotest.HalfReader(strings.NewReader(`{"Warnings": ["]}"] , "Volumes":`+answer+`,"A":{}}`)), "volume", maxEntry, failsList, nil)

		err = v.volumes(func(string) error {
			_, err := v.list(func(raw json.RawMessage) error {
				volumes = append(volumes, slices.Clone(raw))

				return nil
			})

			return err
		}, func(string, json.RawMessage) error { return nil })
		if err != nil || len(volumes) != len(want) {
			t.Fatalf("%q: %d volumes, want %d; %v", answer, len(volumes), len(want), err)
		}

		for i := range got {
			if string(got[i]) != string(want[i]) {
				t.Fatalf("%q: entry %d is %s, want %s", answer, i, got[i], want[i])
			}
		}
	})
}
