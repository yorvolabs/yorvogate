package gate

import (
	"context"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"maps"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The requests that name an object, REF its place, by the kind of object.
var namingSites = []struct {
	name, kind, method, path, body string
}{
	{name: "a container's inspection", kind: "container", method: "GET", path: "/v1.56/containers/REF/json"},
	{name: "a container's start", kind: "container", method: "POST", path: "/v1.56/containers/REF/start"},
	{name: "a container's removal", kind: "container", method: "DELETE", path: "/v1.56/containers/REF?force=1"},
	{name: "an exec", kind: "container", method: "POST", path: "/v1.56/containers/REF/exec", body: `{"Cmd":["id"]}`},
	{name: "a container connected", kind: "container", method: "POST", path: "/v1.56/networks/jane_default/connect", body: `{"Container":"REF"}`},
	{name: "a container disconnected", kind: "container", method: "POST", path: "/v1.56/networks/jane_default/disconnect", body: `{"Container":"REF"}`},
	{name: "a list since a container", kind: "container", method: "GET", path: "/v1.56/containers/json?filters=" + url.QueryEscape(`{"since":["REF"]}`)},
	{name: "a list before a container", kind: "container", method: "GET", path: "/v1.56/containers/json?filters=" + url.QueryEscape(`{"before":["REF"]}`)},
	{name: "its processes joined", kind: "container", method: "POST", path: "/v1.56/containers/create?name=jane-x-1", body: encode(set(compose(), "HostConfig.PidMode", "container:REF"))},
	{name: "its IPC joined", kind: "container", method: "POST", path: "/v1.56/containers/create?name=jane-x-1", body: encode(set(compose(), "HostConfig.IpcMode", "container:REF"))},
	{name: "its network joined", kind: "container", method: "POST", path: "/v1.56/containers/create?name=jane-x-1", body: encode(set(set(compose(), "HostConfig.NetworkMode", "container:REF"), "NetworkingConfig", nil))},
	{name: "its volumes", kind: "container", method: "POST", path: "/v1.56/containers/create?name=jane-x-1", body: encode(set(compose(), "HostConfig.VolumesFrom", []any{"REF"}))},
	{name: "a network's inspection", kind: "network", method: "GET", path: "/v1.56/networks/REF"},
	{name: "a network's removal", kind: "network", method: "DELETE", path: "/v1.56/networks/REF"},
	{name: "a network connected", kind: "network", method: "POST", path: "/v1.56/networks/REF/connect", body: `{"Container":"jane-php-1"}`},
	{name: "a network disconnected", kind: "network", method: "POST", path: "/v1.56/networks/REF/disconnect", body: `{"Container":"jane-php-1"}`},
	{name: "a network joined at create", kind: "network", method: "POST", path: "/v1.56/containers/create?name=jane-x-1", body: encode(set(set(compose(), "HostConfig.NetworkMode", "REF"), "NetworkingConfig", nil))},
	{name: "an image's inspection", kind: "image", method: "GET", path: "/v1.56/images/REF/json"},
	{name: "an image's history", kind: "image", method: "GET", path: "/v1.56/images/REF/history"},
	{name: "an image saved", kind: "image", method: "GET", path: "/v1.56/images/REF/get"},
	{name: "images saved", kind: "image", method: "GET", path: "/v1.56/images/get?names=REF"},
	{name: "an image tagged", kind: "image", method: "POST", path: "/v1.56/images/REF/tag?repo=quire-sites/jane/new&tag=1"},
	{name: "an image run", kind: "image", method: "POST", path: "/v1.56/containers/create?name=jane-x-1", body: encode(set(compose(), "Image", "REF"))},
	{name: "images since one", kind: "image", method: "GET", path: "/v1.56/images/json?filters=" + url.QueryEscape(`{"since":["REF"]}`)},
	{name: "images before one", kind: "image", method: "GET", path: "/v1.56/images/json?filters=" + url.QueryEscape(`{"before":["REF"]}`)},
}

// A few digits of an ID are answered the same whatever Docker has: one of the scope's own, another's,
// several, or none. At least 12 of them, or its whole ID or name, name an object of its own; another's
// is answered as nothing at all.
func TestAnObjectIsNamedExactly(t *testing.T) {
	d := startDocker(t)
	// Another's container that shares its first digits with jane's own
	d.extra = []fakeObject{{"aaab" + blogPHP[4:], "blog-twin-1", blog}}
	server := gate(t, d, "sites")

	image := func(digit string) string { return strings.Repeat(digit, 64) }
	own := map[string][]string{"container": {janePHP, "jane-php-1"}, "network": {janeNet, "jane_default"}, "image": {image("2"), "quire-sites/jane/php-prod"}}
	others := map[string][]string{"container": {blogPHP, "blog-php-1"}, "network": {blogNet, "blog_default"}, "image": {image("3"), "quire-sites/blog/php-prod"}}
	// Several containers' prefix; the images' and networks' is one object's
	several := map[string]string{"container": "aaa", "network": "ddd", "image": "222"}

	for _, c := range namingSites {
		ask := func(ref string) (int, string, bool) {
			before := d.count()
			status, answer := send(t, server, c.method, strings.ReplaceAll(c.path, "REF", ref), strings.ReplaceAll(c.body, "REF", ref), asJane)

			// The reference itself is the client's
			return status, strings.ReplaceAll(answer, ref, "REF"), d.count() != before
		}

		wantStatus, want, _ := ask("01234567")
		if wantStatus != http.StatusNotFound && wantStatus != http.StatusForbidden || !strings.Contains(want, "yorvogate: ") || !strings.Contains(want, "at least 12 of its digits") {
			t.Errorf("%s: no such short ID: %d %s", c.name, wantStatus, want)
		}

		for _, ref := range []string{own[c.kind][0][:1], own[c.kind][0][:4], own[c.kind][0][:11], others[c.kind][0][:1], others[c.kind][0][:4], others[c.kind][0][:11], several[c.kind]} {
			// One digit is anywhere in an answer: only its status and its going to Docker are compared
			if status, answer, went := ask(ref); status != wantStatus || went || len(ref) > 1 && answer != want {
				t.Errorf("%s: %s: %d %s (to Docker: %v), not %d %s", c.name, ref, status, answer, went, wantStatus, want)
			}
		}

		nothing, nothingSaid, _ := ask("0123456789abcdef")

		for _, ref := range []string{others[c.kind][0][:12], others[c.kind][0], others[c.kind][1]} {
			status, answer, went := ask(ref)

			// A name in another's namespace is refused by itself, whether or not it's there
			if ref == others["image"][1] && c.name == "an image run" && status == http.StatusForbidden && strings.Contains(answer, "in a protected namespace") && !went {
				continue
			}

			if status != nothing || answer != nothingSaid || went {
				t.Errorf("%s: another's %s: %d %s (to Docker: %v), not %d %s", c.name, ref, status, answer, went, nothing, nothingSaid)
			}
		}

		for _, ref := range append([]string{own[c.kind][0][:12]}, own[c.kind]...) {
			if status, answer, went := ask(ref); status != http.StatusOK || !went {
				t.Errorf("%s: its own %s: %d %s (to Docker: %v)", c.name, ref, status, answer, went)
			}
		}
	}
}

// A short prefix of an object too large to read is answered as nothing: that it's large says it's there.
func TestALargeObjectsPrefixTellsNothing(t *testing.T) {
	d := startDocker(t)
	d.mu.Lock()
	d.imagePad = int(maxImage) + 1
	d.mu.Unlock()
	server := gate(t, d, "sites")

	if status, answer := send(t, server, "GET", "/v1.56/images/3333/json", "", asJane); status != http.StatusNotFound {
		t.Errorf("by a prefix: %d %s", status, answer)
	}

	if status, _ := send(t, server, "GET", "/v1.56/images/alpine:3.22/json", "", asJane); status != http.StatusBadGateway {
		t.Errorf("by its name: %d", status)
	}
}

func TestWhatNamesAnImage(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	img := &image{ID: resolvedID(digest), Tags: []string{"alpine:latest", "host:5000/a/b:1", "cafe:latest"}}
	s := &scoped{ctx: t.Context()}

	for ref, want := range map[string]bool{
		"alpine": true, "alpine:latest": true, "docker.io/library/alpine": true, "index.docker.io/library/alpine:latest": true,
		"alpine@" + digest: true, "alpine:3@" + digest: true, "host:5000/a/b:1": true, "cafe": true,
		digest: true, digest[7:]: true, digest[7:19]: true, digest[:19]: true,
		"alpine:3": false, "host:5000/a/b": false, digest[7:18]: false, digest[:18]: false, "a": false,
		"alpine@sha256:aaaa": false, "@" + digest: false, "alpin": false,
	} {
		found, err := exactly(s, ref, func(context.Context, string, string) (*image, error) { return img, nil }, func(img *image) (resolvedID, bool) {
			return img.ID, imageNamed(img, ref)
		})
		if err != nil || (found != nil) != want {
			t.Errorf("%s: %v %v, not %v", ref, found, err, want)
		}
	}
}

// What a client names is looked up by named* alone. The other lookups are of what Docker itself
// reported, or of a name about to be taken (which must fail when Docker can't tell).
func TestWhatAClientNamesIsLookedUpExactly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	plain := map[string]bool{}

	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		f, err := parser.ParseFile(gotoken.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}

		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}

			ast.Inspect(decl, func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok && slices.Contains([]string{"Container", "Network", "Image"}, s.Sel.Name) {
					on := ""

					switch x := s.X.(type) {
					case *ast.SelectorExpr:
						on = x.Sel.Name
					case *ast.Ident:
						on = x.Name
					}

					if on == "docker" || on == "d" {
						plain[fn.Name.Name] = true
					}
				}

				return true
			})
		}
	}

	want := []string{
		"createContainer", "createNetwork", "rename", // notTaken
		"EgressLeaks", "WithdrawnFrom", "answeringFor", "exec", "external", "hostAccess", "labels", "networked", "ownEndpoints", "withdrawn", // what Docker reported
		"namedContainer", "namedImage", "namedNetwork",
	}
	if got := slices.Sorted(maps.Keys(plain)); !slices.Equal(got, slices.Sorted(slices.Values(want))) {
		t.Errorf("looked up as Docker has it in %v, reviewed in %v", got, want)
	}
}

// Each filter goes to Docker as decided: an object it names by the ID checked, the others as they came,
// and what isn't the scope's, or isn't there, tells nothing.
func TestAListsFiltersAreDecidedOn(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")
	jane, none := "sha256:"+strings.Repeat("2", 64), "sha256:"+strings.Repeat("0", 64)

	for _, c := range []struct {
		list, filters string
		status        int
		key           string
		want          []string
	}{
		{"containers", `{"since":["jane-php-1"]}`, 200, "since", []string{janePHP}},
		{"containers", `{"before":{"jane-php-1":true}}`, 200, "before", []string{janePHP}},
		{"containers", `{"SINCE":["` + janePHP[:12] + `"]}`, 200, "since", []string{janePHP}},
		{"containers", `{"since":["blog-php-1"]}`, 404, "", nil},
		{"containers", `{"since":["nothing"]}`, 404, "", nil},
		{"containers", `{"since":["jane-php-1","blog-php-1"]}`, 404, "", nil},
		{"containers", `{"before":["buildx_buildkit_jane0"]}`, 404, "", nil},
		{"containers", `{"ancestor":["quire-sites/jane/php-prod"]}`, 200, "ancestor", []string{jane}},
		{"containers", `{"ancestor":["quire-sites/blog/php-prod","2222","nothing"]}`, 200, "ancestor", []string{none, none, none}},
		// Its own container may still run it, but an image with no name left may be anyone's
		{"containers", `{"ancestor":["` + strings.Repeat("4", 64) + `"]}`, 200, "ancestor", []string{none}},
		{"containers", `{"id":["` + janePHP[:12] + `"]}`, 200, "id", []string{janePHP[:12]}},
		{"containers", `{"id":["` + blogPHP + `"]}`, 200, "id", []string{blogPHP}},
		{"containers", `{"id":["` + janePHP[:11] + `"]}`, 400, "", nil},
		{"containers", `{"id":["` + janePHP + `0"]}`, 400, "", nil},
		{"containers", `{"id":["jane-php-1"]}`, 400, "", nil},
		{"containers", `{"id":[""]}`, 400, "", nil},
		{"containers", `{"status":["running"]}`, 200, "status", []string{"running"}},
		{"containers", `{"later":["x"]}`, 400, "", nil},
		{"networks", `{"id":["dd"]}`, 200, "id", []string{"dd"}},
		{"networks", `{"since":["x"]}`, 400, "", nil},
		{"volumes", `{"dangling":["true"]}`, 200, "dangling", []string{"true"}},
		{"volumes", `{"id":["x"]}`, 400, "", nil},
		{"images", `{"since":["quire-sites/jane/php-prod"]}`, 200, "since", []string{jane}},
		{"images", `{"before":["quire-sites/blog/php-prod"]}`, 404, "", nil},
		{"images", `{"before":["nothing"]}`, 404, "", nil},
		{"images", `{"reference":["alpine*"]}`, 200, "reference", []string{"alpine*"}},
		{"images", `{"later":["x"]}`, 400, "", nil},
		{"images", `{"since":`, 400, "", nil},
	} {
		path := "/v1.56/" + c.list
		if c.list == "containers" || c.list == "images" {
			path += "/json"
		}

		before := d.count()
		status, answer := send(t, server, "GET", path+"?filters="+url.QueryEscape(c.filters), "", asJane)

		if status != c.status {
			t.Errorf("%s %s: %d %s", c.list, c.filters, status, answer)

			continue
		}

		if status != http.StatusOK {
			if d.count() != before || !strings.Contains(answer, "yorvogate: ") {
				t.Errorf("%s %s: refused, but Docker was asked, or it isn't YorvoGate's: %s", c.list, c.filters, answer)
			}

			continue
		}

		if got := d.lastFilters(t)[c.key]; !slices.Equal(got, c.want) {
			t.Errorf("%s %s: Docker got %v, not %v", c.list, c.filters, got, c.want)
		}
	}
}

// Every endpoint whose parameters have filters has its own table, a search's aside (the registry reads
// them), and each filter says why it's safe or how it's resolved.
func TestEveryListHasItsFilters(t *testing.T) {
	for name, e := range forScopes {
		if _, takes := e.query["filters"]; takes != (filterKeys[name] != nil) && name != "image.search" {
			t.Errorf("%s: takes filters: %v, has a table: %v", name, takes, filterKeys[name] != nil)
		}
	}

	for name, keys := range filterKeys {
		for key, k := range keys {
			if (k.why == "") == (k.resolve == nil) {
				t.Errorf("%s %s: either why it's safe, or how it's resolved", name, key)
			}
		}
	}
}
