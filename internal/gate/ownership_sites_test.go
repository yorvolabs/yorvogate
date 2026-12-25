package gate

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Objects with jane's owner label and one more under another key: the one scope ci's owner label
// (gateAndDefaults has the scope), the other's an owner no scope has. So the first is no scope's own,
// and the second, the control, is jane's.
const (
	bothNet   = "5555000000000000000000000000000000000000000000000000000000000011"
	aloneNet  = "5555111100000000000000000000000000000000000000000000000000000012"
	bothCont  = "4444000000000000000000000000000000000000000000000000000000000013"
	aloneCont = "4444111100000000000000000000000000000000000000000000000000000014"
	onBoth    = "4444000000000000000000000000000000000000000000000000000000000015"
	onAlone   = "4444111100000000000000000000000000000000000000000000000000000016"
	withBoth  = "4444000000000000000000000000000000000000000000000000000000000017"
	withAlone = "4444111100000000000000000000000000000000000000000000000000000018"

	ciScope = `{"version": 1, "token_sha256": "` + "6161616161616161616161616161616161616161616161616161616161616161" + `", "owner": {"label": "example.ci.job", "value": "job-7"}, "prefixes": ["ci-"], "images": ["ci/"]}`
)

var (
	ofBoth  = map[string]string{"com.docker.compose.project": "jane", "example.ci.job": "job-7"}
	ofJane  = map[string]string{"com.docker.compose.project": "jane", "example.ci.job": "job-8"}
	bothOwn = []fakeObject{{bothCont, "jane-both-1", ofBoth}, {aloneCont, "jane-alone-1", ofJane},
		{onBoth, "jane-on-jane_both", janesOnly}, {onAlone, "jane-on-jane_alone", janesOnly},
		{withBoth, "jane-with-jane_both", janesOnly}, {withAlone, "jane-with-jane_alone", janesOnly}}
	janesOnly = map[string]string{"com.docker.compose.project": "jane"}
)

func init() {
	containerNetworks[onBoth], containerNetworks[onAlone] = []string{"jane_both"}, []string{"jane_alone"}
	containerNetworks[withBoth], containerNetworks[withAlone] = []string{"jane_default"}, []string{"jane_default"}
	containerVolumes[withBoth], containerVolumes[withAlone] = []string{"jane_both"}, []string{"jane_alone"}
	networks = append(networks, fakeObject{bothNet, "jane_both", ofBoth}, fakeObject{aloneNet, "jane_alone", ofJane})
	volumes = append(volumes, fakeObject{"jane_both", "jane_both", ofBoth}, fakeObject{"jane_alone", "jane_alone", ofJane})
}

// ownershipSites are the functions that decide access from an object's labels, each with a request
// that only its check refuses: object is put where the path or the body has "OBJECT".
var ownershipSites = []struct {
	site, name   string
	method, path string
	body         func(object string) string
	container    bool
	status       int
	refused      string
}{
	{site: "volumeSource", name: "a volume mounted", method: "POST", path: "/v1.56/containers/create?name=jane-php-1", body: func(object string) string {
		return encode(set(compose(), "HostConfig.Mounts", []any{map[string]any{"Type": "volume", "Source": object, "Target": "/app/storage"}}))
	}, status: http.StatusForbidden, refused: `the volume "jane_both" isn't its own`},
	{site: "volumeSource", name: "a volume in Binds", method: "POST", path: "/v1.56/containers/create?name=jane-php-1", body: func(object string) string {
		return encode(set(compose(), "HostConfig.Binds", []any{object + ":/data"}))
	}, status: http.StatusForbidden, refused: `the volume "jane_both" isn't its own`},
	{site: "endpoint", name: "a network joined at create", method: "POST", path: "/v1.56/containers/create?name=jane-php-1", body: func(object string) string {
		b := set(compose(), "HostConfig.NetworkMode", object)

		return encode(set(b, "NetworkingConfig.EndpointsConfig", map[string]any{object: map[string]any{}}))
	}, status: http.StatusForbidden, refused: "the network jane_both isn't one of its own"},
	{site: "withdrawn", name: "a container started on a network", method: "POST", path: "/v1.56/containers/jane-on-OBJECT/start", status: http.StatusForbidden, refused: "the network jane_both, which isn't one of its own"},
	{site: "keepsVolume", name: "a container started with a volume", method: "POST", path: "/v1.56/containers/jane-with-OBJECT/start", status: http.StatusForbidden, refused: "a mount of the volume jane_both (it isn't its own)"},
	{site: "ownNetwork", name: "a network deleted", method: "DELETE", path: "/v1.56/networks/OBJECT", status: http.StatusNotFound, refused: "network jane_both not found"},
	{site: "network", name: "a network inspected", method: "GET", path: "/v1.56/networks/OBJECT", status: http.StatusNotFound, refused: "network jane_both not found"},
	{site: "network", name: "a network connected", method: "POST", path: "/v1.56/networks/OBJECT/connect", body: func(string) string {
		return `{"Container":"jane-php-1"}`
	}, status: http.StatusNotFound, refused: "network jane_both not found"},
	{site: "volume", name: "a volume inspected", method: "GET", path: "/v1.56/volumes/OBJECT", status: http.StatusNotFound, refused: "get jane_both: no such volume"},
	{site: "volume", name: "a volume deleted", method: "DELETE", path: "/v1.56/volumes/OBJECT", status: http.StatusNotFound, refused: "get jane_both: no such volume"},
	{site: "owned", name: "a container stopped", container: true, method: "POST", path: "/v1.56/containers/OBJECT/stop", status: http.StatusNotFound, refused: "No such container: jane-both-1"},
	{site: "owned", name: "a container disconnected", container: true, method: "POST", path: "/v1.56/networks/jane_default/disconnect", body: func(object string) string {
		return `{"Container":"` + object + `"}`
	}, status: http.StatusNotFound, refused: "No such container: jane-both-1"},
}

// An object that another scope's owner label also marks is no scope's own, wherever access is decided
// from labels: each request is refused and never reaches Docker. The same request for an object whose
// second label is no scope's passes, so it's that label alone that refuses it.
func TestWhatTwoScopesLabelsMarkIsNoScopesOwn(t *testing.T) {
	d := startDocker(t)
	d.extra = bothOwn
	server := gate(t, d, "sites")

	for _, c := range ownershipSites {
		ask := func(object string) (int, string) {
			if c.container {
				object = strings.Replace(object, "_", "-", 1) + "-1"
			}

			body := ""
			if c.body != nil {
				body = c.body(object)
			}

			return send(t, server, c.method, strings.Replace(c.path, "OBJECT", object, 1), body, asJane)
		}

		before := d.count()

		status, answer := ask("jane_both")
		if status != c.status || !strings.Contains(message(t, answer), "yorvogate: ") || !strings.Contains(message(t, answer), c.refused) {
			t.Errorf("%s (%s), of both scopes: %d %s", c.name, c.site, status, answer)
		}

		if n := d.count() - before; n != 0 {
			t.Errorf("%s (%s), of both scopes: %d requests reached Docker", c.name, c.site, n)
		}

		before = d.count()
		if status, answer := ask("jane_alone"); status != http.StatusOK || d.count() != before+1 {
			t.Errorf("%s (%s), jane's: %d %s, %d requests reached Docker", c.name, c.site, status, answer, d.count()-before)
		}
	}
}

// Access is never decided by Owns, which only says an object has the scope's label: outside ownLabels
// (which checks another scope's label itself) this package calls OwnsAlone. And each function that
// does is one of ownershipSites, so a new one needs its request there, or one that filters a list of
// Docker's (lists_test.go).
func TestOwnershipIsDecidedByOwnsAlone(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	owns, alone := map[string]bool{}, map[string]bool{}

	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		f, err := parser.ParseFile(gotoken.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}

		for _, decl := range f.Decls {
			in := "a declaration in " + name
			if fn, ok := decl.(*ast.FuncDecl); ok {
				in = fn.Name.Name
			}

			ast.Inspect(decl, func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok {
					switch s.Sel.Name {
					case "Owns":
						owns[in] = true
					case "OwnsAlone":
						alone[in] = true
					}
				}

				return true
			})
		}
	}

	if got := slices.Sorted(maps.Keys(owns)); !slices.Equal(got, []string{"ownLabels"}) {
		t.Errorf("Owns is used in %v, not in ownLabels only: decide access with OwnsAlone", got)
	}

	tested := map[string]bool{"ownList": true, "counts": true, "WithdrawnFrom": true}
	for _, c := range ownershipSites {
		tested[c.site] = true
	}

	if got, want := slices.Sorted(maps.Keys(alone)), slices.Sorted(maps.Keys(tested)); !slices.Equal(got, want) {
		t.Errorf("OwnsAlone decides in %v, and ownershipSites has requests for %v", got, want)
	}
}
