package differential

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/yorvolabs/yorvogate/internal/gate"
)

// The filters each of the gate's lists takes are exactly those Docker's own list accepts, read from
// moby's source: one a newer Docker adds, or drops, fails here until it's decided on.
func TestTheFiltersAreDockers(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/moby/moby/v2").Output()
	if err != nil {
		t.Fatal(err)
	}

	daemon := filepath.Join(strings.TrimSpace(string(out)), "daemon")

	for _, c := range []struct{ endpoint, file, variable string }{
		{"container.list", "list.go", "acceptedPsFilterTags"},
		{"container.prune", "prune.go", "containersAcceptedFilters"},
		{"network.list", "network/filter.go", "acceptedFilters"},
		{"network.prune", "network/filter.go", "pruneFilters"},
		{"volume.list", "volume/service/service.go", "acceptedListFilters"},
		{"volume.prune", "volume/service/service.go", "acceptedPruneFilters"},
		// The containerd store's: the classic one takes the same but label!
		{"image.list", "containerd/image_list.go", "acceptedImageFilterTags"},
	} {
		if docker, ours := accepted(t, filepath.Join(daemon, c.file), c.variable), gate.FilterKeys(c.endpoint); !slices.Equal(docker, ours) {
			t.Errorf("%s: Docker takes %v, the gate decides on %v", c.endpoint, docker, ours)
		}
	}
}

// accepted reads the keys of a map[string]bool a file of moby's declares, in order.
func accepted(t *testing.T, file, variable string) []string {
	t.Helper()

	parsed, err := parser.ParseFile(gotoken.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}

	var keys []string

	ast.Inspect(parsed, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || spec.Names[0].Name != variable || len(spec.Values) != 1 {
			return true
		}

		literal, ok := spec.Values[0].(*ast.CompositeLit)
		if !ok {
			t.Fatalf("%s: %s isn't a literal", file, variable)
		}

		for _, element := range literal.Elts {
			pair, ok := element.(*ast.KeyValueExpr)
			if !ok {
				t.Fatalf("%s: %s has an element without a key", file, variable)
			}

			key, ok := pair.Key.(*ast.BasicLit)
			if value, named := pair.Value.(*ast.Ident); !ok || !named || value.Name != "true" {
				t.Fatalf("%s: %s has an element of another form", file, variable)
			}

			name, err := strconv.Unquote(key.Value)
			if err != nil {
				t.Fatal(err)
			}

			keys = append(keys, name)
		}

		return false
	})

	if len(keys) == 0 {
		t.Fatalf("%s: no %s", file, variable)
	}

	slices.Sort(keys)

	return keys
}
