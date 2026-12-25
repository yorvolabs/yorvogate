package gate

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/yorvolabs/yorvogate/internal/config"
)

// What another owner made under a scope's prefixes before its file was valid (a nested sibling's
// names, taken by the scope whose prefix is shorter) is listed for the operator in the scope's
// status, with whose it is.
func TestScopeStatusListsTakenNames(t *testing.T) {
	trusted, _, sites, _ := statusGate(t)

	sum := writeAtomically(t, sites, "jane", janeFile("one"))
	code, a := status(t, trusted, "/_yorvogate/v1/scopes/jane?listener=sites&sha256="+sum)
	if code != http.StatusOK || a.State != "loaded" {
		t.Fatalf("%d %+v", code, a)
	}

	// The fake Docker's volume jane_stolen, under jane's prefix jane_, carries blog's label
	want := Taken{Kind: "volume", Name: "jane_stolen", Owner: "com.docker.compose.project=blog"}
	if !slices.Contains(a.Taken, want) {
		t.Errorf("taken: %+v, want %+v among them", a.Taken, want)
	}

	// jane's own (jane-php-1, jane_data) and its builder aren't
	for _, tk := range a.Taken {
		if tk.Name == "jane-php-1" || tk.Name == "jane_data" || tk.Name == "buildx_buildkit_jane0" {
			t.Errorf("listed as taken: %+v", tk)
		}
	}
}

// A scope's create of a name another owner's object has is refused, saying it's taken, but not
// whose: another's objects are answered as ones that aren't there. Docker isn't asked to create it.
func TestCreatingATakenNameIsRefused(t *testing.T) {
	d := startDocker(t)
	d.extra = []fakeObject{{"cccc000000000000000000000000000000000000000000000000000000000009", "jane-shop-web-1", map[string]string{"com.docker.compose.project": "jane-shop"}}}
	server := gate(t, d, "sites")
	before := d.count()

	for what, c := range map[string][2]string{
		"a container": {"/v1.56/containers/create?name=jane-shop-web-1", encode(compose())},
		"a volume":    {"/v1.56/volumes/create", `{"Name":"jane_stolen","Labels":{"com.docker.compose.project":"jane"}}`},
	} {
		status, answer := send(t, server, "POST", c[0], c[1], asJane)
		if status != http.StatusConflict || !strings.Contains(message(t, answer), "is taken") || strings.Contains(answer, "blog") || strings.Contains(answer, "jane-shop\"") {
			t.Errorf("%s: %d %s", what, status, answer)
		}
	}

	if d.count() != before {
		t.Errorf("%d creates reached Docker", d.count()-before)
	}

	// Its own names still create
	if status, answer := send(t, server, "POST", "/v1.56/containers/create?name=jane-php-2", encode(compose()), asJane); status != http.StatusOK {
		t.Errorf("its own name: %d %s", status, answer)
	}
}

// sitesConfig is a configuration with one scoped listener, whose scope is jane.
func sitesConfig(t *testing.T, d *docker) *config.Config {
	t.Helper()

	scopes := t.TempDir()
	writeAtomically(t, scopes, "jane", strings.Replace(janeFile("one"), `"prefixes"`, `"networks": {"quire-egress": {}}, "prefixes"`, 1))

	c, err := config.Parse([]byte("version: 1\nupstream: unix://" + d.socket + "\nlisteners:\n  - {name: sites, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: " + scopes + "}\n"))
	if err != nil {
		t.Fatal(err)
	}

	return c
}

// check --docker names every loaded scope's taken names, with whose they are.
func TestCheckWarnsOfTakenNames(t *testing.T) {
	d := startDocker(t)
	c := sitesConfig(t, d)

	registry := Registry(c)
	if err := registry.Reload(); err != nil {
		t.Fatal(err)
	}

	warnings := TakenWarnings(context.Background(), c, registry)
	if !slices.ContainsFunc(warnings, func(w string) bool {
		return strings.Contains(w, `scope jane's volume name "jane_stolen" is taken by com.docker.compose.project=blog`)
	}) {
		t.Errorf("warnings: %q", warnings)
	}
}

// A rename to a name another owner's object has is refused in YorvoGate's words, not Docker's, which
// give the other container's ID.
func TestARenameToATakenNameIsRefused(t *testing.T) {
	d := startDocker(t)
	d.extra = []fakeObject{{addedID, "jane-shop-web-1", map[string]string{"com.docker.compose.project": "jane-shop"}}}
	server := gate(t, d, "sites")
	before := d.count()

	status, answer := send(t, server, "POST", "/v1.56/containers/jane-php-1/rename?name=jane-shop-web-1", "", asJane)
	if status != http.StatusConflict || !strings.Contains(message(t, answer), `container.rename: the name "jane-shop-web-1" is taken`) || strings.Contains(answer, addedID[:12]) || d.count() != before {
		t.Errorf("%d %s", status, answer)
	}

	if status, answer := send(t, server, "POST", "/v1.56/containers/jane-php-1/rename?name=jane-php-9", "", asJane); status != http.StatusOK {
		t.Errorf("a free name: %d %s", status, answer)
	}
}

// On a shared network, Docker's DNS answers a scope's names with any container that has them as its
// hostname or an alias, in any case: another owner's that does is listed, with the network.
func TestTakenListsWhatDockersDNSAnswers(t *testing.T) {
	d := startDocker(t)
	registry := Registry(sitesConfig(t, d))

	if err := registry.Reload(); err != nil {
		t.Fatal(err)
	}

	s, err := registry.Store("sites").Get("jane")
	if err != nil {
		t.Fatal(err)
	}

	blog := map[string]string{"com.docker.compose.project": "blog"}
	d.extra = []fakeObject{{addedID, "Jane-shop-1", blog}}
	d.look("/containers/"+addedID+"/json", `{"Id":"`+addedID+`","Name":"/Jane-shop-1","Config":{"Hostname":"jane-Web-1","Labels":{"com.docker.compose.project":"blog"}},"HostConfig":{},
		"NetworkSettings":{"Networks":{"quire-egress":{"Aliases":["jane-Web-1","`+addedID[:12]+`","jane-api","db"]},"blog_default":{"Aliases":["jane-elsewhere"]}}}}`)

	containerNetworks[addedID] = []string{"quire-egress", "blog_default"}
	t.Cleanup(func() { delete(containerNetworks, addedID) })

	owner := "com.docker.compose.project=blog"
	want := []Taken{
		{Kind: "alias", Name: "jane-api", Owner: owner, Network: "quire-egress"},
		{Kind: "container", Name: "Jane-shop-1", Owner: owner},
		{Kind: "hostname", Name: "jane-Web-1", Owner: owner, Network: "quire-egress"},
	}

	got, err := TakenFrom(t.Context(), NewDocker(d.socket), "1.56", s)
	if err != nil {
		t.Fatal(err)
	}

	got = slices.DeleteFunc(got, func(x Taken) bool { return x.Name == "jane_stolen" || x.Name == "jane-blog-php-1" })
	if !slices.Equal(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}

	for i, says := range []string{"is the alias of a container of " + owner + " on the shared network quire-egress", "is taken in another case by", "is the hostname of a container"} {
		if w := want[i].warning(s); !strings.Contains(w, says) {
			t.Errorf("%q doesn't say %q", w, says)
		}
	}

	// Gone between the list and its inspection
	d.look("/containers/"+addedID+"/json", `{"Id":"`+addedID+`"}`)

	if got, err := TakenFrom(t.Context(), NewDocker(d.socket), "1.56", s); err != nil || slices.ContainsFunc(got, func(x Taken) bool { return x.Network != "" }) {
		t.Errorf("%+v %v", got, err)
	}
}

// The scope's own containers that have what it may not have now are in its status, stopped or running,
// and check --docker warns of them.
func TestWhatWasWithdrawnIsListed(t *testing.T) {
	d := startDocker(t)
	trusted, _, sites, _ := statusGateOn(t, d)
	writeAtomically(t, sites, "ci", ciScope)
	sum := writeAtomically(t, sites, "jane", janeFile("one"))

	of := func() []Withdrawn {
		t.Helper()

		code, a := status(t, trusted, "/_yorvogate/v1/scopes/jane?listener=sites&sha256="+sum)
		if code != http.StatusOK {
			t.Fatalf("%d %+v", code, a)
		}

		return a.Withdrawn
	}
	has := func(list []Withdrawn, container, says string) bool {
		return slices.ContainsFunc(list, func(w Withdrawn) bool {
			return w.Container == container && strings.Contains(strings.Join(w.Has, "; "), says)
		})
	}

	if list := of(); has(list, "jane-php-1", "") {
		t.Errorf("nothing withdrawn: %+v", list)
	}

	containerNetworks[janePHP] = []string{"jane_default", "blog_default"}
	t.Cleanup(func() { containerNetworks[janePHP] = []string{"jane_default"} })

	if list := of(); !has(list, "jane-php-1", "the network blog_default, which isn't one of its own") {
		t.Errorf("%+v", list)
	}

	// Another scope's label on it too: no one's to list
	d.extra = []fakeObject{{bothCont, "jane-both-1", ofBoth}}

	if list := of(); has(list, "jane-both-1", "") {
		t.Errorf("%+v", list)
	}

	// One that joins a container that's gone doesn't fail the status
	d.setHostConfig(janePHP, map[string]any{"NetworkMode": "container:" + strings.Repeat("e", 64)})

	if list := of(); !has(list, "jane-php-1", "networks that couldn't be checked") {
		t.Errorf("%+v", list)
	}
}
