package gate

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// Every field of an answer about an object scopes share has one decision, so one a newer Docker adds
// fails here until it's decided on (it's left out meanwhile).
func TestEveryAnswerFieldIsDecidedOn(t *testing.T) {
	for _, r := range []*reply{historyReply, networkReply, imageListReply, imageInspectReply, manifestReply, platformReply, identityReply, pullReply, signatureReply} {
		decisions := map[string]int{}

		for _, name := range r.keep {
			decisions[name]++
		}

		for name := range r.change {
			decisions[name]++
		}

		for name, why := range r.out {
			decisions[name]++

			if why == "" {
				t.Errorf("%s.%s is left out without a reason", r.of, name)
			}
		}

		for _, f := range exported(r.of) {
			if n := decisions[apiName(f)]; n != 1 {
				t.Errorf("%s.%s has %d decisions", r.of, apiName(f), n)
			}

			delete(decisions, apiName(f))
		}

		for name := range decisions {
			t.Errorf("%s has no field %s", r.of, name)
		}
	}
}

// says answers the next requests with one body.
func (d *docker) says(answer string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.answerWriter = func(w io.Writer) { _, _ = io.WriteString(w, answer) }
}

// A network's inspection says nothing of the containers it leaves out: not how many addresses are used.
func TestANetworksAnswerIsItsOwn(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	for _, path := range []string{"quire-link-jane", "jane_default"} {
		d.says(`{"Name":"n","Id":"` + linkNet + `","IPAM":{"Config":[{"Subnet":"10.0.0.0/8"}]},"Containers":{"` + janePHP + `":{"Name":"jane-php-1"},"` + blogPHP + `":{"Name":"blog-php-1"}},
			"Status":{"IPAM":{"Subnets":{"10.0.0.0/8":{"IPsInUse":5}}}},"Services":{"s":{}},"Peers":[{"Name":"p"}],"Later":1}`)

		status, answer := send(t, server, "GET", "/v1.56/networks/"+path+"?verbose=1", "", asJane)

		var got map[string]json.RawMessage
		if err := json.Unmarshal([]byte(answer), &got); err != nil || status != http.StatusOK {
			t.Fatalf("%d %s", status, answer)
		}

		for _, name := range []string{"Status", "Services", "Peers", "Later"} {
			if _, ok := got[name]; ok {
				t.Errorf("%s: %s is there: %s", path, name, answer)
			}
		}

		if got["Name"] == nil || got["IPAM"] == nil || !strings.Contains(answer, janePHP) || strings.Contains(answer, "blog") {
			t.Errorf("%s: %s", path, answer)
		}
	}

	d.says(`{"Name":"n","Containers":null}`)

	if _, answer := send(t, server, "GET", "/v1.56/networks/jane_default", "", asJane); answer != `{"Containers":null,"Name":"n"}` {
		t.Errorf("no containers: %s", answer)
	}
}

const sharedImage = `{"Id":"sha256:1","RepoTags":["busybox:1","quire-sites/blog/tools:1"],"RepoDigests":["busybox@sha256:d","quire-sites/blog/tools@sha256:d"],
	"Containers":7,"SharedSize":123,"Metadata":{"LastTagTime":"2026-12-24T17:00:00Z"},"Size":5,"Container":"` + blogPHP + `","ContainerConfig":{"Hostname":"bbbb"},"Later":"blog",
	"Descriptor":{"digest":"sha256:1","annotations":{"io.containerd.image.name":"docker.io/quire-sites/blog/tools:1","other":"kept"}},
	"Identity":{"Pull":[{"Repository":"docker.io/quire-sites/blog/tools"},{"Repository":"docker.io/library/busybox"}],"Signature":[{"Name":"n","DockerReference":"quire-sites/blog/tools:1"}],"Build":[{"Ref":"r"}]},
	"Manifests":[{"ID":"m","Kind":"image","Descriptor":{"digest":"sha256:m"},"Later":"blog","ImageData":{"Platform":{"os":"linux"},"Size":{"Unpacked":1},"Containers":["` + janePHP + `","` + blogPHP + `"],
		"Identity":{"Pull":[{"Repository":"quire-sites/blog/tools"}]},"Later":"blog"}},{"ID":"a","AttestationData":{"For":"sha256:m"},"ImageData":null}]}`

// An image's answers say nothing of who else uses it: which containers run it and how many, what it
// shares with others, or the names it has that aren't the scope's to see.
func TestAnImagesAnswersAreOfTheImage(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	listed, err := listImagesAs(strings.NewReader("[" + sharedImage + "]"))
	if err != nil {
		t.Fatal(err)
	}

	d.says(sharedImage)
	_, inspected := send(t, server, "GET", "/v1.56/images/busybox:1/json?manifests=1", "", asJane)

	manifests := `[{"Descriptor":{"digest":"sha256:m"},"ID":"m","ImageData":{"Containers":[],"Identity":{"Pull":[]},"Platform":{"os":"linux"},"Size":{"Unpacked":1}},"Kind":"image"},{"AttestationData":{"For":"sha256:m"},"ID":"a","ImageData":null}]`
	names := `"RepoDigests":["busybox@sha256:d"],"RepoTags":["busybox:1"]`
	descriptor := `"Descriptor":{"annotations":{"other":"kept"},"digest":"sha256:1"}`

	if want := `[{"Containers":-1,` + descriptor + `,"Id":"sha256:1","Manifests":` + manifests + `,` + names + `,"SharedSize":-1,"Size":5}]`; listed != want {
		t.Errorf("listed:\n%s\nnot\n%s", listed, want)
	}

	if want := `{` + descriptor + `,"Id":"sha256:1","Identity":{"Build":[{"Ref":"r"}],"Pull":[{"Repository":"docker.io/library/busybox"}],"Signature":[{"Name":"n"}]},"Manifests":` + manifests + `,` + names + `,"Size":5}`; inspected != want {
		t.Errorf("inspected:\n%s\nnot\n%s", inspected, want)
	}
}

// An answer that isn't what Docker's type has is an error, never passed on.
func TestAnAnswerOfAnotherShapeIsAnError(t *testing.T) {
	for _, field := range []string{`"RepoDigests":1`, `"Descriptor":[]`, `"Descriptor":{"annotations":[]}`, `"Manifests":{}`, `"Manifests":[{"ImageData":[]}]`,
		`"Manifests":[{"ImageData":{"Identity":{"Pull":{}}}}]`, `"Manifests":[{"ImageData":{"Identity":{"Pull":[{"Repository":1}]}}}]`} {
		if got, err := listImagesAs(strings.NewReader(`[{"RepoTags":["alpine:1"],` + field + `}]`)); err == nil {
			t.Errorf("%s: %s", field, got)
		}
	}
}

// Where a body's type has a list or a map of pointers, by path.
func pointers(t reflect.Type, path string, seen map[reflect.Type]bool, found func(path string, kind reflect.Kind)) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	switch t.Kind() {
	case reflect.Slice, reflect.Map:
		if t.Elem().Kind() == reflect.Pointer {
			found(path, t.Kind())
		}

		if t.Kind() == reflect.Slice {
			pointers(t.Elem(), path+"[]", seen, found)
		} else {
			pointers(t.Elem(), path+"{}", seen, found)
		}
	case reflect.Struct:
		if seen[t] {
			return
		}

		seen[t] = true
		defer delete(seen, t)

		for _, f := range exported(t) {
			at := path
			if !f.Anonymous {
				at = strings.TrimPrefix(path+"."+apiName(f), ".")
			}

			pointers(f.Type, at, seen, found)
		}
	}
}

// A null in any list of pointers a body can hold is refused, wherever it is in the list, naming its
// place; and each map of pointers is one whose null a rule reads.
func TestEveryNullInABodyIsDecidedOn(t *testing.T) {
	lists, maps := 0, map[string]bool{}

	for _, b := range bodies {
		pointers(b.of.of, "", map[reflect.Type]bool{}, func(path string, kind reflect.Kind) {
			if kind == reflect.Map {
				maps[b.endpoint+" "+path] = true

				return
			}

			lists++

			for value, place := range map[string]string{"[null]": "[0]", "[{},null]": "[1]"} {
				body := value

				steps := strings.Split(path, ".")
				for i := len(steps) - 1; i >= 0; i-- {
					if strings.ContainsAny(steps[i], "[{") {
						t.Fatalf("%s %s: a list inside a list isn't tried", b.endpoint, path)
					}

					body = `{"` + steps[i] + `":` + body + `}`
				}

				err := decode([]byte(body), reflect.New(b.of.of).Interface())
				if err == nil || !strings.Contains(err.Error(), path+place+" is null") {
					t.Errorf("%s %s: %v", b.endpoint, body, err)
				}
			}
		})
	}

	if lists < 10 {
		t.Errorf("only %d lists of pointers found", lists)
	}

	if len(maps) != 1 || !maps["container.create NetworkingConfig.EndpointsConfig"] {
		t.Errorf("maps of pointers: %v", maps)
	}
}

// Docker panics on a null ulimit each time it reads the container, so none is made with one.
func TestANullUlimitIsRefused(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	for path, body := range map[string]string{
		"/v1.56/containers/create?name=jane-php-9": encode(set(compose(), "HostConfig.Ulimits", []any{nil})),
		"/v1.56/containers/jane-php-1/update":      `{"Ulimits":[null]}`,
	} {
		status, answer := send(t, server, "POST", path, body, asJane)
		if status != http.StatusBadRequest || !strings.Contains(answer, "Ulimits[0] is null") || !strings.Contains(answer, `"code":"body.invalid"`) || d.count() != 0 {
			t.Errorf("%s: %d %s", path, status, answer)
		}
	}

	if status, answer := send(t, server, "POST", "/v1.56/containers/create?name=jane-php-9", encode(set(compose(), "NetworkingConfig.EndpointsConfig", map[string]any{"jane_default": nil})), asJane); status != http.StatusOK {
		t.Errorf("a network with no settings: %d %s", status, answer)
	}
}
