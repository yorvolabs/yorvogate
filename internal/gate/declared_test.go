package gate

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/yorvolabs/yorvogate/internal/route"
)

// Every endpoint a scope may use declares what it does, and what it declares holds together.
func TestEveryEndpointDeclaresWhatItDoes(t *testing.T) {
	var asIt, streamed []string

	for _, e := range route.Endpoints() {
		d, ok := forScopes[e.Name]
		if !ok {
			continue
		}

		if missing := d.does.undeclared(); missing != "" {
			t.Errorf("%s doesn't declare %s", e.Name, missing)
		}

		if d.does.runs == yes && d.does.reaches != yes {
			t.Errorf("%s runs code in a container, and doesn't reach into it", e.Name)
		}

		if d.does.starts == yes && d.does.runs != yes {
			t.Errorf("%s starts a container, and doesn't run code", e.Name)
		}

		if d.does.reaches == yes && !slices.ContainsFunc(d.does.needs, func(n need) bool { return n.kind == containerKind || n.kind == execKind }) {
			t.Errorf("%s reaches into a container, and needs none", e.Name)
		}

		switch d.does.answers.how {
		case goesAsIs:
			asIt = append(asIt, e.Name)
		case isStream:
			streamed = append(streamed, e.Name)
		}

		if d.does.answers.how != isFiltered && d.does.answers.why == "" {
			t.Errorf("%s passes its answer on without saying why it may", e.Name)
		}

		// What the path names is an object it needs
		if _, rest, ok := strings.Cut(e.Pattern, "{"); ok {
			param := strings.TrimSuffix(strings.SplitN(rest, "}", 2)[0], "*")
			if !slices.ContainsFunc(d.does.needs, func(n need) bool { return n.at == at(inPath, param) }) {
				t.Errorf("%s names an object in its path, %s, and doesn't need it", e.Name, param)
			}
		}
	}

	// system.ping has two methods
	slices.Sort(asIt)
	asIt = slices.Compact(asIt)

	slices.Sort(streamed)

	// The answers that reach a scope as Docker wrote them: one is added here only when nothing in it, nor
	// anything a newer Docker adds to it, says more than the scope may know
	if want := []string{"container.archive-info", "container.archive-put", "container.changes", "container.create", "container.delete", "container.inspect",
		"container.kill", "container.pause", "container.prune", "container.rename", "container.resize", "container.restart", "container.start",
		"container.stop", "container.top", "container.unpause", "container.update", "container.wait", "distribution.inspect", "exec.create",
		"exec.inspect", "exec.resize", "image.delete", "image.search", "image.tag", "network.connect", "network.create", "network.delete",
		"network.disconnect", "network.prune", "system.ping", "volume.create", "volume.delete", "volume.inspect", "volume.prune"}; !slices.Equal(asIt, want) {
		t.Errorf("passed as they are:\n%q\nwant\n%q", asIt, want)
	}

	if want := []string{"container.archive-get", "container.attach", "container.attach-websocket", "container.export", "container.logs", "container.stats",
		"exec.start", "image.create", "image.load", "image.save", "image.save-many"}; !slices.Equal(streamed, want) {
		t.Errorf("streams:\n%q\nwant\n%q", streamed, want)
	}

	// And what each does to a container
	for what, c := range map[string]struct {
		is   func(declared) bool
		want []string
	}{
		"starts": {func(d declared) bool { return d.starts == yes }, []string{"container.restart", "container.start", "container.unpause"}},
		"runs code": {func(d declared) bool { return d.runs == yes }, []string{"container.attach", "container.attach-websocket", "container.restart",
			"container.start", "container.unpause", "exec.create", "exec.start"}},
		"reaches in": {func(d declared) bool { return d.reaches == yes }, []string{"container.archive-get", "container.archive-info", "container.archive-put",
			"container.attach", "container.attach-websocket", "container.export", "container.restart", "container.start", "container.top", "container.unpause",
			"exec.create", "exec.resize", "exec.start"}},
	} {
		var got []string

		for _, name := range ScopeEndpoints() {
			if c.is(forScopes[name].does) {
				got = append(got, name)
			}
		}

		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", what, got, c.want)
		}
	}
}

// An endpoint that leaves something undeclared, or handles its answer otherwise than it declares, is
// refused, and Docker isn't asked.
func TestAnUndeclaredEndpointIsRefused(t *testing.T) {
	const name = "container.inspect"

	was := forScopes[name]
	defer func() { forScopes[name] = was }()

	d := startDocker(t)
	server := gate(t, d, "sites")

	ask := func() (int, string) {
		return send(t, server, "GET", "/v1.56/containers/jane-php-1/json", "", asJane)
	}

	if status, answer := ask(); status != http.StatusOK {
		t.Fatalf("as it is: %d %s", status, answer)
	}

	for what, change := range map[string]func(*declared){
		"whether it starts a container":         func(d *declared) { d.starts = 0 },
		"whether it runs code":                  func(d *declared) { d.runs = 0 },
		"whether it reaches into a container":   func(d *declared) { d.reaches = 0 },
		"the objects it needs":                  func(d *declared) { d.needs = nil },
		"how its answer is handled":             func(d *declared) { d.answers = handling{} },
		"doesn't handle its answer as it decla": func(d *declared) { d.answers = checks },
	} {
		row := was
		change(&row.does)
		forScopes[name] = row

		before := d.count()
		if status, answer := ask(); status != http.StatusInternalServerError || code(t, answer) != CodeUndecided || !strings.Contains(message(t, answer), what) || d.count() != before {
			t.Errorf("%s: %d %s", what, status, answer)
		}
	}

	// One that checks its answer, and declares that it goes as it is
	list := forScopes["container.list"]
	defer func() { forScopes["container.list"] = list }()

	row := list
	row.does.answers = asIs("for the test")
	forScopes["container.list"] = row

	if status, answer := send(t, server, "GET", "/v1.56/containers/json", "", asJane); status != http.StatusInternalServerError {
		t.Errorf("a check it doesn't declare: %d %s", status, answer)
	}
}

// A checked answer is a 200: another success would reach the scope unchecked. An error is Docker's own.
func TestACheckedAnswerWithAnotherStatus(t *testing.T) {
	for _, path := range []string{"/v1.56/networks/quire-link-jane", "/v1.56/images/json", "/v1.56/info"} {
		for _, status := range []int{http.StatusCreated, http.StatusPartialContent, http.StatusNotFound, http.StatusInternalServerError} {
			d := startDocker(t)
			d.answerStatus = status

			got, answer := send(t, gate(t, d, "sites"), "GET", path, "", asJane)

			if status < 300 && (got != http.StatusBadGateway || code(t, answer) != CodeUndecided || strings.Contains(answer, "blog")) {
				t.Errorf("%s, %d: %d %s", path, status, got, answer)
			}

			if status >= 300 && got != status {
				t.Errorf("%s, %d: %d %s", path, status, got, answer)
			}
		}
	}
}

// asking is what an endpoint needs in its request besides its objects.
type asking struct {
	query map[string]string
	body  map[string]any
}

// The scope's own object of each kind, and another scope's.
var (
	ownObject    = map[string]string{containerKind: "jane-php-1", execKind: "exec-jane", networkKind: "jane_default", volumeKind: "jane_data", imageKind: "quire-sites/jane/php-prod:latest"}
	othersObject = map[string]string{containerKind: "blog-php-1", execKind: "exec-blog", networkKind: "blog_default", volumeKind: "blog_data", imageKind: "quire-sites/blog/php-prod:latest"}

	// What an endpoint needs in its request besides its objects
	besides = map[string]asking{
		"container.create":       {query: map[string]string{"name": "jane-new-1"}, body: compose()},
		"container.update":       {body: map[string]any{"CpuShares": 512}},
		"container.rename":       {query: map[string]string{"name": "jane-new-1"}},
		"container.archive-info": {query: map[string]string{"path": "/tmp"}},
		"container.archive-get":  {query: map[string]string{"path": "/tmp"}},
		"container.archive-put":  {query: map[string]string{"path": "/tmp"}},
		"exec.create":            {body: map[string]any{"Cmd": []string{"id"}}},
		"exec.start":             {body: map[string]any{"Detach": true}},
		"image.tag":              {query: map[string]string{"tag": "x"}},
		"network.connect":        {body: map[string]any{}},
		"network.disconnect":     {body: map[string]any{}},
	}

	// How a create's body names an object where it needs one
	inCreate = map[need]func(body map[string]any, name string){
		{imageKind, at(inBody, "Image")}:                    func(b map[string]any, n string) { b["Image"] = n },
		{networkKind, at(inBody, "HostConfig.NetworkMode")}: func(b map[string]any, n string) { set(b, "HostConfig.NetworkMode", n); delete(b, "NetworkingConfig") },
		{networkKind, at(inBody, "NetworkingConfig.EndpointsConfig")}: func(b map[string]any, n string) {
			b["NetworkingConfig"] = map[string]any{"EndpointsConfig": map[string]any{n: map[string]any{}}}
		},
		{containerKind, at(inBody, "HostConfig.NetworkMode")}: func(b map[string]any, n string) {
			set(b, "HostConfig.NetworkMode", "container:"+n)
			delete(b, "NetworkingConfig")
		},
		{containerKind, at(inBody, "HostConfig.PidMode")}:     func(b map[string]any, n string) { set(b, "HostConfig.PidMode", "container:"+n) },
		{containerKind, at(inBody, "HostConfig.IpcMode")}:     func(b map[string]any, n string) { set(b, "HostConfig.IpcMode", "container:"+n) },
		{containerKind, at(inBody, "HostConfig.VolumesFrom")}: func(b map[string]any, n string) { set(b, "HostConfig.VolumesFrom", []string{n}) },
		{volumeKind, at(inBody, "HostConfig.Binds")}:          func(b map[string]any, n string) { set(b, "HostConfig.Binds", []string{n + ":/data"}) },
		{volumeKind, at(inBody, "HostConfig.Mounts")}: func(b map[string]any, n string) {
			set(b, "HostConfig.Mounts", []any{map[string]any{"Type": "volume", "Source": n, "Target": "/data"}})
		},
	}
)

// with is the endpoint's request on the scope's own objects, that of one need replaced by another name.
func (x asking) with(t *testing.T, e route.Endpoint, objects []need, swapped int, name string) (path, body string) {
	t.Helper()

	path = "/v1.56" + e.Pattern
	query := url.Values{}

	for k, v := range x.query {
		query.Set(k, v)
	}

	b := map[string]any{}

	switch {
	case e.Name == "container.create":
		b = compose()

		// One place at a time: Docker takes one network mode, and the rest are compose()'s own
		if swapped >= 0 {
			put, ok := inCreate[objects[swapped]]
			if !ok {
				t.Fatalf("%s: no way to name %v", e.Name, objects[swapped])
			}

			put(b, name)
		}
	default:
		for k, v := range x.body {
			b[k] = v
		}

		for i, n := range objects {
			object := ownObject[n.kind]
			if i == swapped {
				object = name
			}

			switch n.at.in {
			case inPath:
				escaped := url.PathEscape(object)
				if n.kind == imageKind {
					escaped = object
				}

				path = strings.NewReplacer("{"+n.at.field+"}", escaped, "{"+n.at.field+"*}", escaped).Replace(path)
			case inQuery:
				query.Set(n.at.field, object)
			case inBody:
				b[n.at.field] = object
			default:
				t.Fatalf("%s: a need in %q", e.Name, n.at.in)
			}
		}
	}

	if len(query) > 0 {
		path += "?" + query.Encode()
	}

	if forScopes[e.Name].body {
		body = encode(b)
	}

	return path, body
}

// Whatever object an endpoint needs, wherever its request names it, another scope's is refused with
// YorvoGate's own refusal, and nothing reaches Docker. The scope's own there is allowed, so what's
// refused is the object.
func TestAnotherScopesObjectIsRefusedByEveryEndpoint(t *testing.T) {
	tried := 0

	for _, e := range route.Endpoints() {
		row, ok := forScopes[e.Name]
		if !ok {
			continue
		}

		for i, n := range row.does.needs {
			t.Run(fmt.Sprintf("%s %s in %s %s", e.Name, n.kind, n.at.in, n.at.field), func(t *testing.T) {
				d := startDocker(t)
				server := gate(t, d, "sites")
				header := map[string]string{"X-YorvoGate-Scope": "jane", "X-YorvoGate-Token": token}

				if e.Upgrade {
					header["Connection"], header["Upgrade"] = "Upgrade", "tcp"
					if strings.HasSuffix(e.Pattern, "/ws") {
						header["Upgrade"] = "websocket"
					}
				}

				path, body := besides[e.Name].with(t, e, row.does.needs, i, othersObject[n.kind])

				status, answer := send(t, server, e.Method, path, body, header)
				if status != http.StatusForbidden && status != http.StatusNotFound || e.Method != http.MethodHead && !strings.Contains(answer, `"refusal_version":1`) {
					t.Errorf("another's: %s %s: %d %s", e.Method, path, status, answer)
				}

				if d.count() != 0 {
					t.Errorf("another's: %d requests reached Docker", d.count())
				}

				path, body = besides[e.Name].with(t, e, row.does.needs, i, ownObject[n.kind])

				if status, answer := statusOf(t, server.URL, e.Method, path, body, header); status >= 300 || d.count() != 1 {
					t.Errorf("its own: %s %s: %d %s, %d reached Docker", e.Method, path, status, answer, d.count())
				}
			})

			tried++
		}
	}

	if tried < 45 {
		t.Errorf("%d objects tried", tried)
	}
}

// statusOf is send for an answer that may be a stream: its status, and a refusal's text.
func statusOf(t *testing.T, server, method, path, body string, header map[string]string) (int, string) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), method, server+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}

	for k, v := range header {
		req.Header.Set(k, v)
	}

	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	if res.StatusCode < 300 {
		return res.StatusCode, ""
	}

	text := make([]byte, 1024)
	n, _ := res.Body.Read(text)

	return res.StatusCode, string(text[:n])
}

// A privileged exec that a trusted client made in a scope's container isn't the scope's to start or
// resize; it may look at it.
func TestAPrivilegedExecIsntStarted(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	for _, r := range [][3]string{
		{"POST", "/v1.56/exec/exec-privileged/start", `{"Detach":true}`},
		{"POST", "/v1.56/exec/exec-privileged/resize?h=1&w=1", ""},
		{"POST", "/v1.56/exec/exec-unreported/start", `{"Detach":true}`},
	} {
		if status, answer := send(t, server, r[0], r[1], r[2], asJane); status != http.StatusForbidden || code(t, answer) != CodeContainerHostAccess || !strings.Contains(message(t, answer), "the exec is privileged") || d.count() != 0 {
			t.Errorf("%s: %d %s", r[1], status, answer)
		}
	}

	if status, answer := send(t, server, "GET", "/v1.56/exec/exec-privileged/json", "", asJane); status != http.StatusOK {
		t.Errorf("its inspection: %d %s", status, answer)
	}
}
