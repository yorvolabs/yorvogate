package gate

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const (
	attachedID = "abab00000000000000000000000000000000000000000000000000000000cdcd"
	goneNet    = "5555dead00000000000000000000000000000000000000000000000000000001"
)

// attached makes jane-web-1 as Docker describes it: its NetworkMode, and its endpoints by their names.
func (d *docker) attached(mode, name, hostname string, endpoints map[string]any) {
	raw, _ := json.Marshal(map[string]any{
		"Id": attachedID, "Name": "/" + name,
		"Config":          map[string]any{"Labels": map[string]string{"com.docker.compose.project": "jane"}, "Hostname": hostname},
		"HostConfig":      map[string]any{"MaskedPaths": dockerMaskedPaths, "ReadonlyPaths": dockerReadonlyPaths, "Runtime": "runc", "CgroupnsMode": "private", "IpcMode": "private", "NetworkMode": mode},
		"NetworkSettings": map[string]any{"Networks": endpoints},
	})
	d.look("/containers/jane-web-1/json", string(raw))
	d.look("/containers/"+attachedID+"/json", string(raw))
}

// netNamed is the ID of one of the fake Docker's networks.
func netNamed(t *testing.T, name string) string {
	t.Helper()

	n := find(networks, name)
	if n == nil {
		t.Fatalf("no network %s", name)
	}

	return n.id
}

// Docker's own networks are found by name, whatever ID a container has for them (it can be from before
// Docker restarted); a user-defined one by its ID.
func TestDockersOwnNetworksAreFoundByName(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	// Labeled as no Docker labels it, to tell that it was found
	d.look("/networks/bridge", `{"Id":"`+strings.Repeat("8", 64)+`","Name":"bridge","Labels":{"com.docker.compose.project":"jane"}}`)

	for name, want := range map[string]int{"bridge": http.StatusOK, "jane_default": http.StatusForbidden} {
		d.attached(name, "jane-web-1", "x", map[string]any{name: map[string]any{"NetworkID": goneNet}})

		if status, body := send(t, server, "POST", "/v1.56/containers/jane-web-1/start", "", asJane); status != want {
			t.Errorf("%s with an ID that's gone: %d %s, want %d", name, status, body, want)
		}
	}
}

// A container starts only on networks its scope may use now, with what it may have there now: what was
// checked when it was created may have gone, or be another's, since.
func TestAContainerStartsOnlyOnWhatItsScopeMayHaveNow(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	type ends = map[string]any

	own, link, blogs := netNamed(t, "jane_default"), netNamed(t, "quire-link-jane"), netNamed(t, "blog_default")
	short := attachedID[:12]
	notOne := "isn't one of its own, nor a shared one it may join"

	// A network of jane's by its label, under a name jane-blog's prefix covers now
	d.look("/networks/jane-blog_net", `{"Id":"`+own+`","Name":"jane-blog_net","Labels":{"com.docker.compose.project":"jane"}}`)
	d.look("/networks/"+strings.Repeat("7", 64), `{"Id":"`+strings.Repeat("7", 64)+`","Name":"jane-blog_net","Labels":{"com.docker.compose.project":"jane"}}`)

	for _, c := range []struct {
		what, mode, name, hostname string
		endpoints                  ends
		refused                    string // "" when it starts
	}{
		{"its own network, by ID", "jane_default", "jane-web-1", "x", ends{"jane_default": ends{"NetworkID": own}}, ""},
		{"its own network, by name", "jane_default", "jane-web-1", "x", ends{"jane_default": ends{}}, ""},
		{"no endpoint yet: its NetworkMode", "jane_default", "jane-web-1", "x", nil, ""},
		{"no network", "none", "jane-web-1", "x", ends{"none": ends{}}, ""},
		{"disconnected from another's, its NetworkMode still", "blog_default", "jane-web-1", "x", ends{"jane_default": ends{"NetworkID": own}}, ""},
		{"run already, its network's name another's now", "jane-blog_net", "jane-web-1", "x", ends{"jane-blog_net": ends{"NetworkID": strings.Repeat("7", 64)}}, ""},

		{"another's network, by name", "blog_default", "jane-web-1", "x", ends{"blog_default": ends{}}, "the network blog_default, which " + notOne},
		{"another's network, its NetworkMode only", "blog_default", "jane-web-1", "x", nil, "the network blog_default, which " + notOne},
		{"another's network, by ID", "jane_default", "jane-web-1", "x", ends{"jane_default": ends{"NetworkID": blogs}}, "the network jane_default, which " + notOne},
		{"a network that's gone", "jane_default", "jane-web-1", "x", ends{"jane_default": ends{"NetworkID": goneNet}}, "the network jane_default, which " + notOne},
		{"a second network, another's", "jane_default", "jane-web-1", "x", ends{"jane_default": ends{"NetworkID": own}, "blog_default": ends{}}, "the network blog_default, which " + notOne},
		{"never run, its network's name another's now", "jane-blog_net", "jane-web-1", "x", ends{"jane-blog_net": ends{}}, "the network jane-blog_net, which " + notOne},
		{"Docker's default bridge", "", "jane-web-1", "x", nil, "the network bridge, which " + notOne},

		{"a shared network as it may be", "quire-link-jane", "jane-web-1", "jane-web", ends{"quire-link-jane": ends{"NetworkID": link, "Aliases": []string{"jane.example.quire.internal"}, "IPAMConfig": ends{"IPv4Address": "10.213.0.4"}}}, ""},
		{"the address Docker assigned", "quire-link-jane", "jane-web-1", "jane-web", ends{"quire-link-jane": ends{"NetworkID": link, "IPAddress": "10.213.0.9"}}, ""},
		{"the aliases Docker adds below 1.45", "quire-link-jane", "jane-web-1", short, ends{"quire-link-jane": ends{"NetworkID": link, "Aliases": []string{short}}}, ""},
		{"an alias withdrawn", "quire-link-jane", "jane-web-1", "jane-web", ends{"quire-link-jane": ends{"NetworkID": link, "Aliases": []string{"old.example"}}}, `the alias "old.example" on the shared network quire-link-jane isn't one of its own`},
		{"an address withdrawn", "quire-link-jane", "jane-web-1", "jane-web", ends{"quire-link-jane": ends{"NetworkID": link, "IPAMConfig": ends{"IPv4Address": "10.213.0.5"}}}, "the address 10.213.0.5 on the shared network"},
		{"a hostname another's prefix covers", "quire-link-jane", "jane-web-1", "jane-blog-php-1", ends{"quire-link-jane": ends{"NetworkID": link}}, `the hostname "jane-blog-php-1" on the shared network`},
		{"and listed as an alias below 1.45", "quire-link-jane", "jane-web-1", "jane-BLOG-php-1", ends{"quire-link-jane": ends{"NetworkID": link, "Aliases": []string{short, "jane-BLOG-php-1"}}}, `the hostname "jane-BLOG-php-1" on the shared network`},
		{"a name another's prefix covers", "quire-link-jane", "jane-blog-x", "jane-web", ends{"quire-link-jane": ends{"NetworkID": link}}, `the container's name "jane-blog-x" on the shared network`},
		{"the name Compose gives one it recreates", "quire-link-jane", "0123456789ab_jane-web-1", "jane-web", ends{"quire-link-jane": ends{"NetworkID": link}}, ""},
	} {
		d.attached(c.mode, c.name, c.hostname, c.endpoints)

		for _, does := range []string{"container.start", "container.restart", "container.unpause"} {
			before := d.count()
			status, answer := send(t, server, "POST", "/v1.56/containers/"+attachedID+"/"+strings.TrimPrefix(does, "container."), "", asJane)

			if c.refused == "" {
				if status != http.StatusOK || d.count() != before+1 {
					t.Errorf("%s, %s: %d %s", c.what, does, status, answer)
				}

				continue
			}

			if status != http.StatusForbidden || !strings.Contains(message(t, answer), c.refused) || d.count() != before {
				t.Errorf("%s, %s: %d %s, want %q", c.what, does, status, answer, c.refused)
			}
		}

		// Whatever it has, its scope looks at it, stops and removes it
		for _, r := range [][2]string{{"GET", "/json"}, {"POST", "/stop"}, {"DELETE", ""}} {
			if status, answer := send(t, server, r[0], "/v1.56/containers/"+attachedID+r[1], "", asJane); status != http.StatusOK {
				t.Errorf("%s, %s %s: %d %s", c.what, r[0], r[1], status, answer)
			}
		}
	}
}

// Networks Docker can't be asked about keep a container from starting, and a gone one and another's
// are told in the same words.
func TestAStartsNetworksAreCheckedOrRefused(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")
	start := func() string {
		t.Helper()

		status, answer := send(t, server, "POST", "/v1.56/containers/jane-web-1/start", "", asJane)
		if status != http.StatusForbidden {
			t.Errorf("%d %s", status, answer)
		}

		return message(t, answer)
	}

	d.look("/networks/jane_odd", `{"Id":`)
	d.attached("jane_odd", "jane-web-1", "x", nil)

	if got := start(); !strings.Contains(got, "couldn't be checked") {
		t.Error(got)
	}

	d.attached("n", "jane-web-1", "x", map[string]any{"n": map[string]any{"NetworkID": goneNet}})
	gone := start()
	d.attached("n", "jane-web-1", "x", map[string]any{"n": map[string]any{"NetworkID": netNamed(t, "blog_default")}})

	if another := start(); another != gone {
		t.Errorf("a gone network: %q\nanother's: %q", gone, another)
	}
}

// A new container doesn't take, through another's network namespace, what that one may not have now;
// nor a network of the scope's own under a name another scope's prefix covers now.
func TestACreateMeetsWhatWasWithdrawn(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")
	create := func(mode string) (int, string) {
		b := set(set(compose(), "HostConfig.NetworkMode", mode), "NetworkingConfig", nil)

		return send(t, server, "POST", "/v1.56/containers/create?name=jane-side-1", encode(b), asJane)
	}

	d.attached("jane_default", "jane-web-1", "x", map[string]any{"jane_default": map[string]any{"NetworkID": netNamed(t, "jane_default")}})

	if status, answer := create("container:jane-web-1"); status != http.StatusOK {
		t.Errorf("its own network: %d %s", status, answer)
	}

	d.attached("blog_default", "jane-web-1", "x", map[string]any{"blog_default": map[string]any{}})

	if status, answer := create("container:jane-web-1"); status != http.StatusForbidden || !strings.Contains(message(t, answer), "the network blog_default, which isn't one of its own") {
		t.Errorf("another's network: %d %s", status, answer)
	}

	d.look("/networks/jane-blog_net", `{"Id":"`+strings.Repeat("7", 64)+`","Name":"jane-blog_net","Labels":{"com.docker.compose.project":"jane"}}`)
	before := d.count()

	if status, answer := create("jane-blog_net"); status != http.StatusForbidden || d.count() != before {
		t.Errorf("a name another's prefix covers: %d %s", status, answer)
	}

	if status, answer := send(t, server, "POST", "/v1.56/networks/jane-blog_net/connect", `{"Container":"jane-php-1"}`, asJane); status != http.StatusForbidden || d.count() != before {
		t.Errorf("connected to it: %d %s", status, answer)
	}
}

// A shared network that carries another scope's owner label is that scope's, whatever the scope file says.
func TestASharedNetworkThatIsAnothersIsRefused(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")
	link := netNamed(t, "quire-link-jane")

	d.look("/networks/quire-link-jane", `{"Id":"`+link+`","Name":"quire-link-jane","Labels":{"com.docker.compose.project":"jane-blog"}}`)
	d.look("/networks/"+link, `{"Id":"`+link+`","Name":"quire-link-jane","Labels":{"com.docker.compose.project":"jane-blog"}}`)
	d.attached("quire-link-jane", "jane-web-1", "jane-web", map[string]any{"quire-link-jane": map[string]any{"NetworkID": link}})

	b := set(set(compose(), "HostConfig.NetworkMode", "quire-link-jane"), "NetworkingConfig", nil)

	for _, r := range [][2]string{
		{"/v1.56/containers/create?name=jane-side-1", encode(b)},
		{"/v1.56/networks/quire-link-jane/connect", `{"Container":"jane-web-1"}`},
		{"/v1.56/containers/jane-web-1/start", ""},
	} {
		before := d.count()
		if status, answer := send(t, server, "POST", r[0], r[1], asJane); status != http.StatusForbidden || !strings.Contains(message(t, answer), "isn't one of its own, nor a shared one it may join") || d.count() != before {
			t.Errorf("%s: %d %s", r[0], status, answer)
		}
	}

	// Created while there was no such network, so it has it by its name only, or not at all yet
	for name, endpoints := range map[string]map[string]any{"by name": {"quire-link-jane": map[string]any{}}, "its NetworkMode only": nil} {
		d.attached("quire-link-jane", "jane-web-1", "jane-web", endpoints)

		before := d.count()
		if status, answer := send(t, server, "POST", "/v1.56/containers/jane-web-1/start", "", asJane); status != http.StatusForbidden || !strings.Contains(message(t, answer), "isn't one of its own, nor a shared one it may join") || d.count() != before {
			t.Errorf("a start, %s: %d %s", name, status, answer)
		}
	}
}
