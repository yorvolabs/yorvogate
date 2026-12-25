package gate

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"

	"github.com/yorvolabs/yorvogate/internal/scope"
)

// A hostname is one of a container's DNS names on every user-defined network it joins: on a shared
// network it's one of the scope's names or its aliases there, never another's.
func TestAHostnameIsADNSNameOfItsOwn(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	create := func(body map[string]any) (int, string) {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}

		return send(t, server, "POST", "/v1.56/containers/create?name=jane-host-1", string(b), asJane)
	}

	onlyOwn := map[string]any{"EndpointsConfig": map[string]any{"jane_default": map[string]any{}}}

	for name, body := range map[string]map[string]any{
		"none":                         compose(),
		"under its prefix":             set(compose(), "Hostname", "jane-web"),
		"under its prefix, upper case": set(compose(), "Hostname", "JANE_web"),
		"its alias on the link":        set(compose(), "Hostname", "jane.example.quire.internal"),
		"any, on its own network":      set(set(compose(), "Hostname", "blog-php-1"), "NetworkingConfig", onlyOwn),
		"an ID's form, on its own":     set(set(compose(), "Hostname", "0123456789ab"), "NetworkingConfig", onlyOwn),
	} {
		if status, answer := create(body); status != http.StatusOK {
			t.Errorf("%s: %d %s", name, status, answer)
		}
	}

	for name, body := range map[string]map[string]any{
		"another's name":                  set(compose(), "Hostname", "blog-php-1"),
		"a nested scope's name":           set(compose(), "Hostname", "jane-blog-php-1"),
		"another's claimed alias":         set(compose(), "Hostname", "blog.example.quire.internal"),
		"a name that isn't its alias":     set(compose(), "Hostname", "web"),
		"its alias with a trailing dot":   set(compose(), "Hostname", "jane.example.quire.internal."),
		"an ID's form":                    set(compose(), "Hostname", "0123456789ab"),
		"by the network mode alone":       set(set(compose(), "Hostname", "blog-php-1"), "HostConfig.NetworkMode", "quire-link-jane"),
		"a Unicode name that lowercases":  set(compose(), "Hostname", "jane-web-K"),
		"another's name, upper case":      set(compose(), "Hostname", "BLOG-php-1"),
		"another's alias, mixed case":     set(compose(), "Hostname", "Blog.Example.Quire.Internal"),
		"a nested scope's name, its form": set(compose(), "Hostname", "jane-blog-web"),
	} {
		before := d.count()

		status, answer := create(body)
		if status != http.StatusForbidden || !strings.Contains(message(t, answer), "would be a DNS name on the shared network quire-link-jane") || code(t, answer) != CodeNetwork {
			t.Errorf("%s: %d %s", name, status, answer)
		}

		if d.count() != before {
			t.Errorf("%s: %d requests reached Docker", name, d.count()-before)
		}
	}
}

// A container joining a shared network brings its hostname there as a DNS name: Docker's own (its
// short ID), or one that's the scope's.
func TestAHostnameIsCheckedWhereTheContainerJoins(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")
	join := `{"Container":"jane-php-1"}`

	if status, answer := send(t, server, "POST", "/v1.56/networks/quire-link-jane/connect", join, asJane); status != http.StatusOK {
		t.Fatalf("Docker's own hostname: %d %s", status, answer)
	}

	for _, h := range []string{"jane-php", "jane.example.quire.internal"} {
		d.setHostname(janePHP, h)

		if status, answer := send(t, server, "POST", "/v1.56/networks/quire-link-jane/connect", join, asJane); status != http.StatusOK {
			t.Errorf("%s: %d %s", h, status, answer)
		}
	}

	for _, h := range []string{"blog-php-1", "blog.example.quire.internal", "bbbb00000000", "web"} {
		d.setHostname(janePHP, h)
		before := d.count()

		status, answer := send(t, server, "POST", "/v1.56/networks/quire-link-jane/connect", join, asJane)
		if status != http.StatusForbidden || !strings.Contains(message(t, answer), "the container's hostname \""+h+"\" would be a DNS name on the shared network quire-link-jane") {
			t.Errorf("%s: %d %s", h, status, answer)
		}

		if d.count() != before {
			t.Errorf("%s: %d requests reached Docker", h, d.count()-before)
		}
	}

	// On its own network, it's free, as aliases are
	d.setHostname(janePHP, "blog-php-1")

	if status, answer := send(t, server, "POST", "/v1.56/networks/jane_internal/connect", join, asJane); status != http.StatusOK {
		t.Errorf("its own network: %d %s", status, answer)
	}
}

// What a container made outside YorvoGate may have, that a scope may not, each as Docker reports it.
var madeElsewhere = map[string]map[string]any{
	"privileged": {"Privileged": true, "MaskedPaths": []string{}, "ReadonlyPaths": []string{}},
	// Docker empties the paths of a privileged container; the flag alone is refused too
	"privileged by the flag alone": {"Privileged": true},
	"the host's PIDs":              {"PidMode": "host"},
	"the host's IPC":               {"IpcMode": "host"},
	"the host's network":           {"NetworkMode": "host"},
	"the host's UTS":               {"UTSMode": "host"},
	"the host's users":             {"UsernsMode": "host"},
	"the host's cgroups":           {"CgroupnsMode": "host"},
	"a device":                     {"Devices": []map[string]any{{"PathOnHost": "/dev/vda", "PathInContainer": "/dev/vda", "CgroupPermissions": "rwm"}}},
	"a device request":             {"DeviceRequests": []map[string]any{{"Driver": "nvidia", "Count": -1}}},
	"a device cgroup rule":         {"DeviceCgroupRules": []string{"b 8:* rwm"}},
	"a capability":                 {"CapAdd": []string{"SYS_ADMIN"}},
	"no AppArmor":                  {"SecurityOpt": []string{"apparmor=unconfined"}},
	"no seccomp":                   {"SecurityOpt": []string{"seccomp=unconfined"}},
	"another runtime":              {"Runtime": "runsc-host"},
	"an annotation":                {"Annotations": map[string]string{"io.example.devices": "all"}},
	"another's cgroup":             {"Cgroup": "container:" + blogPHP},
	"unmasked paths":               {"MaskedPaths": []string{}, "ReadonlyPaths": []string{}},
	"writable /proc/sys":           {"ReadonlyPaths": []string{}},
	"no kcore mask":                {"MaskedPaths": slices.DeleteFunc(slices.Clone(dockerMaskedPaths), func(p string) bool { return p == "/proc/kcore" })},
	"links":                        {"Links": []string{"/blog-php-1:/jane-php-1/db"}},
	"a volume driver":              {"VolumeDriver": "nfs"},
	"a host path":                  {"Binds": []string{"/:/host"}},
	"another's volume":             {"Binds": []string{"blog_data:/data"}},
	"a volume binding a path":      {"Binds": []string{"jane_hostbind:/data"}},
	"a bind mount":                 {"Mounts": []map[string]any{{"Type": "bind", "Source": "/", "Target": "/host"}}},
	"a mount binding a path":       {"Mounts": []map[string]any{{"Type": "volume", "Source": "jane_hostbind", "Target": "/data"}}},
	"a mount with options":         {"Mounts": []map[string]any{{"Type": "volume", "Target": "/data", "VolumeOptions": map[string]any{"DriverConfig": map[string]any{"Name": "local", "Options": map[string]string{"type": "none", "o": "bind", "device": "/"}}}}}},
	"another's PIDs":               {"PidMode": "container:" + blogPHP},
	"another's volumes":            {"VolumesFrom": []string{"blog-php-1"}},
}

// What the refusal says a container has, where it's worth holding to the words
var madeElsewhereSays = map[string]string{
	"a host path":        "has a bind mount of /, ",
	"a bind mount":       "has a bind mount of /, ",
	"another's volume":   "a mount of the volume blog_data",
	"another's PIDs":     "PidMode container:" + blogPHP + ", which isn't one of its own",
	"no seccomp":         "the security option seccomp=unconfined",
	"another runtime":    "the runtime runsc-host",
	"a volume driver":    "the volume driver nfs",
	"an annotation":      "annotations for its runtime",
	"another's cgroup":   "the cgroup container:" + blogPHP,
	"unmasked paths":     "the host's /proc and /sys paths unmasked",
	"no kcore mask":      "unmasked (/proc/kcore)",
	"another's volumes":  "a mount of the volume blog_data (it isn't its own)",
	"the host's cgroups": "CgroupnsMode host",
}

// What reaches into a container (runs code in it, reads or writes its files, lists its processes),
// each as a client sends it.
var reachesInside = [][3]string{
	{"POST", "/v1.56/containers/jane-php-1/start", ""},
	{"POST", "/v1.56/containers/jane-php-1/restart", ""},
	{"POST", "/v1.56/containers/jane-php-1/unpause", ""},
	{"POST", "/v1.56/containers/jane-php-1/attach?stream=1&stdout=1", ""},
	{"GET", "/v1.56/containers/jane-php-1/attach/ws?stream=1&stdout=1", ""},
	{"GET", "/v1.56/containers/jane-php-1/export", ""},
	{"HEAD", "/v1.56/containers/jane-php-1/archive?path=%2F", ""},
	{"GET", "/v1.56/containers/jane-php-1/archive?path=%2Fetc", ""},
	{"PUT", "/v1.56/containers/jane-php-1/archive?path=%2Ftmp", ""},
	{"GET", "/v1.56/containers/jane-php-1/top", ""},
	{"POST", "/v1.56/containers/jane-php-1/exec", `{"Cmd":["sh"]}`},
	{"POST", "/v1.56/exec/exec-jane/start", `{"Detach":true}`},
	{"POST", "/v1.56/exec/exec-jane/resize?h=1&w=1", ""},
}

// One of a scope's containers made outside YorvoGate with what the scope may not have: the scope may
// look at it and end it, but not run code in it, read or write it, or join it.
func TestAContainerMadeElsewhereIsntReachedInto(t *testing.T) {
	for name, fields := range madeElsewhere {
		t.Run(name, func(t *testing.T) {
			d := startDocker(t)
			server := gate(t, d, "sites")
			d.setHostConfig(janePHP, fields)

			for _, r := range reachesInside {
				before := d.count()

				status, answer := send(t, server, r[0], r[1], r[2], asJane)
				if r[0] == "HEAD" {
					if status != http.StatusForbidden {
						t.Errorf("%s %s: %d", r[0], r[1], status)
					}
				} else if status != http.StatusForbidden || code(t, answer) != CodeContainerHostAccess || !strings.Contains(message(t, answer), "the container jane-php-1 has ") || !strings.Contains(message(t, answer), madeElsewhereSays[name]) {
					t.Errorf("%s %s: %d %s", r[0], r[1], status, answer)
				}

				if d.count() != before {
					t.Errorf("%s %s: %d requests reached Docker", r[0], r[1], d.count()-before)
				}
			}

			for _, r := range [][2]string{
				{"GET", "/v1.56/containers/jane-php-1/json"},
				{"GET", "/v1.56/containers/jane-php-1/logs?stdout=1"},
				{"POST", "/v1.56/containers/jane-php-1/stop"},
				{"POST", "/v1.56/containers/jane-php-1/kill"},
				{"DELETE", "/v1.56/containers/jane-php-1?force=1"},
				{"GET", "/v1.56/exec/exec-jane/json"},
			} {
				if status, answer := send(t, server, r[0], r[1], "", asJane); status != http.StatusOK {
					t.Errorf("%s %s: %d %s", r[0], r[1], status, answer)
				}
			}

			for field, value := range map[string]any{
				"HostConfig.PidMode":     "container:jane-php-1",
				"HostConfig.IpcMode":     "container:jane-php-1",
				"HostConfig.NetworkMode": "container:jane-php-1",
				"HostConfig.VolumesFrom": []string{"jane-php-1:ro"},
			} {
				body := set(compose(), field, value)
				if field == "HostConfig.NetworkMode" {
					body = set(body, "NetworkingConfig", nil)
				}

				b, _ := json.Marshal(body)
				before := d.count()

				status, answer := send(t, server, "POST", "/v1.56/containers/create?name=jane-join-1", string(b), asJane)
				if status != http.StatusForbidden || code(t, answer) != CodeContainerHostAccess {
					t.Errorf("join by %s: %d %s", field, status, answer)
				}

				if d.count() != before {
					t.Errorf("join by %s: %d requests reached Docker", field, d.count()-before)
				}
			}
		})
	}
}

// A container joined through another inherits what that one has: checked along the way.
func TestAContainerJoinedThroughAnotherIsCheckedToo(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	d.setHostConfig(janePHP, map[string]any{"PidMode": "host"})
	d.setHostConfig(janeAgent, map[string]any{"PidMode": "container:" + janePHP})

	status, answer := send(t, server, "POST", "/v1.56/containers/jane-agent-1/exec", `{"Cmd":["sh"]}`, asJane)
	if status != http.StatusForbidden || !strings.Contains(message(t, answer), "PidMode container:"+janePHP+", which has PidMode host") {
		t.Errorf("%d %s", status, answer)
	}

	// Each other's: checked once each
	d.setHostConfig(janePHP, map[string]any{"PidMode": "container:" + janeAgent})

	if status, answer := send(t, server, "POST", "/v1.56/containers/jane-agent-1/exec", `{"Cmd":["sh"]}`, asJane); status != http.StatusOK {
		t.Errorf("a loop of its own: %d %s", status, answer)
	}
}

// A container as Docker makes it with nothing set, and as YorvoGate makes it (its seccomp profile,
// Docker's default runtime, what the listener allows), is reached into.
func TestAContainerAsYorvoGateMakesItIsReachedInto(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	d.setHostConfig(janePHP, map[string]any{"SecurityOpt": []string{"no-new-privileges:true", "seccomp=builtin"}, "CapDrop": []string{"ALL"}, "CapAdd": []string{"NET_BIND_SERVICE"}, "Runtime": "runc",
		"Mounts": []map[string]any{{"Type": "volume", "Source": "jane_data", "Target": "/app/storage"}, {"Type": "tmpfs", "Target": "/tmp"}}, "Binds": []string{"jane_data:/data"}, "PidMode": "container:" + janeAgent})

	for _, r := range reachesInside {
		if r[0] == "HEAD" || strings.Contains(r[1], "attach") {
			continue
		}

		if status, answer := send(t, server, r[0], r[1], r[2], asJane); status != http.StatusOK {
			t.Errorf("%s %s: %d %s", r[0], r[1], status, answer)
		}
	}
}

func code(t *testing.T, answer string) Code {
	t.Helper()

	var r struct{ Code Code }
	if err := json.Unmarshal([]byte(answer), &r); err != nil {
		t.Fatalf("%v: %s", err, answer)
	}

	return r.Code
}

// A container whose hostname Docker didn't report doesn't join a shared network; its own, it may.
func TestAnUnreportedHostnameIsRefusedOnASharedNetwork(t *testing.T) {
	s := &scoped{scope: &scope.Scope{Name: "jane", Prefixes: []string{"jane-"}, Networks: map[string]scope.Network{"quire-edge": {}}}}

	for _, c := range []*object{{ID: "abc", Name: "jane-web-1"}, {ID: "abc", Name: "jane-web-1", inspection: &container.InspectResponse{}}} {
		var found problems
		s.connectHostname(c, "quire-edge", found.add)

		if len(found) != 1 || found[0].code != CodeNetwork || !strings.Contains(found[0].text, "wasn't reported by Docker") {
			t.Errorf("shared: %+v", found)
		}

		found = nil
		s.connectHostname(c, "jane_default", found.add)

		if len(found) != 0 {
			t.Errorf("its own: %+v", found)
		}
	}
}
