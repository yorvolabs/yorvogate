package gate

import (
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
)

// hostConfigReached says, of each field of Docker's HostConfig, what makes it reach beyond the container
// (checked: hostAccess refuses it) or why it gives what runs there nothing the scope may not have.
var hostConfigReached = map[string]string{
	"Privileged": "checked", "Devices": "checked", "DeviceRequests": "checked", "DeviceCgroupRules": "checked",
	"PidMode": "checked", "IpcMode": "checked", "UTSMode": "checked", "UsernsMode": "checked", "CgroupnsMode": "checked",
	"NetworkMode": "checked: the host's, or another's; its networks when it starts (withdrawn)",
	"CapAdd":      "checked", "SecurityOpt": "checked", "Runtime": "checked", "MaskedPaths": "checked", "ReadonlyPaths": "checked",
	"Links": "checked", "VolumeDriver": "checked",
	"Binds": "checked by the mounts Docker reports (mounted)", "Mounts": "checked by the mounts Docker reports (mounted)",
	"VolumesFrom": "checked by the mounts Docker reports (mounted)",

	"CapDrop":         "Docker's default capabilities aren't refused: documented",
	"ContainerIDFile": "the client's own file", "ConsoleSize": "the terminal's size",
	"LogConfig": "where Docker writes its output: nothing in it reads that", "RestartPolicy": "runs its own command again",
	"PortBindings": "who reaches it from outside", "PublishAllPorts": "who reaches it from outside",
	"AutoRemove": "removes the container alone", "Annotations": "checked",
	"DNS": "where its own names are asked", "DNSOptions": "its own resolver", "DNSSearch": "its own resolver", "ExtraHosts": "its own hosts file",
	"GroupAdd": "groups inside it, which reach only its own files and volumes", "Cgroup": "checked",
	"OomScoreAdj": "the host's memory, not its data", "ReadonlyRootfs": "less, never more", "StorageOpt": "its own layer's size",
	"Tmpfs": "its own memory", "ShmSize": "its own memory", "Sysctls": "its own namespaces' (the host's namespaces are checked)",
	"Umask": "its own files' modes", "Isolation": "Windows'", "Init": "Docker's own init in it",

	"CPUShares": "a limit", "Memory": "a limit", "NanoCPUs": "a limit", "CgroupParent": "whose limits count", "BlkioWeight": "a limit",
	"BlkioWeightDevice": "a limit", "BlkioDeviceReadBps": "a limit", "BlkioDeviceWriteBps": "a limit", "BlkioDeviceReadIOps": "a limit",
	"BlkioDeviceWriteIOps": "a limit", "CPUPeriod": "a limit", "CPUQuota": "a limit", "CPURealtimePeriod": "a limit",
	"CPURealtimeRuntime": "a limit", "CpusetCpus": "a limit", "CpusetMems": "a limit", "MemoryReservation": "a limit", "MemorySwap": "a limit",
	"MemorySwappiness": "a limit", "OomKillDisable": "a limit", "PidsLimit": "a limit", "Ulimits": "limits",
	"CPUCount": "Windows'", "CPUPercent": "Windows'", "IOMaximumIOps": "Windows'", "IOMaximumBandwidth": "Windows'",
}

// hostConfigOnABuilder says the same of a builder's (builderProblems), where it isn't as it is for a
// scope's own container.
var hostConfigOnABuilder = map[string]string{
	"PortBindings": "checked", "PublishAllPorts": "checked", "Sysctls": "checked",
	"MaskedPaths":   "a rootless builder needs systempaths=unconfined, and its user isn't root",
	"ReadonlyPaths": "a rootless builder needs systempaths=unconfined, and its user isn't root",
	"VolumeDriver":  "each volume it has is read, its driver too",
}

// Every field of Docker's HostConfig is decided on for a container made elsewhere and for a builder, so
// one a newer Docker adds fails here; and each that's checked is one a container of madeElsewhere, or a
// builder of brokenBuilders, is refused for.
func TestEveryHostConfigFieldSaysWhetherItReaches(t *testing.T) {
	fields := map[string]bool{}

	var walk func(reflect.Type)
	walk = func(of reflect.Type) {
		for i := range of.NumField() {
			if f := of.Field(i); f.Anonymous {
				walk(f.Type)
			} else {
				fields[f.Name] = true
			}
		}
	}
	walk(reflect.TypeFor[container.HostConfig]())

	tried := map[string]bool{}

	for _, m := range madeElsewhere {
		for name := range m {
			tried[name] = true
		}
	}

	broken := map[string]bool{}

	for _, b := range brokenBuilders {
		if name, ok := strings.CutPrefix(b.path, "HostConfig."); ok {
			broken[name] = true
		}
	}

	for name := range hostConfigOnABuilder {
		if !fields[name] {
			t.Errorf("Docker's HostConfig has no field %s", name)
		}
	}

	for name := range fields {
		onABuilder, ok := hostConfigOnABuilder[name]
		if !ok {
			onABuilder = hostConfigReached[name]
		}

		if strings.HasPrefix(onABuilder, "checked") != broken[name] {
			t.Errorf("HostConfig.%s on a builder is %q, and brokenBuilders tries it: %v", name, onABuilder, broken[name])
		}

		why, ok := hostConfigReached[name]
		if !ok {
			t.Errorf("HostConfig.%s isn't decided on", name)
		}

		if strings.HasPrefix(why, "checked") && !tried[name] {
			t.Errorf("HostConfig.%s is checked, and nothing in madeElsewhere tries it", name)
		}
	}

	for name := range hostConfigReached {
		if !fields[name] {
			t.Errorf("Docker's HostConfig has no field %s", name)
		}
	}
}

// A container is reached into by the volumes it has: one of the scope's by its label, whatever its name
// is now, or one no owner's label is on that only the scope's own containers mount.
func TestAContainersVolumesAreTheOnesItHas(t *testing.T) {
	const anonymous = "7777777777777777777777777777777777777777777777777777777777777777"

	exec := func(t *testing.T, d *docker) (int, string) {
		t.Helper()

		return send(t, gate(t, d, "sites"), "POST", "/v1.56/containers/jane-php-1/exec", `{"Cmd":["sh"]}`, asJane)
	}

	for _, c := range []struct {
		what, volume, answer string // Docker's of the volume; "" when it isn't there
		others               []fakeObject
		refused              string
	}{
		{"an image's own volume", anonymous, `{"Name":"` + anonymous + `","Driver":"local"}`, nil, ""},
		{"its own, whose name another's prefix covers now", "jane-blog_x", `{"Name":"jane-blog_x","Driver":"local","Labels":{"com.docker.compose.project":"jane"}}`, nil, ""},
		{"no one's, and mounted by a stopped container of another's", anonymous, `{"Name":"` + anonymous + `","Driver":"local"}`, []fakeObject{{addedID, "blog-x-1", map[string]string{"com.docker.compose.project": "blog"}}}, "not only its own containers mount it"},
		{"no one's, and mounted by a container of no one's", anonymous, `{"Name":"` + anonymous + `","Driver":"local"}`, []fakeObject{{addedID, "x", nil}}, "not only its own containers mount it"},
		{"of an owner no scope has now", anonymous, `{"Name":"` + anonymous + `","Driver":"local","Labels":{"com.docker.compose.project":"gone"}}`, nil, "it isn't its own"},
		{"no one's, with options", anonymous, `{"Name":"` + anonymous + `","Driver":"local","Options":{"device":"/"}}`, nil, "could bind a host path"},
		{"another driver's", anonymous, `{"Name":"` + anonymous + `","Driver":"nfs","Labels":{"com.docker.compose.project":"jane"}}`, nil, "could bind a host path"},
		{"gone", "jane_gone", "", nil, "it isn't there"},
	} {
		d := startDocker(t)
		d.extra = c.others
		d.setHostConfig(janePHP, map[string]any{"Binds": []string{c.volume + ":/data"}})

		for _, o := range c.others {
			d.setHostConfig(o.id, map[string]any{"Binds": []string{c.volume + ":/data"}})
		}

		if c.answer != "" {
			d.look("/volumes/"+c.volume, c.answer)
		}

		status, answer := exec(t, d)

		if c.refused == "" && status != http.StatusOK {
			t.Errorf("%s: %d %s", c.what, status, answer)
		}

		if c.refused != "" && (status != http.StatusForbidden || !strings.Contains(message(t, answer), c.refused)) {
			t.Errorf("%s: %d %s, want %q", c.what, status, answer, c.refused)
		}
	}

	// What VolumesFrom names now isn't asked: the container it named had a host path, and is gone, and
	// one of the scope's has its name
	d := startDocker(t)
	d.look("/containers/"+janePHP+"/json", `{"Id":"`+janePHP+`","Name":"/jane-php-1","Config":{"Labels":{"com.docker.compose.project":"jane"}},
		"HostConfig":{"VolumesFrom":["jane-agent-1"],"NetworkMode":"jane_default","MaskedPaths":`+encode(dockerMaskedPaths)+`,"ReadonlyPaths":`+encode(dockerReadonlyPaths)+`},
		"Mounts":[{"Type":"bind","Source":"/etc","Destination":"/etc"}]}`)
	d.look("/containers/jane-php-1/json", d.objects["/containers/"+janePHP+"/json"])

	if status, answer := exec(t, d); status != http.StatusForbidden || !strings.Contains(message(t, answer), "a bind mount of /etc") {
		t.Errorf("what it mounts: %d %s", status, answer)
	}

	// Mounts asked for that Docker doesn't report are refused
	d.look("/containers/jane-php-1/json", strings.Replace(strings.Replace(d.objects["/containers/"+janePHP+"/json"], `"VolumesFrom":["jane-agent-1"]`, `"Binds":["jane_data:/d"]`, 1), `[{"Type":"bind","Source":"/etc","Destination":"/etc"}]`, "null", 1))

	if status, answer := exec(t, d); status != http.StatusForbidden || !strings.Contains(message(t, answer), "mounts Docker didn't report") {
		t.Errorf("none reported: %d %s", status, answer)
	}
}

// A bind that relabels a volume Docker would create is refused, saying to create it first: Docker would
// give it no owner's label. For one that's there it's passed on.
func TestABindThatRelabelsNeedsItsVolume(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	for bind, refused := range map[string]bool{"jane_new:/d:z": true, "jane_new:/d:ro,Z": true, "jane_new:/d:ro": false, "jane_data:/d:z": false, "jane_data:/d:ro,Z": false} {
		before := d.count()
		status, answer := send(t, server, "POST", "/v1.56/containers/create?name=jane-web-1", encode(set(compose(), "HostConfig.Binds", []any{bind})), asJane)

		if !refused {
			if status != http.StatusOK {
				t.Errorf("%s: %d %s", bind, status, answer)
			}
		} else if status != http.StatusForbidden || !strings.Contains(message(t, answer), "create it first") || d.count() != before {
			t.Errorf("%s: %d %s", bind, status, answer)
		}
	}
}

// Each object a filter names is looked up once, and a filter names at most maxLookedUp.
func TestAFiltersLookupsAreBounded(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")
	list := func(values []string) (int, string, int) {
		before := d.lookupCount()
		status, answer := send(t, server, "GET", "/v1.56/containers/json?filters="+url.QueryEscape(encode(map[string][]string{"ancestor": values})), "", asJane)

		return status, answer, d.lookupCount() - before
	}

	_, _, one := list([]string{"quire-sites/jane/php-prod"})

	same := make([]string, 500)
	for i := range same {
		same[i] = "quire-sites/jane/php-prod"
	}

	if status, answer, n := list(same); status != http.StatusOK || n != one {
		t.Errorf("one named 500 times: %d %s, %d lookups, want %d", status, answer, n, one)
	}

	many := make([]string, maxLookedUp+1)
	for i := range many {
		many[i] = fmt.Sprintf("a%d", i)
	}

	if status, answer, _ := list(many[1:]); status != http.StatusOK {
		t.Errorf("%d: %d %s", maxLookedUp, status, answer)
	}

	if status, answer, n := list(many); status != http.StatusBadRequest || !strings.Contains(message(t, answer), "at most 100 are looked up") || n != 0 {
		t.Errorf("%d: %d %s, %d lookups", len(many), status, answer, n)
	}
}

// An image's history has the fields decided on, and no other.
func TestAHistorysUnknownFieldsAreLeftOut(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")
	d.says(`[{"Id":"<missing>","Created":1,"CreatedBy":"RUN","Size":2,"Comment":"c","Tags":["quire-sites/jane/php-prod:latest","quire-sites/blog/php:1"],"Origin":"quire-sites/blog/php:1"}]`)

	status, answer := send(t, server, "GET", "/v1.56/images/quire-sites/jane/php-prod/history", "", asJane)
	if status != http.StatusOK || strings.Contains(answer, "blog") || strings.Contains(answer, "Origin") || !strings.Contains(answer, `"CreatedBy":"RUN"`) || !strings.Contains(answer, "quire-sites/jane/php-prod:latest") {
		t.Errorf("%d %s", status, answer)
	}
}
