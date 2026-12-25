package gate

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
)

// A volume Docker creates for a bind is the scope's: the bind goes on as the mount that says the same,
// with the owner label. What no mount says, or Docker refuses, goes on as it came.
func TestAVolumeABindMakesIsTheScopes(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	owned := map[string]any{"com.docker.compose.project": "jane"}
	volume := func(target string, more map[string]any) map[string]any {
		m := map[string]any{"Type": "volume", "Source": "jane-new", "Target": target, "VolumeOptions": map[string]any{"Labels": owned}}
		for k, v := range more {
			m[k] = v
		}

		return m
	}
	noCopy := map[string]any{"NoCopy": true, "Labels": owned}

	for name, c := range map[string]struct {
		binds  []any
		tmpfs  map[string]any
		kept   []any
		mounts []any
	}{
		"no mode":                    {binds: []any{"jane-new:/data"}, mounts: []any{volume("/data", nil)}},
		"an empty mode":              {binds: []any{"jane-new:/data:"}, mounts: []any{volume("/data", nil)}},
		"read-only":                  {binds: []any{"jane-new:/data:ro"}, mounts: []any{volume("/data", map[string]any{"ReadOnly": true})}},
		"read-write":                 {binds: []any{"jane-new:/data:rw"}, mounts: []any{volume("/data", nil)}},
		"nocopy":                     {binds: []any{"jane-new:/data:nocopy"}, mounts: []any{volume("/data", map[string]any{"VolumeOptions": noCopy})}},
		"read-only, nocopy, cached":  {binds: []any{"jane-new:/data:ro,nocopy,cached"}, mounts: []any{volume("/data", map[string]any{"ReadOnly": true, "VolumeOptions": noCopy})}},
		"one new volume, two paths":  {binds: []any{"jane-new:/a", "jane-new:/b:ro"}, mounts: []any{volume("/a", nil), volume("/b", map[string]any{"ReadOnly": true})}},
		"a volume that exists":       {binds: []any{"jane_data:/data:ro"}, kept: []any{"jane_data:/data:ro"}},
		"one that exists, and a new": {binds: []any{"jane_data:/a", "jane-new:/b"}, kept: []any{"jane_data:/a"}, mounts: []any{volume("/b", nil)}},
		"an SELinux label":           {binds: []any{"jane_data:/data:z"}, kept: []any{"jane_data:/data:z"}},
		"a propagation":              {binds: []any{"jane-new:/data:ro,rshared"}, kept: []any{"jane-new:/data:ro,rshared"}},
		"a mode Docker doesn't know": {binds: []any{"jane-new:/data:rx"}, kept: []any{"jane-new:/data:rx"}},
		"two access modes":           {binds: []any{"jane-new:/data:ro,rw"}, kept: []any{"jane-new:/data:ro,rw"}},
		"two consistencies":          {binds: []any{"jane-new:/data:cached,delegated"}, kept: []any{"jane-new:/data:cached,delegated"}},
		"nocopy twice":               {binds: []any{"jane-new:/data:nocopy,nocopy"}, kept: []any{"jane-new:/data:nocopy,nocopy"}},
		"a mode for a path":          {binds: []any{"jane-new:ro"}, kept: []any{"jane-new:ro"}},
		"no path":                    {binds: []any{"jane-new"}, kept: []any{"jane-new"}},
		"a part too many":            {binds: []any{"jane-new:/data:ro:x"}, kept: []any{"jane-new:/data:ro:x"}},
		"a tmpfs at its path":        {binds: []any{"jane-new:/data/"}, tmpfs: map[string]any{"/data": ""}, kept: []any{"jane-new:/data/"}},
	} {
		body := set(set(compose(), "HostConfig.Mounts", nil), "HostConfig.Binds", c.binds)
		if c.tmpfs != nil {
			body = set(body, "HostConfig.Tmpfs", c.tmpfs)
		}

		if status, answer := send(t, server, "POST", "/v1.56/containers/create?name=jane-php-9", encode(body), asJane); status != http.StatusOK {
			t.Errorf("%s: %d %s", name, status, answer)

			continue
		}

		var got struct {
			HostConfig struct {
				Binds  []any
				Mounts []any
			}
		}
		if err := json.Unmarshal([]byte(d.last().body), &got); err != nil {
			t.Fatal(err)
		}

		if !reflect.DeepEqual(got.HostConfig.Binds, c.kept) {
			t.Errorf("%s: binds %v, not %v", name, got.HostConfig.Binds, c.kept)
		}

		if !reflect.DeepEqual(got.HostConfig.Mounts, c.mounts) {
			t.Errorf("%s: mounts %v, not %v", name, got.HostConfig.Mounts, c.mounts)
		}
	}
}

// The mounts a client gave stay first and as they came, and a problem with one still names its place.
func TestABindsMountComesAfterTheClients(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")
	body := set(compose(), "HostConfig.Binds", []any{"jane-new:/data"})

	if status, answer := send(t, server, "POST", "/v1.56/containers/create?name=jane-php-9", encode(body), asJane); status != http.StatusOK {
		t.Fatalf("%d %s", status, answer)
	}

	var got struct {
		HostConfig struct{ Mounts []struct{ Source string } }
	}
	if err := json.Unmarshal([]byte(d.last().body), &got); err != nil {
		t.Fatal(err)
	}

	if m := got.HostConfig.Mounts; len(m) != 2 || m[0].Source != "jane_data" || m[1].Source != "jane-new" {
		t.Errorf("mounts: %v", m)
	}
}
