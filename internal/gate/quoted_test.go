package gate

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/api/types/volume"
)

// quotedValues are the fields of a body whose value YorvoGate writes in its log or its answers, each
// with why that's no secret. Any other field's value is never written: a client may have put a secret
// there, and whoever reads the log isn't who it was for.
var quotedValues = map[string]string{
	"container.create Image": "an image's name; a login in it is left out (TestALoginIsntWritten)",
	"container.create NetworkingConfig.EndpointsConfig{}.Aliases[]": "an alias, a name in Docker's DNS",
	"network.connect EndpointConfig.Aliases[]":                      "an alias, a name in Docker's DNS",
	"container.create Hostname":                                     "a hostname, a name in Docker's DNS",
	"network.connect Container":                                     "a container's name",
	"network.create Name":                                           "a network's name",
	"network.create Driver":                                         "a name Docker or the listener lists",
	"network.create Scope":                                          "the name of one of Docker's scopes",
	"network.create IPAM.Driver":                                    "a name Docker or the listener lists",
	"volume.create Name":                                            "a volume's name",
	"volume.create Driver":                                          "a name Docker or the listener lists",
	"container.create HostConfig.CgroupnsMode":                      "the name of one of Docker's modes",
	"container.create HostConfig.IpcMode":                           "the name of one of Docker's modes",
	"container.create HostConfig.PidMode":                           "the name of one of Docker's modes",
	"container.create HostConfig.Isolation":                         "the name of one of Docker's modes",
	"container.create HostConfig.NetworkMode":                       "the name of one of Docker's modes",
	"container.create HostConfig.CapAdd[]":                          "a name Docker or the listener lists",
	"container.create HostConfig.LogConfig.Type":                    "a name Docker or the listener lists",
	"container.create HostConfig.Runtime":                           "a name Docker or the listener lists",
	"container.create HostConfig.Ulimits[].Name":                    "a name Docker or the listener lists",
	"container.create HostConfig.VolumeDriver":                      "a name Docker or the listener lists",
	"container.create HostConfig.Mounts[].Type":                     "a name Docker or the listener lists",
	"container.create HostConfig.LogConfig.Config{key}":             "an option's name; its value isn't written",
	"container.create HostConfig.SecurityOpt[]":                     "which option isn't allowed: a profile's name, or a flag",
	"container.create HostConfig.Binds[]":                           "a volume's name or a path, and where it's mounted",
	"container.create HostConfig.Mounts[].Source":                   "a volume's name or a path, and where it's mounted",
	"container.create HostConfig.Mounts[].Target":                   "a volume's name or a path, and where it's mounted",
	"container.create HostConfig.VolumesFrom[]":                     "a container's name",
	"container.create NetworkingConfig.EndpointsConfig{key}":        "a network's name",
	"container.update Ulimits[].Name":                               "a name Docker or the listener lists",
}

const canary = "c4n4ry-s3cr3t"

// canaryBodies gives each every body with the canary at one place: each field a type has, however deep,
// as its value, in its list, and as a key and as a value of its map. Places are named as quotedValues
// names them. What a map holds is under inMap.
func canaryBodies(of reflect.Type, path, inMap string, each func(path string, value any)) {
	for of.Kind() == reflect.Pointer {
		of = of.Elem()
	}

	switch {
	case slices.Contains(leaves, of) && of.Kind() == reflect.Struct && of.NumField() > 0:
		each(path, canary)
	case of.Kind() == reflect.Slice || of.Kind() == reflect.Array:
		canaryBodies(of.Elem(), path+"[]", inMap, func(p string, v any) { each(p, []any{v}) })
	case of.Kind() == reflect.Map:
		each(path+"{key}", map[string]any{canary: nil})
		canaryBodies(of.Elem(), path+"{}", inMap, func(p string, v any) { each(p, map[string]any{inMap: v}) })
	case of.Kind() == reflect.Struct:
		for _, f := range exported(of) {
			// An embedded pointer's fields are at the same level
			if f.Anonymous {
				canaryBodies(f.Type, path, inMap, each)

				continue
			}

			name := apiName(f)
			canaryBodies(f.Type, strings.TrimPrefix(path+"."+name, "."), inMap, func(p string, v any) { each(p, map[string]any{name: v}) })
		}

		each(path+"{unknown}", map[string]any{canary: "x"})
		each(path+"{unknown name}", map[string]any{"PASSWORD=" + canary: "x"})
	default:
		each(path, canary)
	}
}

// laid is a body with another laid over it: a field both have as objects is merged, any other is the
// second's.
func laid(under, over map[string]any) map[string]any {
	all := map[string]any{}
	for k, v := range under {
		all[k] = v
	}

	for k, v := range over {
		a, isMap := all[k].(map[string]any)
		if b, ok := v.(map[string]any); ok && isMap {
			all[k] = laid(a, b)
		} else {
			all[k] = v
		}
	}

	return all
}

// sharedNetwork is a container on a shared network.
func sharedNetwork() map[string]any {
	b := set(compose(), "HostConfig.NetworkMode", "quire-link-jane")

	return set(b, "NetworkingConfig.EndpointsConfig", map[string]any{"quire-link-jane": map[string]any{}})
}

// What a client puts in a field is in no log line and no answer, whatever the field and however the
// request is decided, but for the fields of quotedValues.
func TestAClientsValuesArentWritten(t *testing.T) {
	var mu sync.Mutex

	quoted := map[string]bool{}
	tried := map[string]bool{}

	t.Run("bodies", func(t *testing.T) {
		for _, c := range []struct {
			endpoint, path string
			of             reflect.Type
			base           map[string]any
			network        string
			mount          map[string]any // laid under each mount
		}{
			{"container.create", "/v1.56/containers/create?name=jane-php-1", reflect.TypeFor[container.CreateRequest](), compose(), "jane_default", nil},
			// On a shared network, with a volume's mounts and tmpfs ones
			{"container.create", "/v1.56/containers/create?name=jane-php-1", reflect.TypeFor[container.CreateRequest](), sharedNetwork(), "quire-link-jane", map[string]any{"Type": "volume", "Source": "jane_data", "Target": "/x"}},
			{"container.create", "/v1.56/containers/create?name=jane-php-1", reflect.TypeFor[container.CreateRequest](), sharedNetwork(), "quire-link-jane", map[string]any{"Type": "tmpfs", "Target": "/x"}},
			{"container.update", "/v1.56/containers/jane-php-1/update", reflect.TypeFor[container.UpdateConfig](), map[string]any{}, "jane_default", nil},
			{"exec.create", "/v1.56/containers/jane-php-1/exec", reflect.TypeFor[container.ExecCreateRequest](), map[string]any{"Cmd": []string{"id"}}, "jane_default", nil},
			{"network.create", "/v1.56/networks/create", reflect.TypeFor[network.CreateRequest](), composeNetwork(), "jane_default", nil},
			{"network.connect", "/v1.56/networks/quire-link-jane/connect", reflect.TypeFor[network.ConnectRequest](), map[string]any{"Container": "jane-php-1"}, "jane_default", nil},
			{"volume.create", "/v1.56/volumes/create", reflect.TypeFor[volume.CreateRequest](), map[string]any{"Name": "jane_v", "Labels": map[string]any{"com.docker.compose.project": "jane"}}, "jane_default", nil},
		} {
			t.Run(c.endpoint, func(t *testing.T) {
				t.Parallel()

				d := startDocker(t)

				var log bytes.Buffer
				server := gateLogging(t, d, "sites", slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
				places := 0

				canaryBodies(c.of, "", c.network, func(path string, value any) {
					places++

					if h, ok := value.(map[string]any)["HostConfig"].(map[string]any); ok && c.mount != nil {
						if m, ok := h["Mounts"].([]any); ok {
							h["Mounts"] = []any{laid(c.mount, m[0].(map[string]any))}
						}
					}

					log.Reset()

					_, answer := send(t, server, "POST", c.path, encode(laid(c.base, value.(map[string]any))), asJane)
					at := c.endpoint + " " + path

					mu.Lock()
					tried[at] = true
					mu.Unlock()

					where := ""
					if strings.Contains(answer, canary) {
						where = "answer"
					}

					if strings.Contains(log.String(), canary) {
						where += " log"
					}

					if where == "" {
						return
					}

					mu.Lock()
					quoted[at] = true
					mu.Unlock()

					if quotedValues[at] == "" {
						t.Errorf("%s is in the%s: %.300s", at, " "+strings.TrimSpace(where), answer)
					}
				})

				if places < 5 {
					t.Errorf("%s: only %d places tried", c.endpoint, places)
				}
			})
		}
	})

	// The places a secret is likeliest in were tried
	for _, at := range []string{"container.create Env[]", "container.create Cmd[]", "container.create Labels{}", "container.create Hostname", "container.create HostConfig.LogConfig.Config{}",
		"container.create HostConfig.Mounts[].VolumeOptions.DriverConfig.Options{}", "container.create HostConfig.Dns[]", "exec.create Env[]", "network.create Options{}", "volume.create DriverOpts{}"} {
		if !tried[at] {
			t.Errorf("%s wasn't tried", at)
		}
	}

	for at := range quotedValues {
		if !quoted[at] {
			t.Errorf("%s isn't written: take it out of quotedValues", at)
		}
	}
}

// A log option's value isn't written, whichever driver it's for, and neither is the value the listener
// allows: either may be a secret.
func TestALogOptionsValueIsntWritten(t *testing.T) {
	d := startDocker(t)

	var log bytes.Buffer
	server := gateLogging(t, d, "logs", slog.New(slog.NewJSONHandler(&log, nil)))

	for driver, option := range map[string]string{"syslog": "syslog-address", "json-file": "splunk-token", "none": "tag", "local": "max-buffer-size"} {
		log.Reset()

		status, answer := send(t, server, "POST", "/v1.56/containers/create?name=jane-php-1", encode(laid(compose(), map[string]any{"HostConfig": map[string]any{"LogConfig": map[string]any{"Type": driver, "Config": map[string]any{option: canary}}}})), asJane)
		if status != http.StatusForbidden || code(t, answer) != CodeLogging || !strings.Contains(message(t, answer), option) {
			t.Errorf("%s: %d %s", driver, status, answer)
		}

		if strings.Contains(answer+log.String(), canary) || strings.Contains(answer+log.String(), "10.0.0.9") {
			t.Errorf("%s: a value is written: %s %s", driver, answer, log.String())
		}
	}
}

// A login in an image's name is in no log line and no answer, wherever a request names an image: one
// with a password, a token alone, and one with a slash in it, before or after the secret.
func TestALoginIsntWritten(t *testing.T) {
	d := startDocker(t)

	var log bytes.Buffer

	logger := slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	sites, registries := gateLogging(t, d, "sites", logger), gateLogging(t, d, "registries", logger)

	for _, login := range []string{"ana:" + canary, canary, "ana:p/" + canary, "ana:" + canary + "/p", "https://" + canary, "https://ana:" + canary} {
		image := login + "@ghcr.io/x/y:1"

		for _, r := range []struct {
			server             *httptest.Server
			method, path, body string
			named              string // where the image is still named, without its login: "answer", "log"
		}{
			{sites, "POST", "/v1.56/containers/create?name=jane-php-1", encode(laid(compose(), map[string]any{"Image": image})), "answer"},
			{sites, "POST", "/v1.56/containers/create?name=jane-php-1", encode(laid(compose(), map[string]any{"HostConfig": map[string]any{"Mounts": []any{map[string]any{"Type": "image", "Source": image, "Target": "/x"}}}})), "answer"},
			{sites, "GET", "/v1.56/images/" + image + "/json", "", "log"},
			{sites, "GET", "/v1.56/images/" + url.PathEscape(image) + "/json", "", "log"},
			{sites, "DELETE", "/v1.56/images/" + url.PathEscape(image), "", "log"},
			{sites, "POST", "/v1.56/images/create?fromImage=" + url.QueryEscape(image), "", "answer"},
			{registries, "POST", "/v1.56/images/create?fromImage=" + url.QueryEscape(image), "", "answer"},
			{sites, "POST", "/v1.56/images/quire-sites/jane/php-prod/tag?tag=1&repo=" + url.QueryEscape(image), "", "answer"},
			{sites, "GET", "/v1.56/distribution/" + image + "/json", "", "log"},
			{registries, "GET", "/v1.56/distribution/" + url.PathEscape(image) + "/json", "", "log"},
			{sites, "GET", "/v1.56/containers/json?filters=" + url.QueryEscape(`{"ancestor":["`+image+`"]}`), "", ""},
			{sites, "GET", "/v1.56/images/search?term=" + url.QueryEscape(image), "", ""},
		} {
			log.Reset()

			status, answer := send(t, r.server, r.method, r.path, r.body, asJane)
			if strings.Contains(answer+log.String(), canary) {
				t.Errorf("%s %s: %d %s\n%s", r.method, r.path, status, answer, log.String())
			}

			if in := map[string]string{"answer": answer, "log": log.String(), "": "@ghcr.io"}[r.named]; !strings.Contains(in, "@ghcr.io") && !strings.Contains(in, "@ghcr.io%2Fx") {
				t.Errorf("%s %s doesn't name the image's host in its %s: %d %s\n%s", r.method, r.path, r.named, status, answer, log.String())
			}
		}
	}

	for text, want := range map[string]string{
		"No such image: ana:p@ss@ghcr.io/x:1":        "No such image: …@ghcr.io/x:1",
		`"https://ana:pw@h.example:5000/x"`:          `"…@h.example:5000/x"`,
		"token@h/x:1@sha256:ab isn't":                "…@h/x:1@sha256:ab isn't",
		"quire-sites/jane/php:1@sha256:" + "ab":      "quire-sites/jane/php:1@sha256:ab",
		"a/b:1@sha512:cd and 10.0.0.1:80, jane_x:/d": "a/b:1@sha512:cd and 10.0.0.1:80, jane_x:/d",
	} {
		if got := withoutLogin(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}

	for path, want := range map[string]string{
		"/v1.56/images/ana%3Ap%2Fw%40h.example%2Fy/json": "/v1.56/images/…@h.example%2Fy/json",
		"/distribution/token@h/x@sha256:ab/json":         "/distribution/…@h/x@sha256:ab/json",
		"/v1.56/images/x%40sha256%3Aab/json":             "/v1.56/images/x%40sha256%3Aab/json",
		"/token@h/x":                                     "…@h/x",
	} {
		if got := loggedPath(path); got != want {
			t.Errorf("%q: %q, want %q", path, got, want)
		}
	}
}

// A body that can't be read says why without a value of it: an unknown key is named only when Docker
// could have a field of that name.
func TestAnUnreadableBodySaysWhy(t *testing.T) {
	for body, want := range map[string]string{
		`{"SeccompLater": 1}`:                            `json: unknown field "SeccompLater"`,
		`{"IPv6Later": 1}`:                               `json: unknown field "IPv6Later"`,
		`{"PASSWORD=x": 1}`:                              "an unknown field, whose name isn't one Docker's fields have",
		`{"ghp16C7e42F292c6912E7710c838347Ae178B4a": 1}`: "an unknown field, whose name isn't one Docker's fields have",
		`{"HostConfig": {"Memory": "x"}}`:                "json: cannot unmarshal string into HostConfig.Memory of type int64",
		`{"HostConfig": {"Memory": 4.25}}`:               "json: cannot unmarshal number into HostConfig.Memory of type int64",
		`{"HostConfig": {"Dns": ["x"]}}`:                 "an address, a port or another value in it isn't one",
		`[]`:                                             "json: cannot unmarshal array into container.CreateRequest",
		`{"Image": `:                                     "unexpected EOF",
		`{,}`:                                            "invalid character ','",
		``:                                               "EOF",
	} {
		var into container.CreateRequest

		err := decode([]byte(body), &into)
		if err == nil || !strings.HasSuffix(strings.SplitN(err.Error(), " looking", 2)[0], want) || strings.Contains(err.Error(), "4.25") {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
}
