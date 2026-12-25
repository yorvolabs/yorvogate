package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

func TestVersion(t *testing.T) {
	var out, errs bytes.Buffer
	if code := run([]string{"version"}, &out, &errs); code != 0 || out.String() != "yorvogate dev\n" {
		t.Fatalf("%d %q %q", code, out.String(), errs.String())
	}
}

// version --json is its schema's, and names the API versions the build serves.
func TestVersionAsJSON(t *testing.T) {
	var out, errs bytes.Buffer
	if code := run([]string{"version", "--json"}, &out, &errs); code != 0 {
		t.Fatalf("%d %q", code, errs.String())
	}

	if err := compile(t, "../../schemas/yorvogate-version.v1.schema.json").Validate(asJSON(t, out.String())); err != nil {
		t.Fatalf("%s: %v", out.String(), err)
	}

	want := `{"version":"dev","api":{"min":"` + config.Lowest.String() + `","max":"` + config.Highest.String() + `"}}` + "\n"
	if out.String() != want {
		t.Fatalf("%q, want %q", out.String(), want)
	}
}

// What every user of the host can write is a warning, each file and folder once.
func TestCheckWarnsOfWhatEveryUserCanWrite(t *testing.T) {
	dir := t.TempDir()
	scopes, sockets, configFile := filepath.Join(dir, "scopes"), filepath.Join(dir, "s"), filepath.Join(dir, "yorvogate.yaml")
	_ = os.Mkdir(scopes, 0o700)
	_ = os.Mkdir(sockets, 0o700)
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nlisteners:\n  - {name: sites, scope_sockets: "+sockets+", mode: scoped, scopes: "+scopes+"}\n"), 0o600)

	warned := func() string {
		var out, errs bytes.Buffer
		if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 0 {
			t.Fatalf("%d %s", code, errs.String())
		}

		return out.String()
	}

	if got := warned(); strings.Contains(got, "every user on the host") {
		t.Errorf("only its owner's: %s", got)
	}

	for path, mode := range map[string]os.FileMode{scopes: 0o777, sockets: 0o777, configFile: 0o666} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}

	got := warned()
	for _, want := range []string{"the configuration file " + configFile + " can be written by every user on the host (mode 0666)", "the scopes folder " + scopes + " can", "the scope_sockets folder " + sockets + " can"} {
		if strings.Count(got, "warning: "+want) != 1 {
			t.Errorf("no %q in %s", want, got)
		}
	}
}

func TestCheckReadsTheConfigurationAndEveryScope(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	configFile := filepath.Join(dir, "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nlisteners:\n  - {name: server, address: 'tcp://127.0.0.1:2375', mode: trusted, allow: {system: read}}\n  - {name: sites, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: "+scopes+"}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(`{"version": 1, "token_sha256": "`+strings.Repeat("a", 64)+`", "owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"]}`), 0o600)

	var out, errs bytes.Buffer
	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 0 || !strings.Contains(out.String(), "sites (scoped, tcp://127.0.0.1:2376): ok, 1 scopes") {
		t.Fatalf("%d %q %q", code, out.String(), errs.String())
	}

	_ = os.WriteFile(filepath.Join(scopes, "blog.json"), []byte(`{"version": 1, "owner": {}}`), 0o600)
	out.Reset()

	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 1 || !strings.Contains(errs.String(), "blog.json") {
		t.Fatalf("a broken scope: %d %q", code, errs.String())
	}
}

func TestCheckRefusesCrossListenerCollision(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	_ = os.Mkdir(a, 0o700)
	_ = os.Mkdir(b, 0o700)
	configFile := filepath.Join(dir, "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nlisteners:\n  - {name: one, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: "+a+"}\n  - {name: two, address: 'tcp://127.0.0.1:2377', mode: scoped, scopes: "+b+"}\n"), 0o600)
	// Two scopes on two listeners that share the owner label "shared": each passes its own folder,
	// but one listener's scope could then reach the other's objects. Neither held it: both are
	// refused, and check names both.
	_ = os.WriteFile(filepath.Join(a, "alpha.json"), []byte(`{"version": 1, "token_sha256": "`+strings.Repeat("a", 64)+`", "owner": {"label": "com.docker.compose.project", "value": "shared"}, "prefixes": ["alpha-"]}`), 0o600)
	_ = os.WriteFile(filepath.Join(b, "beta.json"), []byte(`{"version": 1, "token_sha256": "`+strings.Repeat("b", 64)+`", "owner": {"label": "com.docker.compose.project", "value": "shared"}, "prefixes": ["beta-"]}`), 0o600)

	var out, errs bytes.Buffer
	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 1 || !strings.Contains(errs.String(), "owner: com.docker.compose.project=shared") || !strings.Contains(errs.String(), "alpha.json") || !strings.Contains(errs.String(), "beta.json") {
		t.Fatalf("a cross-listener owner-label collision: %d %q %q", code, out.String(), errs.String())
	}
}

// Nested scopes on two listeners pass check, resolved as in one folder; a nested file that isn't
// valid is named, and with a state file its claims are held.
func TestCheckNestedScopesOnTwoListeners(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	_ = os.Mkdir(a, 0o700)
	_ = os.Mkdir(b, 0o700)
	state := filepath.Join(dir, "state.json")
	configFile := filepath.Join(dir, "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nstate_file: "+state+"\nlisteners:\n  - {name: one, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: "+a+"}\n  - {name: two, address: 'tcp://127.0.0.1:2377', mode: scoped, scopes: "+b+"}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(a, "jane.json"), []byte(`{"version": 1, "token_sha256": "`+strings.Repeat("a", 64)+`", "owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"]}`), 0o600)
	_ = os.WriteFile(filepath.Join(b, "jane-blog.json"), []byte(`{"version": 1, "token_sha256": "`+strings.Repeat("b", 64)+`", "owner": {"label": "com.docker.compose.project", "value": "jane-blog"}, "prefixes": ["jane-blog-"]}`), 0o600)

	var out, errs bytes.Buffer
	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 0 || strings.Contains(out.String(), "state_file") {
		t.Fatalf("nested on two listeners: %d %q %q", code, out.String(), errs.String())
	}

	// check never writes the state file
	if _, err := os.Stat(state); err == nil {
		t.Error("check wrote the state file")
	}

	_ = os.WriteFile(filepath.Join(b, "jane-blog.json"), []byte(`{"version": 1, "token_sha256": `), 0o600)
	out.Reset()

	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 1 || !strings.Contains(errs.String(), "jane-blog.json") {
		t.Fatalf("a half-written nested file: %d %q", code, errs.String())
	}
}

func TestCheckAllowsSameScopesOnTwoListeners(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	configFile := filepath.Join(dir, "yorvogate.yaml")
	// One scopes folder served by two listeners (a token one and a socket one): the same scope on
	// both, which is allowed — a client is that one scope either way.
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nlisteners:\n  - {name: tenants, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: "+scopes+"}\n  - {name: sockets, scope_sockets: "+filepath.Join(dir, "sock")+", socket_group: '0', mode: scoped, scopes: "+scopes+"}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(`{"version": 1, "token_sha256": "`+strings.Repeat("a", 64)+`", "owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"]}`), 0o600)

	var out, errs bytes.Buffer
	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 0 {
		t.Fatalf("the same scope on two listeners should be allowed: %d %q %q", code, out.String(), errs.String())
	}
}

func TestCheckWarnsOnDangerousConfig(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	configFile := filepath.Join(dir, "yorvogate.yaml")
	// A scoped TCP listener open to the world in cleartext, with privileged builders allowed: valid (it says so), but dangerous.
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nlisteners:\n  - {name: sites, address: 'tcp://0.0.0.0:2376', plaintext: i-understand, mode: scoped, scopes: "+scopes+", allow_privileged_builders: true}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(`{"version": 1, "token_sha256": "`+strings.Repeat("a", 64)+`", "owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"]}`), 0o600)

	var out, errs bytes.Buffer
	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 0 {
		t.Fatalf("check should still pass (warnings, not errors): %d %q", code, errs.String())
	}

	for _, want := range []string{"cleartext", "allow_privileged_builders"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing warning %q in: %s", want, out.String())
		}
	}
}

func TestUsage(t *testing.T) {
	var out, errs bytes.Buffer
	if run(nil, &out, &errs) != 2 || run([]string{"open"}, &out, &errs) != 2 || run([]string{"check", "--nope"}, &out, &errs) != 2 {
		t.Fatal("usage errors exit 2")
	}

	// A command's help is of its own flags, with their defaults, whatever was given before --help
	for command, taken := range commandFlags {
		var help bytes.Buffer
		_ = run([]string{command, "--help"}, io.Discard, &help)

		for _, f := range []string{"config", "docker", "json", "by"} {
			if got := strings.Contains(help.String(), "  -"+f); got != slices.Contains(taken, f) {
				t.Errorf("%s --help: -%s %v\n%s", command, f, got, help.String())
			}
		}
	}

	var help bytes.Buffer
	if _ = run([]string{"check", "--config", "/x.yaml", "--help"}, io.Discard, &help); !strings.Contains(help.String(), `(default "/etc/yorvogate/yorvogate.yaml")`) {
		t.Errorf("check --help: %s", help.String())
	}
}

// serve answers on its listeners (a stale socket replaced, the new one its group's only), and stops
// when its context ends.
func TestServe(t *testing.T) {
	dir := t.TempDir()
	upstream := filepath.Join(dir, "docker.sock")
	gateSocket := filepath.Join(dir, "gate.sock")

	docker, err := net.Listen("unix", upstream)
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		_ = http.Serve(docker, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Docker's defaults, as YorvoGate reads them before it answers a scope
			if strings.HasSuffix(r.URL.Path, "/info") {
				_, _ = w.Write([]byte(`{"SecurityOptions": ["name=apparmor,profile=default", "name=seccomp,profile=builtin", "name=cgroupns"], "DefaultRuntime": "runc"}`))

				return
			}

			_, _ = w.Write([]byte("OK"))
		}))
	}()
	defer docker.Close()

	stale, _ := net.Listen("unix", gateSocket)
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()

	configFile := filepath.Join(dir, "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix://"+upstream+"\nlisteners:\n  - {name: server, address: 'unix://"+gateSocket+"', mode: trusted, allow: {system: read}}\n"), 0o600)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() { done <- serve(ctx, configFile, slog.New(slog.NewTextHandler(io.Discard, nil))) }()

	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", gateSocket)
	}}}

	var answer string
	for range 50 {
		if res, err := client.Get("http://gate/_ping"); err == nil {
			body, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			answer = string(body)

			break
		}

		time.Sleep(20 * time.Millisecond)
	}

	if answer != "OK" {
		t.Fatalf("through the gate: %q", answer)
	}

	if info, err := os.Stat(gateSocket); err != nil || info.Mode().Perm() != 0o660 {
		t.Errorf("the socket's mode: %v %v", info.Mode(), err)
	}

	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("stopped with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it didn't stop")
	}
}

func TestServeRefusesABadConfiguration(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("upstream: tcp://docker:2375\n"), 0o600)

	if err := serve(context.Background(), configFile, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("it started")
	}
}

// A socket that's really in a scope_sockets folder, by a symbolic link, is refused by check, at the start
// and by a reload.
func TestALinkIntoAScopeSocketsFolderIsRefused(t *testing.T) {
	noScans(t)

	dir := shortDir(t)
	docker := fakeDocker(t, dir)
	scopes, sockets, link := filepath.Join(dir, "scopes"), filepath.Join(dir, "s"), filepath.Join(dir, "link")
	_ = os.Mkdir(scopes, 0o700)
	_ = os.Mkdir(sockets, 0o700)

	if err := os.Symlink(sockets, link); err != nil {
		t.Fatal(err)
	}

	head := "version: 1\nupstream: unix://" + docker + "\nspool: {dir: " + dir + "/spool}\nlisteners:\n  - {name: sites, scope_sockets: " + sockets + ", mode: scoped, scopes: " + scopes + "}\n"
	bad := head + "  - {name: ops, address: 'unix://" + link + "/ops.sock', mode: trusted, allow: {system: read}}\n"
	want := "is in listener sites's scope_sockets folder"

	configFile := filepath.Join(dir, "bad.yaml")
	_ = os.WriteFile(configFile, []byte(bad), 0o600)

	var out, errs bytes.Buffer
	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 1 || !strings.Contains(errs.String(), want) {
		t.Errorf("check: %d %s", code, errs.String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := serve(ctx, configFile, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("serve: %v", err)
	}

	r := start(t, dir, head)
	r.write(t, bad)
	hup(t)

	if l := r.log.wait(t, 1, msg("configuration not reloaded")); !strings.Contains(l["reason"].(string), want) {
		t.Errorf("reload: %v", l)
	}
}

// A webhook key that can't be read stops serve before anything opens, naming it.
func TestServeRefusesAnUnreadableWebhookKey(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	configFile := filepath.Join(dir, "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix://"+dir+"/docker.sock\nadmin: {address: 'unix://"+dir+"/admin.sock'}\nlisteners:\n  - {name: sandbox, address: 'unix://"+dir+"/sandbox.sock', mode: scoped, scopes: "+scopes+", approvable: {capabilities: [NET_ADMIN]}, approvals: {webhook: {url: 'https://approvals.example/', secret_file: "+dir+"/no.key}}}\n"), 0o600)

	err := serve(context.Background(), configFile, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "approvals.webhook.secret_file") {
		t.Fatalf("started, or not for its key: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, "sandbox.sock")); err == nil {
		t.Error("a listener opened")
	}
}

// A socket-bound listener: a socket for each scope at start, one for a scope added when SIGHUP
// comes (not waiting for the next scan), and none left once it stops.
func TestServeScopeSockets(t *testing.T) {
	dir := t.TempDir()
	upstream := filepath.Join(dir, "docker.sock")

	docker, err := net.Listen("unix", upstream)
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		_ = http.Serve(docker, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Docker's defaults, as YorvoGate reads them before it answers a scope
			if strings.HasSuffix(r.URL.Path, "/info") {
				_, _ = w.Write([]byte(`{"SecurityOptions": ["name=apparmor,profile=default", "name=seccomp,profile=builtin", "name=cgroupns"], "DefaultRuntime": "runc"}`))

				return
			}

			_, _ = w.Write([]byte("OK"))
		}))
	}()
	defer docker.Close()

	scopes, sockets := filepath.Join(dir, "scopes"), filepath.Join(dir, "s")
	_ = os.Mkdir(scopes, 0o700)
	_ = os.Mkdir(sockets, 0o700)
	_ = os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(`{"version": 1, "owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"]}`), 0o600)

	configFile := filepath.Join(dir, "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix://"+upstream+"\nlisteners:\n  - {name: sites, scope_sockets: "+sockets+", mode: scoped, scopes: "+scopes+"}\n"), 0o600)

	var out, errs bytes.Buffer
	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 0 || !strings.Contains(out.String(), "sites (scoped, scope_sockets "+sockets+"): ok, 1 scopes") {
		t.Fatalf("check: %d %q %q", code, out.String(), errs.String())
	}

	interval := scanInterval
	scanInterval = time.Hour
	defer func() { scanInterval = interval }()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() { done <- serve(ctx, configFile, slog.New(slog.NewTextHandler(io.Discard, nil))) }()

	ping := func(scope string) string {
		client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(sockets, scope+".sock"))
		}}}

		for range 100 {
			if res, err := client.Get("http://gate/_ping"); err == nil {
				body, _ := io.ReadAll(res.Body)
				_ = res.Body.Close()

				return string(body)
			}

			time.Sleep(20 * time.Millisecond)
		}

		return ""
	}

	if answer := ping("jane"); answer != "OK" {
		t.Fatalf("on jane's socket: %q", answer)
	}

	_ = os.WriteFile(filepath.Join(scopes, "blog.json"), []byte(`{"version": 1, "owner": {"label": "com.docker.compose.project", "value": "blog"}, "prefixes": ["blog-"]}`), 0o600)
	_ = syscall.Kill(os.Getpid(), syscall.SIGHUP)

	if answer := ping("blog"); answer != "OK" {
		t.Fatalf("on blog's socket, after SIGHUP: %q", answer)
	}

	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("stopped with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it didn't stop")
	}

	if left, _ := filepath.Glob(filepath.Join(sockets, "*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// check refuses a configuration or a scope file without a version, or with one it doesn't read.
func TestCheckFormatVersions(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	configFile := filepath.Join(dir, "yorvogate.yaml")
	body := "version: 1\nupstream: unix:///var/run/docker.sock\nlisteners:\n  - {name: sites, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: " + scopes + "}\n"
	versioned := `{"version": 1, "token_sha256": "` + strings.Repeat("a", 64) + `", "owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"]}`
	_ = os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(versioned), 0o600)

	_ = os.WriteFile(configFile, []byte(strings.Replace(body, "version: 1\n", "", 1)), 0o600)

	var out, errs bytes.Buffer
	if code := run([]string{"check", "--config", configFile}, &out, &errs); code == 0 || !strings.Contains(errs.String(), "version: required") {
		t.Fatalf("a configuration without a version: %d %q %q", code, out.String(), errs.String())
	}

	_ = os.WriteFile(configFile, []byte(body), 0o600)
	out.Reset()
	errs.Reset()

	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 0 || strings.Contains(out.String()+errs.String(), "version") {
		t.Fatalf("versioned: %d %q %q", code, out.String(), errs.String())
	}

	_ = os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(strings.Replace(versioned, `"version": 1, `, "", 1)), 0o600)
	out.Reset()
	errs.Reset()

	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 1 || !strings.Contains(out.String()+errs.String(), `jane.json: version: required (add "version": 1;`) {
		t.Fatalf("a scope file without a version: %d %q %q", code, out.String(), errs.String())
	}

	_ = os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(versioned), 0o600)
	_ = os.WriteFile(configFile, []byte(strings.Replace(body, "version: 1", "version: 2", 1)), 0o600)
	errs.Reset()

	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 1 || !strings.Contains(errs.String(), "version: 2 isn't a format this build reads") {
		t.Fatalf("version 2: %d %q", code, errs.String())
	}
}

// A scope whose image namespaces are on a registry its listener doesn't list gets a notice: its
// pulls from there are refused. It's no error: the scope still works.
func TestCheckNamesRegistriesNotListed(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	configFile := filepath.Join(dir, "yorvogate.yaml")
	config := "version: 1\nupstream: unix:///var/run/docker.sock\nlisteners:\n  - {name: sites, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: " + scopes + "%s}\n"
	_ = os.WriteFile(configFile, []byte(strings.Replace(config, "%s", "", 1)), 0o600)
	_ = os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(`{"version": 1, "token_sha256": "`+strings.Repeat("a", 64)+`", "owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"], "images": ["quire-sites/jane/", "ghcr.io/jane/", "ghcr.io/jane-tools/", "registry.local/jane/"]}`), 0o600)
	_ = os.WriteFile(filepath.Join(scopes, "blog.json"), []byte(`{"version": 1, "token_sha256": "`+strings.Repeat("b", 64)+`", "owner": {"label": "com.docker.compose.project", "value": "blog"}, "prefixes": ["blog-"], "images": ["quire-sites/blog/"]}`), 0o600)

	var out, errs bytes.Buffer
	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 0 || !strings.Contains(out.String(), "  notice: scope jane's images are on ghcr.io, registry.local, which pulls.registries doesn't list: its pulls from there are refused\n") || strings.Contains(out.String(), "blog's") {
		t.Fatalf("%d %q %q", code, out.String(), errs.String())
	}

	_ = os.WriteFile(configFile, []byte(strings.Replace(config, "%s", ", pulls: {registries: [docker.io, ghcr.io, registry.local]}", 1)), 0o600)
	out.Reset()

	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 0 || strings.Contains(out.String(), "notice") {
		t.Fatalf("every registry listed: %d %q %q", code, out.String(), errs.String())
	}
}

// check --docker reads Docker's defaults through the upstream: notes for what's only worth knowing,
// and an error, naming the opt-out, for what would widen what scopes may do.
func TestCheckReadsDockersDefaults(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	socket := filepath.Join(dir, "docker.sock")
	info := `{"SecurityOptions": ["name=apparmor,profile=default", "name=seccomp,profile=/etc/docker/seccomp.json", "name=cgroupns"], "DefaultRuntime": "runc"}`

	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/info") {
			http.NotFound(w, r)

			return
		}

		_, _ = w.Write([]byte(info))
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	configFile := filepath.Join(dir, "yorvogate.yaml")
	write := func(extra string) {
		_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix://"+socket+"\n"+extra+"listeners:\n  - {name: sites, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: "+scopes+"}\n"), 0o600)
	}
	write("")

	var out, errs bytes.Buffer
	if code := run([]string{"check", "--config", configFile, "--docker"}, &out, &errs); code != 0 || !strings.Contains(out.String(), "Docker's defaults: ok\n  notice: Docker's own seccomp profile is /etc/docker/seccomp.json") {
		t.Fatalf("safe, with a note: %d %q %q", code, out.String(), errs.String())
	}

	// Without --docker, check doesn't ask Docker.
	out.Reset()
	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 0 || strings.Contains(out.String(), "Docker's defaults") {
		t.Fatalf("offline: %d %q", code, out.String())
	}

	info = `{"SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"], "DefaultRuntime": "runc"}`
	out.Reset()
	errs.Reset()

	if code := run([]string{"check", "--config", configFile, "--docker"}, &out, &errs); code != 1 || !strings.Contains(out.String(), "Docker's defaults: unsafe") || !strings.Contains(errs.String(), "Docker has neither AppArmor nor SELinux (set daemon.without_lsm: true to accept that)") {
		t.Fatalf("no LSM: %d %q %q", code, out.String(), errs.String())
	}

	write("daemon: {without_lsm: true}\n")
	out.Reset()
	errs.Reset()

	if code := run([]string{"check", "--config", configFile, "--docker"}, &out, &errs); code != 0 || !strings.Contains(out.String(), "as daemon.without_lsm accepts") {
		t.Fatalf("no LSM, accepted: %d %q %q", code, out.String(), errs.String())
	}
}

// check --docker lists an egress-free scope's running containers on a network that isn't internal.
func TestCheckListsEgressLeaks(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	socket := filepath.Join(dir, "docker.sock")

	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}

	answers := map[string]string{
		"/info":                  `{"SecurityOptions": ["name=apparmor,profile=default", "name=seccomp,profile=builtin", "name=cgroupns"], "DefaultRuntime": "runc"}`,
		"/containers/json":       `[{"Id": "a1"}, {"Id": "a2"}]`,
		"/containers/a1/json":    `{"Id": "a1", "Name": "/ana-web-1", "Config": {}, "HostConfig": {"NetworkMode": "ana_default", "MaskedPaths": ["/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/sched_debug", "/proc/scsi", "/proc/timer_list", "/proc/timer_stats", "/sys/firmware"], "ReadonlyPaths": ["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"]}, "NetworkSettings": {"Networks": {"ana_default": {"NetworkID": "n1"}}}}`,
		"/containers/a2/json":    `{"Id": "a2", "Name": "/ana-tool-1", "Config": {}, "HostConfig": {"NetworkMode": "ana_internal", "MaskedPaths": ["/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/sched_debug", "/proc/scsi", "/proc/timer_list", "/proc/timer_stats", "/sys/firmware"], "ReadonlyPaths": ["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"]}, "NetworkSettings": {"Networks": {"ana_internal": {"NetworkID": "n2"}}}}`,
		"/networks/n1":           `{"Id": "n1", "Name": "ana_default", "Internal": false}`,
		"/networks/ana_default":  `{"Id": "n1", "Name": "ana_default", "Internal": false}`,
		"/networks/n2":           `{"Id": "n2", "Name": "ana_internal", "Internal": true}`,
		"/networks/ana_internal": `{"Id": "n2", "Name": "ana_internal", "Internal": true}`,
	}

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Without the version: "/v1.44/networks/n1" is "/networks/n1"
		path := r.URL.Path[strings.Index(r.URL.Path[1:], "/")+1:]
		if answer, ok := answers[path]; ok {
			_, _ = w.Write([]byte(answer))

			return
		}

		http.NotFound(w, r)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	_ = os.WriteFile(filepath.Join(scopes, "ana.json"), []byte(`{"version": 1, "token_sha256": "`+strings.Repeat("a", 64)+`", "owner": {"label": "com.docker.compose.project", "value": "ana"}, "prefixes": ["ana-", "ana_"], "egress": "none"}`), 0o600)
	configFile := filepath.Join(dir, "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix://"+socket+"\nlisteners:\n  - {name: agents, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: "+scopes+"}\n"), 0o600)

	var out, errs bytes.Buffer
	if code := run([]string{"check", "--config", configFile, "--docker"}, &out, &errs); code != 0 || !strings.Contains(out.String(), "  warning: scope ana (egress: none) has running containers on a network that isn't internal: ana-web-1 (ana_default); disconnect or recreate them\n") || strings.Contains(out.String(), "ana-tool-1") {
		t.Fatalf("%d %q %q", code, out.String(), errs.String())
	}
}

// check loads a listener's TLS files as serve would: one that doesn't load, or a client CA shared
// across trust levels, fails it. It warns of a certificate expiring soon, of an mTLS listener's
// scopes that pin no certificate, and of plaintext.
func TestCheckReadsTLS(t *testing.T) {
	dir := t.TempDir()
	certs := tlsFiles(t)
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	_ = os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(`{"version": 1, "owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"]}`), 0o600)
	_ = os.WriteFile(filepath.Join(scopes, "blog.json"), []byte(`{"version": 1, "owner": {"label": "com.docker.compose.project", "value": "blog"}, "prefixes": ["blog-"], "certificates": [{"sha256": "`+strings.Repeat("b", 64)+`"}]}`), 0o600)

	run := func(listeners string) (int, string, string) {
		path := filepath.Join(dir, "yorvogate.yaml")
		_ = os.WriteFile(path, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nlisteners:\n"+strings.ReplaceAll(listeners, "CERTS", certs)), 0o600)

		var out, errs bytes.Buffer
		code := run([]string{"check", "--config", path}, &out, &errs)

		return code, out.String(), errs.String()
	}

	scoped := "  - {name: sites, address: 'tcp://0.0.0.0:2376', mode: scoped, scopes: " + scopes + ", tls: {certificate: CERTS/server.pem, key: CERTS/server.key, client_ca: CERTS/scopes-ca.pem}}\n"

	code, out, errs := run(scoped)
	if code != 0 || !strings.Contains(out, "warning: scopes without certificates (jane): any certificate the listener's CA issues with one of their names is that scope") || strings.Contains(out, "expires") {
		t.Errorf("an mTLS listener: %d %s %s", code, out, errs)
	}

	trusted := "  - {name: admin, address: 'tcp://0.0.0.0:2375', mode: trusted, allow: {system: read}, tls: {certificate: CERTS/server.pem, key: CERTS/server.key, client_ca: CERTS/scopes-ca.pem}}\n"
	if code, _, errs := run(scoped + trusted); code != 1 || !strings.Contains(errs, "listener admin: tls.client_ca: a CA (CN=gate.example) is also listener sites's, of the other trust level") {
		t.Errorf("a shared CA: %d %s", code, errs)
	}

	if code, _, errs := run(strings.Replace(scoped, "server.key", "missing.key", 1)); code != 1 || !strings.Contains(errs, "listener sites: tls.key: open") {
		t.Errorf("a missing key: %d %s", code, errs)
	}

	// A certificate that expires in a week
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	_ = os.WriteFile(filepath.Join(certs, "soon.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(filepath.Join(certs, "soon.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)

	soon := "  - {name: admin, address: 'tcp://127.0.0.1:2375', mode: trusted, allow: {system: read}, tls: {certificate: CERTS/soon.pem, key: CERTS/soon.key}}\n"
	if code, out, errs := run(soon); code != 0 || !strings.Contains(out, "warning: tls.certificate expires "+tmpl.NotAfter.UTC().Format(time.RFC3339)) {
		t.Errorf("expiring soon: %d %s %s", code, out, errs)
	}

	plain := "  - {name: admin, address: 'tcp://0.0.0.0:2375', mode: trusted, allow: {system: read}, plaintext: i-understand}\n"
	if code, out, _ := run(plain); code != 0 || !strings.Contains(out, "plaintext: a trusted listener off loopback without client certificates lets anyone who reaches it in") {
		t.Errorf("plaintext, trusted: %d %s", code, out)
	}

	tlsPlain := "  - {name: sites, address: 'tcp://0.0.0.0:2376', mode: scoped, scopes: " + scopes + ", plaintext: i-understand, tls: {certificate: CERTS/server.pem, key: CERTS/server.key}}\n"
	_ = os.Remove(filepath.Join(scopes, "blog.json"))
	_ = os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(`{"version": 1, "token_sha256": "`+strings.Repeat("a", 64)+`", "owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"]}`), 0o600)

	if code, out, errs := run(tlsPlain); code != 0 || !strings.Contains(out, "whatever ends the TLS connection can replay them") || strings.Contains(out, "scopes without certificates") {
		t.Errorf("plaintext over TLS, scoped: %d %s %s", code, out, errs)
	}
}

// check names a scope's expired tokens (kept, and refused) and those expiring within 7 days, on a
// token listener; a scope socket listener's scopes have no tokens to warn about.
func TestCheckNamesExpiringTokens(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	configFile := filepath.Join(dir, "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nlisteners:\n  - {name: sites, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: "+scopes+"}\n  - {name: own, scope_sockets: "+filepath.Join(dir, "sockets")+", mode: scoped, scopes: "+scopes+"}\n"), 0o600)
	at := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339) }
	_ = os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(`{"version": 1, "tokens": [{"sha256": "`+strings.Repeat("a", 64)+`", "expires": "`+at(-time.Hour)+`"}, {"sha256": "`+strings.Repeat("b", 64)+`", "expires": "`+at(3*24*time.Hour)+`"}, {"sha256": "`+strings.Repeat("c", 64)+`", "expires": "`+at(30*24*time.Hour)+`"}, {"sha256": "`+strings.Repeat("d", 64)+`"}], "owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"]}`), 0o600)

	var out, errs bytes.Buffer
	if code := run([]string{"check", "--config", configFile}, &out, &errs); code != 0 ||
		!strings.Contains(out.String(), "  warning: scope jane: tokens expired, and refused ("+strings.Repeat("a", 12)+"): remove them from its file\n") ||
		!strings.Contains(out.String(), "  warning: scope jane: tokens expiring within 7 days ("+strings.Repeat("b", 12)+"): give its client another\n") ||
		strings.Contains(out.String(), strings.Repeat("c", 12)) || strings.Contains(out.String(), strings.Repeat("d", 12)) ||
		strings.Count(out.String(), "tokens expired") != 1 {
		t.Fatalf("%d %q %q", code, out.String(), errs.String())
	}
}

// A unix listener whose socket_group is root's is named: the gate has to run as root for it, and
// every process in that group may connect. A group of its own isn't.
func TestCheckWarnsOnRootsSocketGroup(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	configFile := filepath.Join(dir, "yorvogate.yaml")

	for group, warned := range map[string]bool{"'0'": true, "root": true, "'2001'": false, "sites": false} {
		_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nlisteners:\n  - {name: sockets, scope_sockets: "+filepath.Join(dir, "sock")+", socket_group: "+group+", mode: scoped, scopes: "+scopes+"}\n"), 0o600)

		var out, errs bytes.Buffer
		run([]string{"check", "--config", configFile}, &out, &errs)

		if got := strings.Contains(out.String(), "is root's: YorvoGate must run as root"); got != warned {
			t.Errorf("socket_group %s: warned %v, want %v (%q %q)", group, got, warned, out.String(), errs.String())
		}
	}
}

// serve answers the admin listener: health, readiness and metrics on its own socket, never Docker's
// API there.
func TestServeAdmin(t *testing.T) {
	dir := t.TempDir()
	upstream := filepath.Join(dir, "docker.sock")
	gateSocket, adminSocket := filepath.Join(dir, "gate.sock"), filepath.Join(dir, "admin.sock")

	docker, err := net.Listen("unix", upstream)
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		_ = http.Serve(docker, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("OK"))
		}))
	}()
	defer docker.Close()

	configFile := filepath.Join(dir, "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix://"+upstream+"\nadmin: {address: 'unix://"+adminSocket+"'}\nlisteners:\n  - {name: server, address: 'unix://"+gateSocket+"', mode: trusted, allow: {system: read}}\n"), 0o600)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() { done <- serve(ctx, configFile, slog.New(slog.NewTextHandler(io.Discard, nil))) }()

	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", adminSocket)
	}}}

	get := func(path string) (int, string) {
		for range 50 {
			if res, err := client.Get("http://admin" + path); err == nil {
				body, _ := io.ReadAll(res.Body)
				_ = res.Body.Close()

				return res.StatusCode, string(body)
			}

			time.Sleep(20 * time.Millisecond)
		}

		t.Fatalf("%s: no answer", path)

		return 0, ""
	}

	if code, body := get("/healthz"); code != http.StatusOK || body != "ok\n" {
		t.Errorf("healthz: %d %q", code, body)
	}

	if code, body := get("/readyz"); code != http.StatusOK || !strings.Contains(body, `"ready":true`) {
		t.Errorf("readyz: %d %q", code, body)
	}

	if code, body := get("/metrics"); code != http.StatusOK || !strings.Contains(body, "yorvogate_build_info{version=") {
		t.Errorf("metrics: %d %q", code, body)
	}

	if code, _ := get("/v1.56/containers/json"); code != http.StatusNotFound {
		t.Errorf("Docker's API on the admin listener: %d", code)
	}

	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("stopped with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it didn't stop")
	}
}

// check reads a webhook's key as a post would: one it can't read, or too short to sign with, is
// refused, naming the listener.
func TestCheckReadsAWebhooksKey(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes")
	_ = os.Mkdir(scopes, 0o700)
	key := filepath.Join(dir, "webhook.key")
	configFile := filepath.Join(dir, "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nadmin: {address: 'unix://"+dir+"/admin.sock'}\nlisteners:\n  - {name: sandbox, address: 'tcp://127.0.0.1:2376', mode: scoped, scopes: "+scopes+", approvable: {capabilities: [NET_ADMIN]}, approvals: {webhook: {url: 'https://approvals.example/', secret_file: "+key+"}}}\n"), 0o600)

	for name, c := range map[string]struct {
		key  *string
		code int
	}{
		"none":   {nil, 1},
		"short":  {new("short\n"), 1},
		"enough": {new(strings.Repeat("k", 32) + "\n"), 0},
	} {
		_ = os.Remove(key)
		if c.key != nil {
			_ = os.WriteFile(key, []byte(*c.key), 0o600)
		}

		var out, errs bytes.Buffer
		if code := run([]string{"check", "--config", configFile}, &out, &errs); code != c.code || c.code == 1 && !strings.Contains(errs.String(), "listener sandbox: approvals.webhook.secret_file") {
			t.Errorf("%s: %d %q %q", name, code, out.String(), errs.String())
		}
	}
}

// An earlier release's state file, replaced at an upgrade as its notes say, is logged as a
// warning; any other state file problem stays an error. The reason's text is the same either way.
func TestTheStateFileLogLevel(t *testing.T) {
	for name, c := range map[string]struct {
		content string
		level   string
	}{
		"an earlier release's (version 1)": {`{"version": 1, "scopes": {}}`, "WARN"},
		"a newer release's (version 3)":    {`{"version": 3, "scopes": {}}`, "ERROR"},
		"not valid":                        {`{"version": 1,`, "ERROR"},
	} {
		t.Run(name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(state, []byte(c.content), 0o600); err != nil {
				t.Fatal(err)
			}

			registry := scope.NewRegistry(nil, state)
			if err := registry.Reload(); err != nil {
				t.Fatal(err)
			}

			var out bytes.Buffer
			report(&config.Config{}, registry, map[string]string{}, slog.New(slog.NewJSONHandler(&out, nil)))

			var line struct {
				Level  string `json:"level"`
				Msg    string `json:"msg"`
				Reason string `json:"reason"`
			}
			if err := json.Unmarshal(out.Bytes(), &line); err != nil {
				t.Fatalf("%v: %q", err, out.String())
			}

			if line.Msg != "state file" || line.Level != c.level || !strings.Contains(line.Reason, "nothing it holds is kept") {
				t.Errorf("%+v, want level %s", line, c.level)
			}
		})
	}

	// Still the words an operator matches on
	state := filepath.Join(t.TempDir(), "state.json")
	_ = os.WriteFile(state, []byte(`{"version": 1, "scopes": {}}`), 0o600)
	registry := scope.NewRegistry(nil, state)
	_ = registry.Reload()
	if err := registry.StateProblem(); err == nil || !strings.Contains(err.Error(), "version 1 isn't one this build reads (2)") {
		t.Errorf("%v", err)
	}
}

// Fields of a later release that a state file keeps are named once, at INFO: not a problem.
func TestTheStateFilesKeptFieldsAreLoggedOnce(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(filepath.Join(dir, "jane.json"), []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(state, []byte(`{"version": 2, "added": 1, "scopes": {"jane": {"owner": {"label": "com.docker.compose.project", "value": "jane"}, "prefixes": ["jane-"], "ports": [80]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	registry := scope.NewRegistry([]scope.Folder{{Listener: "sites", Dir: dir}}, state)
	if err := registry.Reload(); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	reported := map[string]string{}
	report(&config.Config{}, registry, reported, slog.New(slog.NewJSONHandler(&out, nil)))
	report(&config.Config{}, registry, reported, slog.New(slog.NewJSONHandler(&out, nil)))

	var kept []string
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var line struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
			Kept  string `json:"kept"`
		}
		if err := json.Unmarshal([]byte(l), &line); err != nil {
			t.Fatalf("%v: %q", err, l)
		}

		if line.Kept != "" {
			if line.Msg != "state file" || line.Level != "INFO" {
				t.Errorf("%+v", line)
			}

			kept = append(kept, line.Kept)
		}
	}

	if want := "added, scopes.jane.ports"; len(kept) != 1 || kept[0] != want {
		t.Errorf("kept lines %q, want one: %q", kept, want)
	}
}
