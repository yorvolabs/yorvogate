package gate

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
)

const token = "a-long-random-token-0123456789abcdef"

// IDs of the fake Docker's objects
const (
	janePHP     = "aaaa000000000000000000000000000000000000000000000000000000000001"
	blogPHP     = "bbbb000000000000000000000000000000000000000000000000000000000002"
	janeBuilder = "cccc000000000000000000000000000000000000000000000000000000000003"
	janeNet     = "dddd000000000000000000000000000000000000000000000000000000000004"
	blogNet     = "eeee000000000000000000000000000000000000000000000000000000000005"
	linkNet     = "ffff000000000000000000000000000000000000000000000000000000000006"
	nestedPHP   = "9999000000000000000000000000000000000000000000000000000000000007"
	// An agent of jane's on internal networks only: its own, and the shared one with the egress proxy
	janeAgent    = "8888000000000000000000000000000000000000000000000000000000000008"
	janeInternal = "7777000000000000000000000000000000000000000000000000000000000009"
	egressNet    = "6666000000000000000000000000000000000000000000000000000000000010"
)

// Which networks are internal, by name, and each container's networks (the first its NetworkMode)
var (
	internalNetworks  = map[string]bool{"jane_internal": true, "quire-egress": true}
	containerNetworks = map[string][]string{janePHP: {"jane_default"}, blogPHP: {"blog_default"}, nestedPHP: {"jane_default"}, janeAgent: {"jane_internal", "quire-egress"}}
)

// docker is a fake Docker on a unix socket. It knows two scopes' objects (jane's and blog's, by
// Compose's project label), a shared network and jane's builder; it answers inspections of them, and
// records every other request it gets (what YorvoGate forwarded), answering 200. For an upgrade it
// hijacks the connection and echoes.
type docker struct {
	mu        sync.Mutex
	forwarded []seen
	dropped   int
	socket    string
	// jane's builder as Docker has it: rootless, as a builder must be, unless a test changes it
	builder map[string]any
	// HostConfig fields of containers made outside the gate, by ID (setHostConfig), and hostnames
	// other than Docker's (setHostname)
	hostConfigs map[string]map[string]any
	hostnames   map[string]string
	// The API version Docker has ("1.56" unless a test changes it)
	api string
	// How long it takes to answer a lookup of an object that exists (none unless a test sets it)
	slow time.Duration
	// While set, a client's container list is held until it's closed (or the request ends); each
	// held one is counted
	hold    chan struct{}
	holding atomic.Int32
	// The classic image store, which gives no image Descriptor (the containerd store unless a test
	// sets it)
	classic bool
	// A Descriptor whose digest isn't the image's ID (one a test doesn't trust)
	otherDescriptor bool
	// YorvoGate's own lookups, counted, and their paths as sent
	lookups int
	asked   []string
	// Docker's architecture as its version gives it ("amd64" unless a test changes it), and a
	// version lookup that fails
	arch      string
	noVersion bool
	// Docker's /info as YorvoGate reads it (Ubuntu's defaults unless a test changes it)
	info map[string]any
	// Containers a test adds to the usual ones
	extra []fakeObject
	// Networks and volumes a test adds to the usual ones
	extraNetworks, extraVolumes []fakeObject
	// Only what the test adds is there
	onlyExtra bool
	// What it answers a client's list with, when a test sets it
	listStatus int
	listAnswer string
	// What it answers YorvoGate's own lookup of a list with, when a test sets it
	lookupStatus int
	lookupAnswer string
	// Entries of every image list before the usual ones, as Docker would write them
	imagesBefore string
	// How many bytes an image's inspection has (as it is, when 0)
	imagePad int
	// What writes its answer to a client's list, when a test sets it
	listWriter func(io.Writer)
	// What it answers YorvoGate's lookup of an object with, by its path without the version, when a
	// test sets it
	objects map[string]string
	// What writes its answer to a client's inspection, history, info or version, when a test sets it
	answerWriter func(io.Writer)
	// The same for a client's image list
	imagesWriter func(io.Writer)
	// How many bytes those writers have written: once it stops growing, every answer is at rest
	written atomic.Int64
	// The status of its answers to a client, when a test sets it
	answerStatus int
	// How long it takes over a client's request before it answers
	late time.Duration
	// Whether it's down (restarting): no answer at all
	down bool
	// It answers an archive's upload without reading it
	noArchives bool
	// The oldest API version it serves ("1.40" unless a test changes it), and a version answer
	// without it
	apiMin   string
	noMinAPI bool
}

// allContainers are the usual containers and the test's own.
func (d *docker) allContainers() []fakeObject {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.onlyExtra {
		return slices.Clone(d.extra)
	}

	return append(append([]fakeObject{}, containers...), d.extra...)
}

func (d *docker) allNetworks() []fakeObject {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.onlyExtra {
		return slices.Clone(d.extraNetworks)
	}

	return append(append([]fakeObject{}, networks...), d.extraNetworks...)
}

func (d *docker) allVolumes() []fakeObject {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.onlyExtra {
		return slices.Clone(d.extraVolumes)
	}

	return append(append([]fakeObject{}, volumes...), d.extraVolumes...)
}

// ownList is a list of containers, networks or volumes a client asks for.
var ownList = regexp.MustCompile(`^/v[0-9.]+/(containers/json|networks|volumes)$`)

// labelled are the objects Docker's label filters match: every label given, whatever others they have.
func labelled(objects []fakeObject, filters string) []fakeObject {
	var f map[string][]string
	_ = json.Unmarshal([]byte(filters), &f)

	return slices.DeleteFunc(slices.Clone(objects), func(o fakeObject) bool {
		return slices.ContainsFunc(f["label"], func(l string) bool {
			k, v, valued := strings.Cut(l, "=")
			got, has := o.labels[k]

			return !has || valued && got != v
		})
	})
}

// listed is an object of a list as the fake Docker writes it: with a field YorvoGate doesn't know, and
// spaces and a number a decoder would rewrite.
func (o fakeObject) listed() string {
	labels, _ := json.Marshal(o.labels)

	return `{"Id": "` + o.id + `", "Name":"` + o.name + `", "Names":["/` + o.name + `"], "State":"exited", "Labels":` + string(labels) + `, "Later": {"size" : 1.50e3}}`
}

func (d *docker) writeImages(w io.Writer, list []map[string]any) {
	d.mu.Lock()
	before := d.imagesBefore
	d.mu.Unlock()

	encoded, _ := json.Marshal(list)
	_, _ = io.WriteString(w, "["+before+string(encoded[1:])+"\n")
}

// list answers a client's list as Docker does: what its label filters match.
func (d *docker) list(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	status, answer, write := d.listStatus, d.listAnswer, d.listWriter
	d.mu.Unlock()

	if write != nil {
		write(w)

		return
	}

	if status != 0 {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)

		return
	}

	objects := map[string]func() []fakeObject{"containers/json": d.allContainers, "networks": d.allNetworks, "volumes": d.allVolumes}[ownList.FindStringSubmatch(r.URL.Path)[1]]()

	var entries []string
	for _, o := range labelled(objects, r.URL.Query().Get("filters")) {
		entries = append(entries, o.listed())
	}

	list := "[" + strings.Join(entries, ",") + "]"
	if strings.HasSuffix(r.URL.Path, "/volumes") {
		list = `{"Volumes":` + list + `,"Warnings":null}`
	}

	_, _ = io.WriteString(w, list)
}

// dockerInfoAnswer is Docker's whole /info, as Docker 29.9.2 on a hardened host answers it
// (testdata/info.json: its fields as Docker writes them; its values a made-up host's).
var dockerInfoAnswer = func() string {
	b, err := os.ReadFile("testdata/info.json")
	if err != nil {
		panic(err)
	}

	return string(b)
}()

// readDefaults reads Docker's defaults for a configuration once, as serve does before its first answer.
func readDefaults(c *config.Config) *Defaults {
	d := NewDefaults(c)
	d.Read(context.Background())

	return d
}

// ubuntuInfo is what Docker 29 on Ubuntu 26.04 says of its defaults.
func ubuntuInfo() map[string]any {
	return map[string]any{
		"SecurityOptions": []string{"name=apparmor,profile=default", "name=seccomp,profile=builtin", "name=cgroupns"},
		"DefaultRuntime":  "runc",
		"LoggingDriver":   "json-file",
	}
}

func (d *docker) apiVersion() string {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.api == "" {
		return "1.56"
	}

	return d.api
}

// Docker's own masked and read-only paths, as it fills them in when a container's create leaves them
// unset (Docker 29.10.2's inspection); privileged and systempaths=unconfined leave them empty.
var (
	dockerMaskedPaths   = []string{"/proc/acpi", "/proc/asound", "/proc/interrupts", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/sched_debug", "/proc/scsi", "/proc/timer_list", "/proc/timer_stats", "/sys/devices/virtual/powercap", "/sys/firmware"}
	dockerReadonlyPaths = []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"}
)

// containerVolumes are the volumes the usual containers mount.
var containerVolumes = map[string][]string{blogPHP: {"blog_data"}}

// mountsOf are a container's mounts as Docker reports them, from what its HostConfig asks for.
func (d *docker) mountsOf(id string) []map[string]any {
	d.mu.Lock()
	h := d.hostConfigs[id]
	d.mu.Unlock()

	mounts := []map[string]any{}
	add := func(kind, source string) {
		m := map[string]any{"Type": kind, "Source": source, "Destination": "/d", "RW": true}
		if kind == "volume" {
			m["Name"], m["Source"], m["Driver"] = source, "/var/lib/docker/volumes/"+source+"/_data", "local"
		}

		mounts = append(mounts, m)
	}

	for _, v := range containerVolumes[id] {
		add("volume", v)
	}

	binds, _ := h["Binds"].([]string)
	for _, b := range binds {
		source, _, _ := strings.Cut(b, ":")
		if strings.HasPrefix(source, "/") {
			add("bind", source)
		} else {
			add("volume", source)
		}
	}

	asked, _ := h["Mounts"].([]map[string]any)
	for _, m := range asked {
		source, _ := m["Source"].(string)
		if source == "" && m["Type"] == "volume" {
			source = "jane_hostbind" // the volume Docker made with the mount's options
		}

		add(m["Type"].(string), source)
	}

	from, _ := h["VolumesFrom"].([]string)
	for _, f := range from {
		other, _, _ := strings.Cut(f, ":")
		if o := find(d.allContainers(), other); o != nil {
			mounts = append(mounts, d.mountsOf(o.id)...)
		}
	}

	return mounts
}

// on tells whether a container matches a list's network and volume filters.
func (d *docker) on(id string, filters map[string][]string) bool {
	if n := filters["network"]; len(n) > 0 && !slices.Contains(containerNetworks[id], n[0]) {
		return false
	}

	v := filters["volume"]

	return len(v) == 0 || slices.ContainsFunc(d.mountsOf(id), func(m map[string]any) bool { return m["Name"] == v[0] })
}

// dockerHostname is the hostname Docker gives a container that wasn't given one.
func dockerHostname(id string) string { return id[:min(12, len(id))] }

// setHostConfig changes a container's inspection: its HostConfig's fields, as made outside the gate.
func (d *docker) setHostConfig(id string, fields map[string]any) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.hostConfigs == nil {
		d.hostConfigs = map[string]map[string]any{}
	}

	d.hostConfigs[id] = fields
}

// setHostname gives a container a hostname of its own, as its create asked.
func (d *docker) setHostname(id, hostname string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.hostnames == nil {
		d.hostnames = map[string]string{}
	}

	d.hostnames[id] = hostname
}

// rootlessBuilder is a builder's inspection as the orchestrator creates it (measured on the droplet):
// BuildKit's rootless image, under the host's AppArmor profile for it, its state in a volume.
func rootlessBuilder() map[string]any {
	return map[string]any{
		"Id": janeBuilder, "Name": "/buildx_buildkit_jane0",
		"Config": map[string]any{"User": "1000:1000", "Labels": nil},
		"HostConfig": map[string]any{
			"SecurityOpt": []string{"seccomp=unconfined", "apparmor=yorvogate-buildkit-rootless", "systempaths=unconfined"},
			"NetworkMode": "bridge",
			"Mounts":      []map[string]any{{"Type": "volume", "Source": "buildx_buildkit_jane0_state", "Target": "/home/user/.local/share/buildkit"}},
		},
		"Mounts": []map[string]any{{"Type": "volume", "Name": "buildx_buildkit_jane0_state", "Destination": "/home/user/.local/share/buildkit"}},
	}
}

// setBuilder changes jane's builder's inspection, at a path ("HostConfig.Privileged").
func (d *docker) setBuilder(path string, value any) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.builder = set(d.builder, path, value)
}

type seen struct {
	method, path, query string
	header              http.Header
	body                string
}

type fakeObject struct {
	id, name string
	labels   map[string]string
}

var (
	jane = map[string]string{"com.docker.compose.project": "jane"}
	blog = map[string]string{"com.docker.compose.project": "blog"}

	// jane-blog-php-1 starts with jane's prefix, but it's scope jane-blog's (a site nested in jane's name).
	containers = []fakeObject{{janePHP, "jane-php-1", jane}, {blogPHP, "blog-php-1", blog}, {janeBuilder, "buildx_buildkit_jane0", nil}, {nestedPHP, "jane-blog-php-1", map[string]string{"com.docker.compose.project": "jane-blog"}}, {janeAgent, "jane-agent-1", jane}}
	networks   = []fakeObject{{janeNet, "jane_default", jane}, {blogNet, "blog_default", blog}, {linkNet, "quire-link-jane", nil}, {janeInternal, "jane_internal", jane}, {egressNet, "quire-egress", nil}}
	// jane_stolen has jane's prefix but blog's label: a name doesn't make a volume jane's.
	// jane_hostbind has jane's label but a local driver that binds the host root: owned, yet unsafe to mount.
	volumes = []fakeObject{{"jane_data", "jane_data", jane}, {"blog_data", "blog_data", blog}, {"jane_stolen", "jane_stolen", blog}, {"jane_hostbind", "jane_hostbind", jane}, {"buildx_buildkit_jane0_state", "buildx_buildkit_jane0_state", nil}}
	execs   = map[string]string{"exec-agent": janeAgent, "exec-jane": janePHP, "exec-blog": blogPHP, "exec-privileged": janePHP, "exec-unreported": janePHP, "exec-dial": janeBuilder, "exec-dial-as-docker-says": janeBuilder, "exec-shell": janeBuilder, "exec-dial-root": janeBuilder}
	// What each exec runs (the others, a shell)
	execCommands = map[string]map[string]any{
		"exec-unreported": {"entrypoint": "sh", "arguments": []string{}},
		"exec-privileged": {"entrypoint": "sh", "arguments": []string{}, "privileged": true, "user": "0"},
		"exec-dial":       {"entrypoint": "buildctl", "arguments": []string{"dial-stdio"}},
		// As Docker 29.9.2 reports it: the container's user, privileged false
		"exec-dial-as-docker-says": {"tty": false, "entrypoint": "buildctl", "arguments": []string{"dial-stdio"}, "privileged": false, "user": "1000:1000"},
		"exec-dial-root":           {"entrypoint": "buildctl", "arguments": []string{"dial-stdio"}, "user": "0"},
	}
	images = []fakeImage{
		{"sha256:" + strings.Repeat("1", 64), []string{"alpine:3.22"}, nil},
		{"sha256:" + strings.Repeat("2", 64), []string{"quire-sites/jane/php-prod:latest"}, map[string]string{"com.docker.compose.project": "jane"}},
		{"sha256:" + strings.Repeat("3", 64), []string{"quire-sites/blog/php-prod:latest"}, nil},
		{"sha256:" + strings.Repeat("4", 64), nil, nil},                                               // a build's leftover, anyone's
		{"sha256:" + strings.Repeat("5", 64), []string{"busybox:1", "quire-sites/blog/tools:1"}, nil}, // shared, also tagged by blog
		// A name jane may see, but the image's own config labels mark it the nested scope's (Docker
		// would merge them into a container jane creates from it).
		{"sha256:" + strings.Repeat("6", 64), []string{"quire-sites/jane/tool:1"}, map[string]string{"com.docker.compose.project": "jane-blog"}},
	}

	inspection   = regexp.MustCompile(`^/v[0-9.]+/(containers|networks|volumes|exec)/([^/]+)(/json)?$`)
	shortID      = regexp.MustCompile(`^(sha256:)?[0-9a-f]{1,64}$`)
	imageLookup  = regexp.MustCompile(`^/v[0-9.]+/images/(.+)/json$`)
	imageHistory = regexp.MustCompile(`^/v[0-9.]+/images/(.+)/history$`)
)

// digests are an image's RepoDigests as Docker gives them: one per repository it's tagged in.
func digests(tags []string) []string {
	out := []string{}
	for _, tag := range tags {
		name := tag[:strings.LastIndex(tag, ":")]
		out = append(out, name+"@sha256:"+strings.Repeat("d", 64))
	}

	return out
}

type fakeImage struct {
	id     string
	tags   []string
	labels map[string]string
}

func findImage(ref string) *fakeImage {
	for i := range images {
		img := &images[i]
		if _, digest, ok := strings.Cut(ref, "@"); ok && digest == img.id {
			return img
		}

		// By its ID, or a few of its digits
		if img.id == ref || shortID.MatchString(ref) && strings.HasPrefix(strings.TrimPrefix(img.id, "sha256:"), strings.TrimPrefix(ref, "sha256:")) {
			return img
		}

		for _, tag := range img.tags {
			if tag == ref || strings.TrimSuffix(tag, ":latest") == ref {
				return img
			}
		}
	}

	return nil
}

func find(objects []fakeObject, key string) *fakeObject {
	for i := range objects {
		if objects[i].id == key || objects[i].name == key {
			return &objects[i]
		}
	}

	if m := withPrefix(objects, key); len(m) == 1 {
		return m[0]
	}

	return nil
}

// withPrefix are the objects whose ID starts with key: Docker takes a prefix one object has.
func withPrefix(objects []fakeObject, key string) []*fakeObject {
	var found []*fakeObject

	for i := range objects {
		if hexDigits.MatchString(key) && strings.HasPrefix(objects[i].id, key) {
			found = append(found, &objects[i])
		}
	}

	return found
}

var hexDigits = regexp.MustCompile(`^[0-9a-f]+$`)

func startDocker(t testing.TB) *docker {
	t.Helper()
	d := &docker{socket: filepath.Join(t.TempDir(), "docker.sock"), builder: rootlessBuilder()}

	listener, err := net.Listen("unix", d.socket)
	if err != nil {
		t.Fatal(err)
	}

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Down (restarting): every connection closed without an answer
		d.mu.Lock()
		down := d.down
		d.mu.Unlock()

		if down {
			if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
				_ = conn.Close()
			}

			return
		}

		if d.noArchives && r.Method == http.MethodPut {
			if conn, buffered, err := http.NewResponseController(w).Hijack(); err == nil {
				_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
				_, _ = io.Copy(io.Discard, buffered)
				_ = conn.Close()
			}

			return
		}

		if r.Header.Get("User-Agent") == "yorvogate" {
			d.inspect(w, r)

			return
		}

		body, _ := io.ReadAll(r.Body)
		d.mu.Lock()
		d.forwarded = append(d.forwarded, seen{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), string(body)})
		if len(d.forwarded) > 1000 {
			d.forwarded = d.forwarded[len(d.forwarded)-100:]
			d.dropped += 900
		}
		hold := d.hold
		d.mu.Unlock()

		if hold != nil && strings.HasSuffix(r.URL.Path, "/containers/json") {
			d.holding.Add(1)
			select {
			case <-hold:
			case <-r.Context().Done():
			}
			d.holding.Add(-1)
		}

		if r.Header.Get("Upgrade") != "" {
			// Docker switches to its own protocol, whatever was asked for
			to := "tcp"
			if strings.HasSuffix(r.URL.Path, "/attach/ws") {
				to = "websocket"
			}

			conn, buffered, _ := w.(http.Hijacker).Hijack()
			_, _ = buffered.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: " + to + "\r\n\r\n")
			_ = buffered.Flush()
			_, _ = io.Copy(conn, buffered)
			_ = conn.Close()

			return
		}

		time.Sleep(d.late)
		w.Header().Set("Content-Type", "application/json")
		// Docker sends its API version with every answer
		w.Header().Set("Api-Version", d.apiVersion())

		// Logs that follow: an answer that goes on until the request ends
		if r.URL.Query().Get("follow") == "1" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("log line\n"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()

			return
		}

		d.mu.Lock()
		writeAnswer, answerStatus := d.answerWriter, d.answerStatus
		d.mu.Unlock()

		if answerStatus != 0 {
			w.WriteHeader(answerStatus)
		}

		// Answers a rule changes: the image list, and the shared network with every scope on it
		switch {
		case writeAnswer != nil:
			writeAnswer(w)
		case strings.HasSuffix(r.URL.Path, "/version"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Version": "30.0.0", "ApiVersion": d.apiVersion(), "MinAPIVersion": "1.40", "Os": "linux", "Arch": "amd64",
				"KernelVersion": "7.1.0-14-generic", "GitCommit": "0367cbe", "GoVersion": "go1.27.3", "BuildTime": "2026-10-30T10:00:00Z",
				"Platform": map[string]any{"Name": "Docker Engine - Community"},
				"Components": []map[string]any{
					{"Name": "Engine", "Version": "30.0.0", "Details": map[string]any{"ApiVersion": d.apiVersion(), "MinAPIVersion": "1.40", "Os": "linux", "Arch": "amd64", "KernelVersion": "7.1.0-14-generic", "GitCommit": "0367cbe", "Experimental": "false"}},
					{"Name": "containerd", "Version": "v2.4.2", "Details": map[string]any{"GitCommit": "abc"}},
					{"Name": "runc", "Version": "1.5.2", "Details": map[string]any{"GitCommit": "v1.5.2-0-g29dd3dc2"}},
					{"Name": "docker-init", "Version": "0.19.0", "Details": map[string]any{"GitCommit": "de40ad0"}},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/info"):
			_, _ = w.Write([]byte(dockerInfoAnswer))
		case r.Method == http.MethodGet && ownList.MatchString(r.URL.Path):
			d.list(w, r)
		case r.URL.Path == "/v1.56/images/json":
			d.mu.Lock()
			write := d.imagesWriter
			d.mu.Unlock()

			if write != nil {
				write(w)

				return
			}

			list := []map[string]any{}
			for _, img := range images {
				list = append(list, map[string]any{"Id": img.id, "RepoTags": img.tags, "RepoDigests": digests(img.tags)})
			}

			d.writeImages(w, list)
		case imageLookup.FindStringSubmatch(r.URL.Path) != nil:
			// An inspection forwarded (not YorvoGate's own lookup): Docker's whole answer
			img := findImage(imageLookup.FindStringSubmatch(r.URL.Path)[1])
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": img.id, "RepoTags": img.tags, "RepoDigests": digests(img.tags), "Config": map[string]any{"Env": []string{"PATH=/bin"}}})
		case imageHistory.FindStringSubmatch(r.URL.Path) != nil:
			// The image's own layer, then its base image's (alpine's)
			img := findImage(imageHistory.FindStringSubmatch(r.URL.Path)[1])
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"Id": img.id, "Tags": img.tags, "CreatedBy": "COPY . /app"},
				{"Id": images[0].id, "Tags": images[0].tags, "CreatedBy": "ADD rootfs"},
				{"Id": "<missing>", "Tags": nil, "CreatedBy": "CMD"},
			})
		case r.URL.Path == "/v1.56/networks/"+linkNet:
			_ = json.NewEncoder(w).Encode(map[string]any{"Name": "quire-link-jane", "Id": linkNet, "Containers": map[string]any{
				janePHP:   map[string]any{"Name": "jane-php-1", "IPv4Address": "10.213.0.4/27"},
				blogPHP:   map[string]any{"Name": "blog-php-1", "IPv4Address": "10.213.0.5/27"},
				nestedPHP: map[string]any{"Name": "jane-blog-php-1", "IPv4Address": "10.213.0.6/27"},
			}})
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	})}

	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	return d
}

// inspect answers YorvoGate's lookups, as Docker's inspect endpoints do.
func (d *docker) inspect(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.lookups++
	d.asked = append(d.asked, r.URL.EscapedPath())
	classic, otherDescriptor, arch, noVersion, info := d.classic, d.otherDescriptor, d.arch, d.noVersion, d.info
	d.mu.Unlock()

	// YorvoGate's own _ping (readiness)
	if r.URL.Path == "/_ping" {
		_, _ = w.Write([]byte("OK"))

		return
	}

	d.mu.Lock()
	lookupStatus, lookupAnswer := d.lookupStatus, d.lookupAnswer
	d.mu.Unlock()

	if lookupStatus != 0 && ownList.MatchString(r.URL.Path) {
		w.WriteHeader(lookupStatus)
		_, _ = io.WriteString(w, lookupAnswer)

		return
	}

	// A list of containers, by their label (YorvoGate's own, of a scope's running containers)
	if strings.HasSuffix(r.URL.Path, "/containers/json") {
		var filters map[string][]string
		_ = json.Unmarshal([]byte(r.URL.Query().Get("filters")), &filters)

		list := []map[string]any{}

		// Every one, with its labels (the taken names a scope status lists)
		if r.URL.Query().Get("all") == "1" && len(filters) == 0 {
			for _, c := range d.allContainers() {
				list = append(list, map[string]any{"Id": c.id, "Names": []string{"/" + c.name}, "Labels": c.labels})
			}

			_ = json.NewEncoder(w).Encode(list)

			return
		}

		for _, c := range labelled(d.allContainers(), r.URL.Query().Get("filters")) {
			if !d.on(c.id, filters) {
				continue
			}

			state := "running"
			if c.id == janeAgent {
				state = "exited"
			}

			list = append(list, map[string]any{"Id": c.id, "Names": []string{"/" + c.name}, "State": state, "Labels": c.labels})
		}

		_ = json.NewEncoder(w).Encode(list)

		return
	}

	// Every network and volume, with their labels (the taken names a scope status lists)
	if strings.HasSuffix(r.URL.Path, "/networks") {
		list := []map[string]any{}
		for _, n := range labelled(d.allNetworks(), r.URL.Query().Get("filters")) {
			list = append(list, map[string]any{"Id": n.id, "Name": n.name, "Labels": n.labels})
		}

		_ = json.NewEncoder(w).Encode(list)

		return
	}

	if strings.HasSuffix(r.URL.Path, "/volumes") {
		list := []map[string]any{}
		for _, v := range labelled(d.allVolumes(), r.URL.Query().Get("filters")) {
			list = append(list, map[string]any{"Name": v.name, "Labels": v.labels})
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"Volumes": list})

		return
	}

	// The image list, as YorvoGate counts what a scope sees
	if strings.HasSuffix(r.URL.Path, "/images/json") {
		list := []map[string]any{}
		for _, img := range images {
			list = append(list, map[string]any{"Id": img.id, "RepoTags": img.tags})
		}

		d.writeImages(w, list)

		return
	}

	if strings.HasSuffix(r.URL.Path, "/info") {
		if info == nil {
			info = ubuntuInfo()
		}

		_ = json.NewEncoder(w).Encode(info)

		return
	}

	if strings.HasSuffix(r.URL.Path, "/version") {
		if noVersion {
			http.Error(w, `{"message":"busy"}`, http.StatusInternalServerError)

			return
		}

		if arch == "" {
			arch = "amd64"
		}

		d.mu.Lock()
		apiMin, noMin := d.apiMin, d.noMinAPI
		d.mu.Unlock()

		if apiMin == "" {
			apiMin = "1.40"
		}

		answer := map[string]any{"Os": "linux", "Arch": arch, "ApiVersion": d.apiVersion(), "MinAPIVersion": apiMin}
		if noMin {
			delete(answer, "MinAPIVersion")
		}

		_ = json.NewEncoder(w).Encode(answer)

		return
	}

	if m := imageLookup.FindStringSubmatch(r.URL.Path); m != nil {
		img := findImage(m[1])
		if img == nil {
			http.Error(w, `{"message":"No such image"}`, http.StatusNotFound)

			return
		}

		answer := map[string]any{"Id": img.id, "RepoTags": img.tags, "Config": map[string]any{"Labels": img.labels}}
		if !classic {
			digest := img.id
			if otherDescriptor {
				digest = "sha256:" + strings.Repeat("f", 64)
			}

			answer["Descriptor"] = map[string]any{"mediaType": "application/vnd.oci.image.index.v1+json", "digest": digest, "size": 1609}
		}

		d.mu.Lock()
		size := d.imagePad
		d.mu.Unlock()

		if size > 0 {
			answer["Pad"] = ""
			bare, _ := json.Marshal(answer)
			answer["Pad"] = strings.Repeat("p", size-len(bare))
		}

		_ = json.NewEncoder(w).Encode(answer)

		return
	}

	d.mu.Lock()
	object, ok := d.objects[strings.TrimPrefix(r.URL.Path, "/v1.56")]
	d.mu.Unlock()

	if ok {
		_, _ = io.WriteString(w, object)

		return
	}

	m := inspection.FindStringSubmatch(r.URL.Path)
	if m == nil {
		http.Error(w, `{"message":"unexpected lookup"}`, http.StatusInternalServerError)

		return
	}

	var answer any

	switch m[1] {
	case "containers":
		if o := find(d.allContainers(), m[2]); o != nil {
			// What Docker 29.10 fills in for a container made with none of them set (measured)
			host := map[string]any{"MaskedPaths": dockerMaskedPaths, "ReadonlyPaths": dockerReadonlyPaths, "Runtime": "runc", "CgroupnsMode": "private", "IpcMode": "private"}
			settings := map[string]any{}
			for i, n := range containerNetworks[o.id] {
				if i == 0 {
					host["NetworkMode"] = n
				}

				if net := find(networks, n); net != nil {
					settings[n] = map[string]any{"NetworkID": net.id}
				}
			}

			// jane's php container has the memory limit compose() gives
			if o.id == janePHP {
				host["Memory"] = 512 << 20
			}

			hostname := dockerHostname(o.id)

			d.mu.Lock()
			for k, v := range d.hostConfigs[o.id] {
				host[k] = v
			}

			if h, ok := d.hostnames[o.id]; ok {
				hostname = h
			}
			d.mu.Unlock()

			answer = map[string]any{"Id": o.id, "Name": "/" + o.name, "Config": map[string]any{"Labels": o.labels, "Hostname": hostname}, "HostConfig": host, "Mounts": d.mountsOf(o.id), "NetworkSettings": map[string]any{"Networks": settings}}
			if o.id == janeBuilder {
				d.mu.Lock()
				answer = d.builder
				d.mu.Unlock()
			}
		}
	case "networks":
		if o := find(networks, m[2]); o != nil {
			answer = map[string]any{"Id": o.id, "Name": o.name, "Labels": o.labels, "Internal": internalNetworks[o.name]}
		}
	case "volumes":
		if o := find(volumes, m[2]); o != nil {
			vol := map[string]any{"Name": o.name, "Labels": o.labels, "Driver": "local"}
			if c, ok := volumeDrivers[o.name]; ok {
				vol["Driver"], vol["Options"] = c.driver, c.options
			}
			answer = vol
		}
	case "exec":
		if c, ok := execs[m[2]]; ok {
			process := execCommands[m[2]]
			if process == nil {
				process = map[string]any{"tty": false, "entrypoint": "sh", "arguments": []string{"-c", "id"}, "privileged": false}
			}

			answer = map[string]any{"ID": m[2], "ContainerID": c, "ProcessConfig": process}
		}
	}

	if answer == nil {
		if of := map[string][]fakeObject{"containers": d.allContainers(), "networks": networks}[m[1]]; len(withPrefix(of, m[2])) > 1 {
			http.Error(w, `{"message":"multiple IDs found with provided prefix"}`, http.StatusBadRequest)

			return
		}

		http.Error(w, `{"message":"no such object"}`, http.StatusNotFound)

		return
	}

	d.mu.Lock()
	slow := d.slow
	d.mu.Unlock()
	time.Sleep(slow)

	_ = json.NewEncoder(w).Encode(answer)
}

func (d *docker) last() seen {
	d.mu.Lock()
	defer d.mu.Unlock()

	if len(d.forwarded) == 0 {
		return seen{}
	}

	return d.forwarded[len(d.forwarded)-1]
}

// askedFor tells whether YorvoGate looked up a path (escaped, as sent).
func (d *docker) askedFor(path string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	return slices.Contains(d.asked, path)
}

func (d *docker) lookupCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.lookups
}

func (d *docker) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.dropped + len(d.forwarded)
}

const scopeFile = `{
	"version": 1,
	"token_sha256": "%s",
	"owner": {"label": "com.docker.compose.project", "value": "jane"},
	"prefixes": ["jane-", "jane_"],
	"images": ["quire-sites/jane/"],
	"networks": {"quire-link-jane": {"aliases": ["jane.example.quire.internal"], "addresses": ["10.213.0.4"]}, "quire-egress": {}},
	"builders": ["buildx_buildkit_jane0"],
	"subnets": ["10.213.0.32/27", "10.213.0.64/27"]
}`

// gate serves one listener in front of the fake Docker.
func gate(t testing.TB, d *docker, listener string) *httptest.Server {
	t.Helper()
	log, _ := checkedLog(t)

	return gateLogging(t, d, listener, log)
}

// gateLogging is gate, logging to log.
func gateLogging(t testing.TB, d *docker, listener string, log *slog.Logger) *httptest.Server {
	t.Helper()
	server, _ := gateAndDefaults(t, d, listener, log)

	return server
}

// gateAndDefaults is gateLogging, with Docker's defaults as the gate read them before serving.
func gateAndDefaults(t testing.TB, d *docker, listener string, log *slog.Logger) (*httptest.Server, *Defaults) {
	t.Helper()
	scopes := t.TempDir()
	sum := sha256.Sum256([]byte(token))

	if err := os.WriteFile(filepath.Join(scopes, "jane.json"), []byte(strings.Replace(scopeFile, "%s", hex.EncodeToString(sum[:]), 1)), 0o600); err != nil {
		t.Fatal(err)
	}

	// A site nested in jane's names, as hosting has them: its names and images are its own, not jane's.
	nested := `{"version": 1, "token_sha256": "` + strings.Repeat("0", 64) + `", "owner": {"label": "com.docker.compose.project", "value": "jane-blog"}, "prefixes": ["jane-blog-", "jane-blog_"], "images": ["quire-sites/jane/blog/"]}`
	if err := os.WriteFile(filepath.Join(scopes, "jane-blog.json"), []byte(nested), 0o600); err != nil {
		t.Fatal(err)
	}

	// Another scope, which no request of the suite names: nothing of it may be in any answer
	// (refusals_test.go's TestMain checks every refusal for zulu).
	if err := os.WriteFile(filepath.Join(scopes, "zulu.json"), []byte(zuluScope), 0o600); err != nil {
		t.Fatal(err)
	}

	// Scopes whose owner labels have other keys than the others', so an object can carry two or three
	// (ownership_sites_test.go, lists_test.go).
	for name, file := range map[string]string{"ci.json": ciScope, "team.json": teamScope} {
		if err := os.WriteFile(filepath.Join(scopes, name), []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	c, err := config.Parse([]byte(`
version: 1
upstream: unix://` + d.socket + `
body_limit: ` + strconv.Itoa(fixtureBodyLimit) + `
load_limit: 1048576
spool: {dir: ` + t.TempDir() + `}
listeners:
  - name: server
    address: tcp://127.0.0.1:2375
    mode: trusted
    allow: {system: read, containers: write, exec: write}
  - name: sites
    address: tcp://127.0.0.1:2376
    mode: scoped
    scopes: ` + scopes + `
    builder_apparmor_profiles: [yorvogate-buildkit-rootless]
    containers:
      capabilities: [NET_BIND_SERVICE, CHOWN]
      drop_all_capabilities: true
      no_new_privileges: true
      ulimits: [nofile]
      max_memory: 1073741824
      max_pids: 512
      protected_images: [quire-sites/]
  - name: loose
    address: tcp://127.0.0.1:2377
    mode: scoped
    scopes: ` + scopes + `
  - name: any-builder
    address: tcp://127.0.0.1:2378
    mode: scoped
    scopes: ` + scopes + `
    allow_privileged_builders: true
  - name: registries
    address: tcp://127.0.0.1:2379
    mode: scoped
    scopes: ` + scopes + `
    pulls:
      registries: [index.docker.io, GHCR.io, "registry.local:5000", "10.0.0.5:5000", "[::1]:5000", localhost]
      platforms: [linux/arm64, linux/arm/v7]
  - name: images
    address: tcp://127.0.0.1:2380
    mode: trusted
    allow: {images: write}
  - name: logs
    address: tcp://127.0.0.1:2385
    mode: scoped
    scopes: ` + scopes + `
    containers:
      capabilities: [NET_BIND_SERVICE, CHOWN]
      ulimits: [nofile]
      log_drivers: [syslog]
      log_options: {syslog-address: ["udp://10.0.0.9:514"], syslog-facility: [daemon, local0]}
      max_log_buffer: 2097152
      runtimes: [runsc]
  - name: egress
    address: tcp://127.0.0.1:2384
    mode: scoped
    scopes: ` + scopes + `
    builder_apparmor_profiles: [yorvogate-buildkit-rootless]
    containers: {capabilities: [NET_BIND_SERVICE, CHOWN], ulimits: [nofile], egress: none}
`))
	if err != nil {
		t.Fatal(err)
	}

	registry := Registry(c)
	if err := registry.Reload(); err != nil {
		t.Fatal(err)
	}

	defaults := readDefaults(c)

	for _, l := range c.Listeners {
		if l.Name == listener {
			server := httptest.NewServer(New(c, l, NewUpstream(c, log), registry, defaults, NewSpool(c), log))
			closeWithin(t, server)

			return server, defaults
		}
	}

	t.Fatalf("no listener %s", listener)

	return nil, nil
}

// zuluScope is a scope of the fixture's that no request names, its every value marked "zulu".
const zuluScope = `{
	"version": 1,
	"token_sha256": "` + "5151515151515151515151515151515151515151515151515151515151515151" + `",
	"owner": {"label": "com.docker.compose.project", "value": "zulu-owner-7f3a"},
	"prefixes": ["zulu-"],
	"images": ["quire-sites/zulu-img/"],
	"networks": {"zulu-secret-link": {"aliases": ["zulu.secret.internal"]}},
	"subnets": ["10.99.7.0/24"]
}`

// fixtureBodyLimit is the fixture's body_limit (a test may raise it for its own gate).
var fixtureBodyLimit = 4096

var asJane = map[string]string{"X-YorvoGate-Scope": "jane", "X-YorvoGate-Token": token}

// closeWithin closes a gate's test server when the test ends, waiting 10 s at most for its handlers: one
// that never ends fails the test, rather than hanging the run.
func closeWithin(t testing.TB, server *httptest.Server) {
	t.Helper()

	t.Cleanup(func() {
		closed := make(chan struct{})

		go func() {
			server.Close()
			close(closed)
		}()

		select {
		case <-closed:
		case <-time.After(10 * time.Second):
			t.Error("a request was still being handled 10 s after the test")
		}
	})
}

// send asks the server, and gives the answer's status and body. Within a minute: no test's request
// takes that long, and one that does fails rather than hanging the run.
func send(t testing.TB, server *httptest.Server, method, path, body string, header map[string]string) (int, string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, method, server.URL+path, strings.NewReader(body))
	for k, v := range header {
		req.Header.Set(k, v)
	}

	res, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	// An upgrade's body is the connection: no test that asks with send wants one, and reading it waits
	// for as long as the other end keeps it open
	if res.StatusCode == http.StatusSwitchingProtocols {
		return res.StatusCode, ""
	}

	answer, _ := io.ReadAll(res.Body)

	return res.StatusCode, string(answer)
}

func message(t *testing.T, answer string) string {
	t.Helper()
	var m struct{ Message string }
	if err := json.Unmarshal([]byte(answer), &m); err != nil {
		t.Fatalf("not Docker's error format: %q", answer)
	}

	return m.Message
}

func TestATrustedListenerForwardsWhatItAllows(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "server")

	status, _ := send(t, server, "POST", "/v1.56/containers/create?name=x", `{"Image":"alpine","HostConfig":{"Privileged":true}}`, map[string]string{"X-YorvoGate-Token": "secret"})
	if status != 200 {
		t.Fatalf("allowed: %d", status)
	}

	got := d.last()
	if got.method != "POST" || got.path != "/v1.56/containers/create" || got.body != `{"Image":"alpine","HostConfig":{"Privileged":true}}` {
		t.Errorf("forwarded %+v", got)
	}

	if got.header.Get("X-Yorvogate-Token") != "" {
		t.Error("YorvoGate's headers reached Docker")
	}

	for _, c := range [][3]string{
		{"GET", "/v1.56/images/json", "image.list isn't allowed on this listener"},
		{"POST", "/v1.56/auth", "system.auth isn't allowed on this listener"},
		{"GET", "/v1.56/containers/x/some-new-endpoint", "not an endpoint YorvoGate knows"},
	} {
		status, answer := send(t, server, c[0], c[1], "", nil)
		if status != http.StatusForbidden || !strings.Contains(message(t, answer), c[2]) {
			t.Errorf("%s %s: %d %s", c[0], c[1], status, answer)
		}
	}

	if d.count() != 1 {
		t.Errorf("%d requests reached Docker, want 1", d.count())
	}
}

func TestMalformedRequestsNeverReachDocker(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "server")

	for _, path := range []string{"/containers/json", "/v1.58/containers/json", "/v1.56/containers/../json", "/v1.56/containers%2Fjson"} {
		if status, answer := send(t, server, "GET", path, "", nil); status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", path, status, answer)
		}
	}

	if d.count() != 0 {
		t.Errorf("%d requests reached Docker", d.count())
	}
}

func TestAScopedListenerNeedsTheScopesToken(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	for name, header := range map[string]map[string]string{
		"nothing":       nil,
		"no token":      {"X-YorvoGate-Scope": "jane"},
		"a wrong token": {"X-YorvoGate-Scope": "jane", "X-YorvoGate-Token": "guess"},
		"another scope": {"X-YorvoGate-Scope": "blog", "X-YorvoGate-Token": token},
		"a path":        {"X-YorvoGate-Scope": "../jane", "X-YorvoGate-Token": token},
	} {
		if status, answer := send(t, server, "GET", "/_ping", "", header); status != http.StatusUnauthorized || !strings.Contains(message(t, answer), "no such scope") {
			t.Errorf("%s: %d %s", name, status, answer)
		}
	}

	if status, _ := send(t, server, "GET", "/v1.56/version", "", asJane); status != 200 {
		t.Fatalf("its own scope: %d", status)
	}

	if h := d.last().header; h.Get("X-Yorvogate-Token") != "" || h.Get("X-Yorvogate-Scope") != "" {
		t.Error("the scope's token reached Docker")
	}

	if d.count() != 1 {
		t.Errorf("%d requests reached Docker, want 1", d.count())
	}
}

// What no rule allows a scope is refused, and bodies come only where an endpoint takes one.
func TestAScopeIsRefusedWhatNoRuleAllows(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	for _, c := range [][2]string{
		{"POST", "/v1.56/images/x/push"},
		{"POST", "/v1.56/images/prune"},
		{"PUT", "/v1.56/volumes/jane_data"},
		{"POST", "/v1.56/build"},
		{"GET", "/v1.56/events"},
		{"POST", "/v1.56/auth"},
		{"POST", "/v1.56/commit?container=jane-php-1"},
		{"GET", "/v1.56/swarm"},
		{"POST", "/v1.56/session"},
	} {
		if status, answer := send(t, server, c[0], c[1], "", asJane); status != http.StatusForbidden || !strings.Contains(message(t, answer), "isn't allowed for scope jane") {
			t.Errorf("%s %s: %d %s", c[0], c[1], status, answer)
		}
	}

	if status, _ := send(t, server, "GET", "/v1.56/version", "smuggled", asJane); status != http.StatusBadRequest {
		t.Errorf("a body where there's none: %d", status)
	}

	if status, answer := send(t, server, "POST", "/v1.56/containers/create?name=jane-x", strings.Repeat("x", 5000), asJane); status != http.StatusRequestEntityTooLarge {
		t.Errorf("a body above the limit: %d %s", status, answer)
	}

	if d.count() != 0 {
		t.Errorf("%d requests reached Docker", d.count())
	}
}

// Attach and exec are streams both ways, through an HTTP upgrade only.
func TestStreamsAreUpgrades(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "server")

	if status, answer := send(t, server, "POST", "/v1.56/containers/abc/attach?stream=1", "", nil); status != http.StatusBadRequest || !strings.Contains(message(t, answer), "only as an HTTP upgrade") {
		t.Errorf("without an upgrade: %d %s", status, answer)
	}

	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte("POST /v1.56/exec/abc/start HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 16\r\n\r\n{\"Detach\":false}"))
	reader := bufio.NewReader(conn)

	res, err := http.ReadResponse(reader, nil)
	if err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", res, err)
	}

	_, _ = conn.Write([]byte("hello"))
	echo := make([]byte, 5)

	if _, err := io.ReadFull(reader, echo); err != nil || string(echo) != "hello" {
		t.Fatalf("the stream: %q %v", echo, err)
	}
}

func TestDockerNotAnsweringIsSaid(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "server")
	_ = os.Remove(d.socket)

	if status, answer := send(t, server, "GET", "/v1.56/version", "", nil); status != http.StatusBadGateway || !strings.Contains(message(t, answer), "Docker didn't answer") {
		t.Errorf("%d %s", status, answer)
	}
}

// What creates an object is at most maxCreateBody, whatever body_limit says, and within a smaller one;
// nothing else is held to it.
func TestACreatesBodyIsBoundedWhateverTheLimit(t *testing.T) {
	limit := fixtureBodyLimit

	t.Cleanup(func() { fixtureBodyLimit = limit })

	padded := func(body string, size int) string { return body + strings.Repeat(" ", size-len(body)) }

	creates := map[string]string{
		"/v1.56/containers/create?name=jane-php-1": encode(compose()),
		"/v1.56/networks/create":                   `{"Name":"jane_new","IPAM":{"Config":[{"Subnet":"10.213.0.32/27"}]},"Labels":{"com.docker.compose.project":"jane"}}`,
		"/v1.56/volumes/create":                    `{"Name":"jane_new","Labels":{"com.docker.compose.project":"jane"}}`,
	}

	for _, c := range []struct{ limit, most int }{{8 << 20, maxCreateBody}, {1 << 20, 1 << 20}} {
		fixtureBodyLimit = c.limit
		d := startDocker(t)
		server := gate(t, d, "sites")

		for path, body := range creates {
			if status, answer := send(t, server, "POST", path, padded(body, c.most), asJane); status != http.StatusOK {
				t.Errorf("body_limit %d, %s of %d bytes: %d %.300s", c.limit, path, c.most, status, answer)
			}

			before := d.count()
			status, answer := send(t, server, "POST", path, padded(body, c.most+1), asJane)

			if status != http.StatusRequestEntityTooLarge || !strings.Contains(answer, "yorvogate: the request's body is larger than "+strconv.Itoa(c.most)+" bytes") || d.count() != before {
				t.Errorf("body_limit %d, %s of one byte more: %d %.300s", c.limit, path, status, answer)
			}
		}

		// An exec's isn't in any list
		if status, answer := send(t, server, "POST", "/v1.56/containers/jane-php-1/exec", padded(`{"Cmd":["true"]}`, c.limit), asJane); status != http.StatusOK {
			t.Errorf("body_limit %d, an exec of as many bytes: %d %.300s", c.limit, status, answer)
		}
	}
}
