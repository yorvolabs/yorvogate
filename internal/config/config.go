// Package config reads YorvoGate's configuration: strict YAML, where an unknown key, a second
// document or an invalid value is an error, never ignored.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/yorvolabs/yorvogate/internal/route"
	"go.yaml.in/yaml/v3"
)

// Highest is the newest Docker API version this build understands (github.com/moby/moby/api's).
var Highest = route.Version{Major: 1, Minor: 57}

// Lowest is the oldest it accepts: what Docker Engine 29 still serves.
var Lowest = route.Version{Major: 1, Minor: 44}

const (
	// Trusted listeners allow endpoint groups by path, as docker-socket-proxy does.
	Trusted = "trusted"
	// Scoped listeners act for one scope per request, and read every body.
	Scoped = "scoped"

	// DefaultBodyLimit is the largest body read whole (a container's configuration is a few KiB).
	DefaultBodyLimit = 1 << 20

	// DefaultLoadLimit is the largest image archive a scope loads.
	DefaultLoadLimit = 8 << 30
)

// FormatVersion is the configuration's and the scope files' format: what `version` says.
const FormatVersion = 1

// Config is the whole configuration.
type Config struct {
	// Version is the format: 1. A configuration without it is refused.
	Version *int `yaml:"version"`
	// Upstream is Docker's socket: "unix:///var/run/docker.sock".
	Upstream string `yaml:"upstream"`
	// API is the range of Docker API versions accepted.
	API APIRange `yaml:"api"`
	// BodyLimit is the largest request body read whole, in bytes.
	BodyLimit int64 `yaml:"body_limit"`
	// LoadLimit is the largest image archive a scope loads, in bytes: it's kept on disk while its
	// names are checked.
	LoadLimit int64 `yaml:"load_limit"`
	// Listeners are where clients connect.
	Listeners []Listener `yaml:"listeners"`
	// StateFile is where YorvoGate keeps each scope's last valid claims, so a scope file that isn't
	// valid when the gate starts still keeps its names from the other scopes. YorvoGate's own file,
	// outside every scopes folder; optional (without it, claims are held only while the process runs).
	StateFile string `yaml:"state_file"`
	// Spool is where image archives a scope loads are kept while they're checked, and how much.
	Spool Spool `yaml:"spool"`
	// Admin is the admin listener (metrics, health, readiness), when there's one.
	Admin *Admin `yaml:"admin"`
	// Daemon is what YorvoGate accepts of Docker's own defaults.
	Daemon Daemon `yaml:"daemon"`
	// ShutdownGrace is how long a stopping YorvoGate waits for requests and streams to end before it
	// closes them ("8s"; from 0s to 10m; by default 8s, under Docker's 10-second stop timeout).
	ShutdownGrace string `yaml:"shutdown_grace"`
	// Limits is what every scoped listener's connections may hold together.
	Limits Limits `yaml:"limits"`

	lowest, highest route.Version
	// What it uses that is deprecated (Deprecations)
	deprecations []string
	grace        time.Duration
}

// DefaultShutdownGrace is how long a stop waits by default: under the 10 seconds Docker (and Compose)
// give a container before they kill it, so the streams it closes are logged.
const DefaultShutdownGrace = 8 * time.Second

// Grace is how long a stop waits for requests and streams to end.
func (c *Config) Grace() time.Duration {
	return c.grace
}

// Daemon is what YorvoGate accepts of Docker's own defaults, which it reads while it serves.
type Daemon struct {
	// WithoutLSM accepts a Docker with neither AppArmor nor SELinux (Docker Desktop, rootless Docker,
	// a host without either); without it, scoped listeners refuse every request on such a Docker.
	WithoutLSM bool `yaml:"without_lsm"`
}

// Admin is the admin listener: an operator's monitoring (/metrics, /healthz, /readyz), never Docker's
// API. On a unix socket, or a loopback TCP address only.
type Admin struct {
	Address     string `yaml:"address"`
	SocketGroup string `yaml:"socket_group"`
	// ScopeLabels adds a scope label to the refusal counter (one series per scope and code)
	ScopeLabels bool `yaml:"scope_labels"`
	// ApproverUIDs are the users who may list, see and answer asks on the admin socket; root alone when
	// it's not set. Whoever else may connect to it has its monitoring only.
	ApproverUIDs []uint32 `yaml:"approver_uids"`
}

// Approves tells whether a user of the admin socket may see and answer asks.
func (a *Admin) Approves(uid uint32) bool {
	if a == nil {
		return false
	}

	if len(a.ApproverUIDs) == 0 {
		return uid == 0
	}

	return slices.Contains(a.ApproverUIDs, uid)
}

// AdminListener is the admin listener as a listener, for the address checks every listener has.
func (a *Admin) AdminListener() Listener {
	return Listener{Name: "admin", Address: a.Address, SocketGroup: a.SocketGroup, Mode: Trusted}
}

// Spool bounds what image loads hold at once, across every scope: the folder their archives are
// kept in, the bytes all of them may keep there together, how many run at once, and how far an
// archive may decompress while it's checked.
type Spool struct {
	// Dir is the folder, on disk. By default spool/ beside the state file, or /var/lib/yorvogate/spool.
	Dir string `yaml:"dir"`
	// Limit is the bytes every load in flight may keep together (by default load_limit).
	Limit int64 `yaml:"limit"`
	// Loads is how many loads run at once, every scope's together (by default half the CPUs, at
	// least one); each scope has one at a time.
	Loads int `yaml:"loads"`
	// Ratio bounds what an archive decompresses to: at most Ratio times its own size (at least
	// 64 MiB). 0 turns it off; by default 16.
	Ratio *int `yaml:"ratio"`
	// Unpacked bounds what any archive decompresses to, whatever its size (by default 4 × load_limit, at least 64 MiB).
	Unpacked int64 `yaml:"unpacked"`
}

// DefaultSpoolDir is the spool's folder when there's no state file (a variable, for tests).
var DefaultSpoolDir = "/var/lib/yorvogate/spool"

const (
	// DefaultSpoolRatio is how many times its size an archive may decompress to.
	DefaultSpoolRatio = 16
	// MinUnpacked is what any archive may decompress to, whatever the ratio.
	MinUnpacked = 64 << 20
)

// APIRange is a range of Docker API versions.
type APIRange struct {
	Min string `yaml:"min"`
	Max string `yaml:"max"`
}

// Listener is an address clients connect to, and how it treats them.
type Listener struct {
	Name    string `yaml:"name"`
	Address string `yaml:"address"` // "tcp://10.0.0.2:2375" or "unix:///run/yorvogate/sites.sock"
	Mode    string `yaml:"mode"`    // trusted or scoped
	// ScopeSockets (scoped, instead of an address): the folder where each scope gets its own socket,
	// "<scope>.sock". A request on it is that scope's, with no token.
	ScopeSockets string `yaml:"scope_sockets"`
	// SocketGroup is the group (a name or a number) that may connect to the listener's unix sockets;
	// the process's own when empty.
	SocketGroup string `yaml:"socket_group"`
	// Allow (trusted): endpoint group => "read" or "write".
	Allow map[string]string `yaml:"allow"`
	// Scopes (scoped): the folder of scope files, one "<name>.json" per scope.
	Scopes string `yaml:"scopes"`
	// Containers (scoped): what every scope's containers may ask of the host.
	Containers Containers `yaml:"containers"`
	// BuilderAppArmorProfiles (scoped) are the AppArmor profiles a scope's builder may run under
	// ("apparmor=<name>"). YorvoGate sees only a profile's name: the operator vouches for each.
	BuilderAppArmorProfiles []string `yaml:"builder_apparmor_profiles"`
	// AllowPrivilegedBuilders (scoped) accepts a scope's builder whatever its configuration,
	// privileged included: the scope is then root on the host. Never for tenants.
	AllowPrivilegedBuilders bool `yaml:"allow_privileged_builders"`
	// ExpiryRemoval (scoped) lets its scope files ask for on_expiry: remove: at a scope's expiry,
	// YorvoGate removes the scope's containers, networks and volumes. Off, such a file is refused.
	ExpiryRemoval bool `yaml:"expiry_removal"`
	// Pulls (scoped): the registries and platforms its scopes' pulls may reach.
	Pulls Pulls `yaml:"pulls"`
	// TLS (a TCP listener): its certificate and key, and with client_ca, the CA its clients'
	// certificates must come from (mTLS). On a scoped listener with client_ca, a client's
	// certificate is its scope: the subject's common name is the scope's name, and there's no token.
	TLS *TLS `yaml:"tls"`
	// Plaintext "i-understand" lets a TCP listener off loopback go without mTLS: its traffic, and a
	// scoped listener's tokens, are then readable and replayable on the network.
	Plaintext string `yaml:"plaintext"`
	// Clients (a trusted listener with client_ca): when set, only certificates with these public
	// keys may connect.
	Clients []Pin `yaml:"clients"`
	// RequirePeerUIDs (a scoped listener on a unix address): every scope on it must list the user
	// IDs whose connections may be it (peer_uids).
	RequirePeerUIDs bool `yaml:"require_peer_uids"`
	// Limits (scoped): what one scope may hold on this listener, so it can't starve the others.
	Limits ListenerLimits `yaml:"limits"`
	// Approvable (scoped): what a person may approve beyond the listener's policy, asked on the admin
	// socket (approvals.go).
	Approvable *Approvable `yaml:"approvable"`
	// Approvals (scoped, with approvable): how long a request waits for an answer, and an ask lasts.
	Approvals *Approvals `yaml:"approvals"`
}

// Limits is the process's: what every scoped listener's connections may hold together.
type Limits struct {
	// Connections is how many connections every scoped listener may have open together (by
	// default 4096): a bound on file descriptors, whatever the number of scopes. Trusted listeners and
	// the admin listener aren't counted, so an operator and the monitoring are answered at the bound.
	Connections int `yaml:"connections"`
}

// ListenerLimits is what one scope may hold on a scoped listener.
type ListenerLimits struct {
	// Connections is how many connections one scope may have open (by default 64). On a token or
	// mTLS listener a connection is a scope's from its first authenticated request; on
	// scope_sockets, the scope's socket accepts this many.
	Connections int `yaml:"connections"`
	// Requests is how many requests one scope may have in flight, streams included (by default 64).
	Requests int `yaml:"requests"`
}

const (
	// DefaultConnections is how many connections every listener may have open together.
	DefaultConnections = 4096
	// DefaultScopeConnections is how many connections one scope may have open on a listener.
	DefaultScopeConnections = 64
	// DefaultScopeRequests is how many requests one scope may have in flight on a listener.
	DefaultScopeRequests = 64
)

// TotalConnections is how many connections every listener may have open together.
func (c *Config) TotalConnections() int {
	if c.Limits.Connections == 0 {
		return DefaultConnections
	}

	return c.Limits.Connections
}

// ScopeConnections is how many connections one scope may have open on the listener.
func (l *Listener) ScopeConnections() int {
	if l.Limits.Connections == 0 {
		return DefaultScopeConnections
	}

	return l.Limits.Connections
}

// ScopeRequests is how many requests one scope may have in flight on the listener.
func (l *Listener) ScopeRequests() int {
	if l.Limits.Requests == 0 {
		return DefaultScopeRequests
	}

	return l.Limits.Requests
}

// TLS is a TCP listener's TLS: files, read again when they change.
type TLS struct {
	Certificate string `yaml:"certificate"`
	Key         string `yaml:"key"`
	// ClientCA is the PEM file of the CAs whose certificates clients must present (mTLS). Only
	// this file is trusted, never the system's CAs.
	ClientCA string `yaml:"client_ca"`
}

// Pin is a certificate's public key: the SHA-256 (hex) of its SubjectPublicKeyInfo, as
// "openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | sha256sum" gives it.
type Pin struct {
	SHA256 string `yaml:"sha256" json:"sha256"`
}

// PlaintextAccepted is what plaintext must say to let a listener off loopback go without mTLS.
const PlaintextAccepted = "i-understand"

var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Containers is what a scoped listener lets its scopes' containers ask of the host. What isn't listed
// is refused: a privileged container, host mounts, host namespaces and devices are never allowed.
type Containers struct {
	// Capabilities that may be added (e.g. NET_BIND_SERVICE); none by default.
	Capabilities []string `yaml:"capabilities"`
	// DropAllCapabilities requires every container to drop all capabilities first (CapDrop: ALL).
	DropAllCapabilities bool `yaml:"drop_all_capabilities"`
	// NoNewPrivileges requires "no-new-privileges" among its security options.
	NoNewPrivileges bool `yaml:"no_new_privileges"`
	// SecurityOptions allowed, exactly as written ("no-new-privileges" always is).
	SecurityOptions []string `yaml:"security_options"`
	// Runtimes allowed besides Docker's default; none by default.
	Runtimes []string `yaml:"runtimes"`
	// LogDrivers allowed besides Docker's default (json-file, local, none by default).
	LogDrivers []string `yaml:"log_drivers"`
	// LogOptions are the options of the listed log drivers, besides the ones every driver takes, each
	// with the exact values allowed ("syslog-address": ["udp://10.0.0.9:514"]).
	LogOptions map[string][]string `yaml:"log_options"`
	// MaxLogBuffer, in bytes, is the largest "max-buffer-size" a container's log may ask: with
	// "mode=non-blocking", that buffer is in Docker's own memory, outside every container's limits.
	// 4 MiB when it's 0.
	MaxLogBuffer int64 `yaml:"max_log_buffer"`
	// Ulimits that may be set, by name (e.g. nofile, nproc); none by default.
	Ulimits []string `yaml:"ulimits"`
	// MaxMemory, in bytes: when set, every container has a memory limit at most this.
	MaxMemory int64 `yaml:"max_memory"`
	// MaxPids: when set, every container has a process limit at most this.
	MaxPids int64 `yaml:"max_pids"`
	// ProtectedImages are image name prefixes (e.g. "quire-sites/") no scope may use but within its
	// own namespaces (its scope file's "images").
	ProtectedImages []string `yaml:"protected_images"`
	// Egress "none" requires of every scope what a scope file's "egress": "none" does: its containers
	// and builders join only internal networks.
	Egress string `yaml:"egress"`
}

var (
	name  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	group = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$|^[0-9]{1,10}$`)
)

// Load reads and checks a configuration file.
func Load(path string) (*Config, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	return Parse(content)
}

// Parse reads and checks a configuration.
func Parse(content []byte) (*Config, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	decoder.KnownFields(true)

	var c Config
	if err := decoder.Decode(&c); err != nil {
		return nil, fmt.Errorf("the configuration isn't valid: %w", err)
	}

	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("the configuration must be one YAML document")
	}

	if err := checkEmptied(content); err != nil {
		return nil, err
	}

	if err := c.check(); err != nil {
		return nil, err
	}

	c.deprecations = deprecationsIn(content)

	return &c, nil
}

// Versions is the range of API versions accepted.
func (c *Config) Versions() (route.Version, route.Version) {
	return c.lowest, c.highest
}

// UpstreamSocket is the path of Docker's socket.
func (c *Config) UpstreamSocket() string {
	return strings.TrimPrefix(c.Upstream, "unix://")
}

// deprecated are the configuration's keys that still work but that 2.0 removes, by their path
// ("api.min", "listeners[].containers.egress"), each with what to use instead. None in 1.0. A key
// deprecated in a 1.x keeps working, with the same meaning, until 2.0.
var deprecated = map[string]string{}

// Deprecations are what the configuration uses that is deprecated: one line each, for check and the
// log of each load.
func (c *Config) Deprecations() []string {
	return c.deprecations
}

// deprecationsIn is what content's keys use that is deprecated, in the order of their paths.
func deprecationsIn(content []byte) []string {
	if len(deprecated) == 0 {
		return nil
	}

	used := map[string]bool{}
	eachKey(content, func(path string, _ *yaml.Node) { used[path] = true })

	var lines []string
	for path, instead := range deprecated {
		if used[path] {
			lines = append(lines, fmt.Sprintf("%s is deprecated, and works until 2.0: %s", path, instead))
		}
	}

	slices.Sort(lines)

	return lines
}

// restrictions are the settings that let more through when they're left out, by their path, each with
// what that is. Written with nothing in them, they're refused: whoever removes the last of what one
// lists means no one, not everyone.
var restrictions = map[string]string{
	"listeners[].clients":           "every certificate of the CA's connects",
	"listeners[].pulls.registries":  "Docker Hub is allowed",
	"listeners[].tls.client_ca":     "clients present no certificate",
	"listeners[].containers.egress": "each scope's file decides",
}

// checkEmptied refuses a restriction written with nothing in it, and an item with no value in any list:
// YAML's decoder drops that one, so a list of nothing else is an empty one.
func checkEmptied(content []byte) error {
	var err error

	eachKey(content, func(path string, v *yaml.Node) {
		none := v.ShortTag() == "!!null"

		switch without, ok := restrictions[path]; {
		case err != nil:
		case none && strings.HasSuffix(path, "[]"):
			err = fmt.Errorf("%s: an item with no value: give it one, or remove it", strings.TrimSuffix(path, "[]"))
		case ok && (none || v.Kind == yaml.SequenceNode && len(v.Content) == 0 || v.Kind == yaml.ScalarNode && v.Value == ""):
			err = fmt.Errorf("%s: written with nothing in it: give it a value, or leave it out (without it, %s)", path, without)
		}
	})

	return err
}

// eachKey calls visit for each key of a configuration that parses, with its path ("listeners[].name")
// and its value, and for each item of a list ("listeners[]"), those an alias or a merge brings included.
func eachKey(content []byte, visit func(path string, value *yaml.Node)) {
	var root yaml.Node
	if yaml.Unmarshal(content, &root) != nil {
		return
	}

	var walk func(n *yaml.Node, path string)
	walk = func(n *yaml.Node, path string) {
		switch n.Kind {
		case yaml.AliasNode:
			walk(n.Alias, path)
		case yaml.DocumentNode:
			for _, c := range n.Content {
				walk(c, path)
			}
		case yaml.SequenceNode:
			for _, c := range n.Content {
				if c.Kind == yaml.AliasNode {
					c = c.Alias
				}

				visit(path+"[]", c)
				walk(c, path+"[]")
			}
		case yaml.MappingNode:
			// Its keys and values, in turn
			for i := 1; i < len(n.Content); i += 2 {
				key, value := n.Content[i-1].Value, n.Content[i]
				if value.Kind == yaml.AliasNode {
					value = value.Alias
				}

				if n.Content[i-1].ShortTag() == "!!merge" {
					// One mapping, or a list of them, whose keys are this one's
					merged := []*yaml.Node{value}
					if value.Kind == yaml.SequenceNode {
						merged = value.Content
					}

					for _, m := range merged {
						walk(m, path)
					}

					continue
				}

				if path != "" {
					key = path + "." + key
				}

				visit(key, value)
				walk(value, key)
			}
		}
	}
	walk(&root, "")
}

func (c *Config) check() error {
	if c.Version == nil {
		return fmt.Errorf("version: required (add version: %d; YorvoGate 0.3 read a configuration without one as version %d, with a warning)", FormatVersion, FormatVersion)
	}

	if *c.Version != FormatVersion {
		return fmt.Errorf("version: %d isn't a format this build reads (%d)", *c.Version, FormatVersion)
	}

	socket, ok := strings.CutPrefix(c.Upstream, "unix://")
	if !ok || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return fmt.Errorf("upstream: %q must be Docker's socket, as unix:///absolute/path", c.Upstream)
	}

	c.lowest, c.highest = Lowest, Highest

	if c.API.Min != "" {
		v, err := route.ParseVersion(c.API.Min)
		if err != nil {
			return fmt.Errorf("api.min: %w", err)
		}

		c.lowest = v
	}

	if c.API.Max != "" {
		v, err := route.ParseVersion(c.API.Max)
		if err != nil {
			return fmt.Errorf("api.max: %w", err)
		}

		c.highest = v
	}

	switch {
	case c.lowest.Less(Lowest):
		return fmt.Errorf("api.min: %s is older than the oldest this build accepts (%s)", c.lowest, Lowest)
	case Highest.Less(c.highest):
		return fmt.Errorf("api.max: %s is newer than this build understands (%s)", c.highest, Highest)
	case c.highest.Less(c.lowest):
		return errors.New("api: min is newer than max")
	}

	if c.BodyLimit == 0 {
		c.BodyLimit = DefaultBodyLimit
	}

	if c.BodyLimit < 4096 || c.BodyLimit > 64<<20 {
		return errors.New("body_limit: between 4096 bytes and 64 MiB")
	}

	if c.LoadLimit == 0 {
		c.LoadLimit = DefaultLoadLimit
	}

	if c.LoadLimit < 1<<20 || c.LoadLimit > 256<<30 {
		return errors.New("load_limit: between 1 MiB and 256 GiB")
	}

	if err := c.Spool.settle(c); err != nil {
		return err
	}

	if c.Limits.Connections != 0 && (c.Limits.Connections < 16 || c.Limits.Connections > 1<<20) {
		return errors.New("limits.connections: between 16 and 1048576")
	}

	c.grace = DefaultShutdownGrace
	if c.ShutdownGrace != "" {
		d, err := time.ParseDuration(c.ShutdownGrace)
		if err != nil || d < 0 || d > 10*time.Minute {
			return fmt.Errorf("shutdown_grace: %q must be a duration from 0s to 10m (\"8s\")", c.ShutdownGrace)
		}

		c.grace = d
	}

	if c.Admin != nil {
		if err := c.Admin.check(c); err != nil {
			return err
		}
	}

	if len(c.Listeners) == 0 {
		return errors.New("listeners: at least one")
	}

	names := map[string]bool{}
	addresses := map[string]bool{}

	for i := range c.Listeners {
		l := &c.Listeners[i]
		if err := l.check(); err != nil {
			return fmt.Errorf("listeners[%d]: %w", i, err)
		}

		address := l.Address
		if l.ScopeSockets != "" {
			address = "unix://" + l.ScopeSockets + "/"
		}

		if names[l.Name] || addresses[address] {
			return fmt.Errorf("listeners[%d]: its name and address must be its own", i)
		}

		names[l.Name], addresses[address] = true, true
	}

	if err := c.checkSocketFolders(); err != nil {
		return err
	}

	for _, l := range c.Listeners {
		if l.ExpiryRemoval && c.StateFile == "" {
			return fmt.Errorf("listeners: %s: expiry_removal: only with state_file, where a removal's start is kept, so a restart can't bring a scope back halfway through it", l.Name)
		}

		if l.Asks() && (c.Admin == nil || !strings.HasPrefix(c.Admin.Address, "unix:///")) {
			return fmt.Errorf("listeners: %s asks for approvals, which are answered on the admin listener's unix socket: admin.address must be unix:///…", l.Name)
		}
	}

	if c.StateFile != "" {
		if !filepath.IsAbs(c.StateFile) || filepath.Clean(c.StateFile) != c.StateFile || strings.HasSuffix(c.StateFile, "/") {
			return fmt.Errorf("state_file: %q must be an absolute file name", c.StateFile)
		}

		for _, l := range c.Listeners {
			if l.Scopes == "" {
				continue
			}

			if rel, err := filepath.Rel(l.Scopes, c.StateFile); err == nil && !strings.HasPrefix(rel, "..") {
				return fmt.Errorf("state_file: must be outside the scopes folders (listener %s's is %s): whoever writes scope files mustn't write it", l.Name, l.Scopes)
			}
		}
	}

	return nil
}

// checkSocketFolders refuses a unix address, a listener's or the admin's, anywhere in a scope_sockets
// folder: YorvoGate makes each scope's socket there by the scope's name, so a scope called as that socket
// would have its place, or be answered in its place.
func (c *Config) checkSocketFolders() error {
	inside := func(what, address string) error {
		path, ok := strings.CutPrefix(address, "unix://")
		if !ok {
			return nil
		}

		for _, l := range c.Listeners {
			if l.ScopeSockets != "" && Under(filepath.Clean(path), l.ScopeSockets) {
				return fmt.Errorf("%s: %s is in listener %s's scope_sockets folder, where a scope's socket could take its place: use another folder", what, address, l.Name)
			}
		}

		return nil
	}

	for i, l := range c.Listeners {
		if err := inside(fmt.Sprintf("listeners[%d]: address", i), l.Address); err != nil {
			return err
		}
	}

	if c.Admin == nil {
		return nil
	}

	return inside("admin.address", c.Admin.Address)
}

// Under tells whether a path is a folder, or anywhere in it (both clean and absolute).
func Under(path, folder string) bool {
	return path == folder || strings.HasPrefix(path, strings.TrimSuffix(folder, "/")+"/")
}

func (l *Listener) check() error {
	if !name.MatchString(l.Name) {
		return fmt.Errorf("name: %q must be lowercase letters, digits and dashes", l.Name)
	}

	if l.ScopeSockets != "" {
		if l.Mode != Scoped || l.Address != "" {
			return errors.New("scope_sockets: only a scoped listener has them, instead of an address")
		}

		if !filepath.IsAbs(l.ScopeSockets) || filepath.Clean(l.ScopeSockets) != l.ScopeSockets {
			return fmt.Errorf("scope_sockets: %q must be an absolute folder", l.ScopeSockets)
		}
	} else if _, err := l.Network(); err != nil {
		return err
	}

	if err := l.checkTransport(); err != nil {
		return err
	}

	if l.SocketGroup != "" {
		if !l.Unix() {
			return errors.New("socket_group: only a listener on unix sockets has one")
		}

		if !group.MatchString(l.SocketGroup) {
			return fmt.Errorf("socket_group: %q must be a group's name or number", l.SocketGroup)
		}
	}

	switch l.Mode {
	case Trusted:
		if len(l.Allow) == 0 || l.Scopes != "" {
			return errors.New("a trusted listener has allow (and no scopes)")
		}

		for group, access := range l.Allow {
			if !known(group) {
				return fmt.Errorf("allow: %q isn't an endpoint group (%s)", group, groupList())
			}

			if access != "read" && access != "write" {
				return fmt.Errorf("allow.%s: %q must be read or write", group, access)
			}
		}
	case Scoped:
		if len(l.Allow) != 0 || !filepath.IsAbs(l.Scopes) || filepath.Clean(l.Scopes) != l.Scopes {
			return errors.New("a scoped listener has scopes, an absolute folder (and no allow)")
		}

		if err := l.Containers.check(); err != nil {
			return fmt.Errorf("containers: %w", err)
		}

		for _, p := range l.BuilderAppArmorProfiles {
			if !profile.MatchString(p) {
				return fmt.Errorf("builder_apparmor_profiles: %q isn't an AppArmor profile's name", p)
			}
		}

		if err := l.Pulls.check(); err != nil {
			return fmt.Errorf("pulls: %w", err)
		}

		if err := l.checkApprovals(); err != nil {
			return err
		}

		if l.RequirePeerUIDs && !l.PeerCredentials() {
			return errors.New("require_peer_uids: only a scoped listener on a unix address has it (a TCP connection has no peer user; on scope_sockets, a socket's permissions decide who connects)")
		}
	default:
		return fmt.Errorf("mode: %q must be trusted or scoped", l.Mode)
	}

	if l.Mode == Trusted && (!l.Containers.empty() || len(l.BuilderAppArmorProfiles) > 0 || l.AllowPrivilegedBuilders || !l.Pulls.empty()) {
		return errors.New("containers, builder_apparmor_profiles, allow_privileged_builders and pulls: only a scoped listener has them")
	}

	if l.Mode == Trusted && l.ExpiryRemoval {
		return errors.New("expiry_removal: only a scoped listener has it")
	}

	if l.Mode == Trusted && (l.Approvable != nil || l.Approvals != nil) {
		return errors.New("approvable and approvals: only a scoped listener has them")
	}

	if l.Mode == Trusted && l.RequirePeerUIDs {
		return errors.New("require_peer_uids: only a scoped listener on a unix address has it")
	}

	if l.Mode == Trusted && l.Limits != (ListenerLimits{}) {
		return errors.New("limits: only a scoped listener has them (a trusted listener's client is one)")
	}

	if l.Limits.Connections != 0 && (l.Limits.Connections < 1 || l.Limits.Connections > 4096) {
		return errors.New("limits.connections: between 1 and 4096")
	}

	if l.Limits.Requests != 0 && (l.Limits.Requests < 1 || l.Limits.Requests > 4096) {
		return errors.New("limits.requests: between 1 and 4096")
	}

	return nil
}

var (
	capability = regexp.MustCompile(`^[A-Z][A-Z_]{1,31}$`)
	plainName  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	imagePart  = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,254}/$`)
	profile    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	logOption  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

func (c *Containers) check() error {
	for _, cap := range c.Capabilities {
		if !capability.MatchString(cap) || strings.HasPrefix(cap, "CAP_") || cap == "ALL" {
			return fmt.Errorf("capabilities: %q must be one capability's name, without CAP_ (e.g. NET_BIND_SERVICE)", cap)
		}
	}

	for _, list := range [][]string{c.Runtimes, c.LogDrivers, c.Ulimits} {
		for _, n := range list {
			if !plainName.MatchString(n) {
				return fmt.Errorf("%q isn't a name of a runtime, log driver or ulimit", n)
			}
		}
	}

	for _, o := range c.SecurityOptions {
		if o == "" || strings.ContainsAny(o, " \t\n") {
			return fmt.Errorf("security_options: %q", o)
		}
	}

	if c.MaxMemory < 0 || c.MaxPids < 0 || (c.MaxMemory > 0 && c.MaxMemory < 6<<20) {
		return errors.New("max_memory (at least 6 MiB, Docker's minimum) and max_pids can't be negative")
	}

	for option, values := range c.LogOptions {
		if !logOption.MatchString(option) || len(values) == 0 || slices.Contains(values, "") {
			return fmt.Errorf("log_options: %q must be a log option's name, with the values allowed", option)
		}
	}

	if c.MaxLogBuffer < 0 {
		return errors.New("max_log_buffer can't be negative")
	}

	if c.Egress != "" && c.Egress != "none" {
		return fmt.Errorf("egress: %q isn't one (only none, or leave it out)", c.Egress)
	}

	for _, p := range c.ProtectedImages {
		if !imagePart.MatchString(p) {
			return fmt.Errorf("protected_images: %q must be an image name prefix ending with /", p)
		}
	}

	return nil
}

func (c *Containers) empty() bool {
	return reflect.ValueOf(*c).IsZero()
}

// DefaultMaxLogBuffer is MaxLogBuffer when it's 0.
const DefaultMaxLogBuffer = 4 << 20

// LogBuffer is the largest "max-buffer-size" a container's log may ask.
func (c *Containers) LogBuffer() int64 {
	if c.MaxLogBuffer == 0 {
		return DefaultMaxLogBuffer
	}

	return c.MaxLogBuffer
}

// Network splits the address into Go's network and address ("tcp", "10.0.0.2:2375").
func (l *Listener) Network() ([2]string, error) {
	if path, ok := strings.CutPrefix(l.Address, "unix://"); ok {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return [2]string{}, fmt.Errorf("address: %q must be unix:///absolute/path", l.Address)
		}

		return [2]string{"unix", path}, nil
	}

	if hostPort, ok := strings.CutPrefix(l.Address, "tcp://"); ok {
		if _, _, err := net.SplitHostPort(hostPort); err != nil {
			return [2]string{}, fmt.Errorf("address: %q must be tcp://host:port", l.Address)
		}

		return [2]string{"tcp", hostPort}, nil
	}

	return [2]string{}, fmt.Errorf("address: %q must be tcp://host:port or unix:///path", l.Address)
}

// checkTransport checks a listener's TLS, and that off loopback it has mTLS or says plaintext.
func (l *Listener) checkTransport() error {
	tcp := strings.HasPrefix(l.Address, "tcp://")

	if l.TLS != nil {
		if !tcp {
			return errors.New("tls: only a TCP listener has it (a unix socket's permissions decide who connects)")
		}

		for _, f := range [][2]string{{"certificate", l.TLS.Certificate}, {"key", l.TLS.Key}} {
			if !filepath.IsAbs(f[1]) || filepath.Clean(f[1]) != f[1] {
				return fmt.Errorf("tls.%s: %q must be an absolute file name", f[0], f[1])
			}
		}

		if l.TLS.ClientCA != "" && (!filepath.IsAbs(l.TLS.ClientCA) || filepath.Clean(l.TLS.ClientCA) != l.TLS.ClientCA) {
			return fmt.Errorf("tls.client_ca: %q must be an absolute file name", l.TLS.ClientCA)
		}
	}

	if len(l.Clients) > 0 {
		if l.Mode != Trusted || !l.MutualTLS() {
			return errors.New("clients: only a trusted listener with tls.client_ca has them (a scope's certificates are in its scope file)")
		}

		seen := map[string]bool{}
		for _, c := range l.Clients {
			if !digest.MatchString(c.SHA256) {
				return fmt.Errorf("clients: %q must be a public key's SHA-256, as 64 lowercase hex digits", c.SHA256)
			}

			if seen[c.SHA256] {
				return fmt.Errorf("clients: %s is listed twice", c.SHA256)
			}

			seen[c.SHA256] = true
		}
	}

	switch {
	case l.Plaintext != "" && l.Plaintext != PlaintextAccepted:
		return fmt.Errorf("plaintext: %q isn't it: only %q, or leave it out", l.Plaintext, PlaintextAccepted)
	case l.Plaintext != "" && !tcp:
		return errors.New("plaintext: only a TCP listener has it")
	case l.Plaintext != "" && l.MutualTLS():
		return errors.New("plaintext: this listener has mTLS (tls.client_ca), so there's nothing to accept")
	case l.Plaintext != "" && l.Loopback():
		return errors.New("plaintext: this listener is on loopback, which needs no mTLS, so there's nothing to accept")
	case tcp && !l.Loopback() && !l.MutualTLS() && l.Plaintext == "":
		return fmt.Errorf("address: %s isn't loopback: a listener off loopback needs tls with client_ca (mTLS), or plaintext: %s to accept cleartext", l.Address, PlaintextAccepted)
	}

	return nil
}

// Loopback tells whether a TCP listener's address is a loopback IP address. A host name isn't one,
// whatever it resolves to: names aren't resolved.
func (l *Listener) Loopback() bool {
	hostPort, ok := strings.CutPrefix(l.Address, "tcp://")
	if !ok {
		return false
	}

	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return false
	}

	ip, err := netip.ParseAddr(host)

	return err == nil && ip.Zone() == "" && ip.Unmap().IsLoopback()
}

// MutualTLS tells whether clients must present a certificate from the listener's CA.
func (l *Listener) MutualTLS() bool {
	return l.TLS != nil && l.TLS.ClientCA != ""
}

// Unix tells whether the listener's clients connect over unix sockets.
func (l *Listener) Unix() bool {
	return l.ScopeSockets != "" || strings.HasPrefix(l.Address, "unix://")
}

// PeerCredentials tells whether a scoped listener's connections have a peer user its scopes can be
// bound to: a unix address, where a token names the scope (not scope_sockets, nor TCP).
func (l *Listener) PeerCredentials() bool {
	return l.Mode == Scoped && strings.HasPrefix(l.Address, "unix://")
}

// SocketBound tells whether each scope has its own socket, rather than a token sent with each request.
func (l *Listener) SocketBound() bool {
	return l.ScopeSockets != ""
}

// Allows tells whether a trusted listener allows an endpoint. _ping is allowed on every one, as on
// scoped listeners: clients choose their API version from its answer (the gate's Api-Version), and
// one refused falls back to its own newest, which an older Docker refuses.
func (l *Listener) Allows(e *route.Endpoint) bool {
	if e.Name == "system.ping" {
		return true
	}

	access := l.Allow[string(e.Group)]

	return access == "write" || (access == "read" && !e.Write)
}

func known(group string) bool {
	for _, g := range route.Groups {
		if string(g) == group {
			return true
		}
	}

	return false
}

func groupList() string {
	names := make([]string, len(route.Groups))
	for i, g := range route.Groups {
		names[i] = string(g)
	}

	return strings.Join(names, ", ")
}

// settle fills in the spool's defaults and checks its values.
func (s *Spool) settle(c *Config) error {
	switch {
	case s.Dir == "" && c.StateFile != "":
		s.Dir = filepath.Join(filepath.Dir(c.StateFile), "spool")
	case s.Dir == "":
		s.Dir = DefaultSpoolDir
	case !filepath.IsAbs(s.Dir) || filepath.Clean(s.Dir) != s.Dir:
		return errors.New("spool.dir: an absolute, clean path")
	}

	if s.Limit == 0 {
		s.Limit = c.LoadLimit
	}

	if s.Limit < 1<<20 || s.Limit > 1<<40 {
		return errors.New("spool.limit: between 1 MiB and 1 TiB")
	}

	if s.Loads == 0 {
		s.Loads = max(1, runtime.GOMAXPROCS(0)/2)
	}

	if s.Loads < 1 || s.Loads > 64 {
		return errors.New("spool.loads: between 1 and 64")
	}

	if s.Ratio == nil {
		ratio := DefaultSpoolRatio
		s.Ratio = &ratio
	}

	if *s.Ratio != 0 && (*s.Ratio < 2 || *s.Ratio > 1000) {
		return errors.New("spool.ratio: 0 (off), or between 2 and 1000")
	}

	if s.Unpacked == 0 {
		s.Unpacked = max(MinUnpacked, 4*c.LoadLimit)
	}

	if s.Unpacked < MinUnpacked || s.Unpacked > 1<<42 {
		return errors.New("spool.unpacked: between 64 MiB and 4 TiB")
	}

	return nil
}

// UnpackedLimit is what an archive of size bytes may decompress to.
func (s *Spool) UnpackedLimit(size int64) int64 {
	limit := s.Unpacked
	if s.Ratio != nil && *s.Ratio > 0 {
		limit = min(limit, max(MinUnpacked, size*int64(*s.Ratio)))
	}

	return limit
}

// check holds the admin listener to a unix socket, or loopback TCP: its answers are an operator's.
func (a *Admin) check(c *Config) error {
	switch {
	case strings.HasPrefix(a.Address, "unix:///"):
	case strings.HasPrefix(a.Address, "tcp://"):
		host, _, err := net.SplitHostPort(strings.TrimPrefix(a.Address, "tcp://"))
		if ip, perr := netip.ParseAddr(host); err != nil || perr != nil || !ip.IsLoopback() {
			return fmt.Errorf("admin.address: %s isn't a loopback IP address and port (127.0.0.1:9100, [::1]:9100), or a unix socket", a.Address)
		}

		if a.SocketGroup != "" {
			return errors.New("admin.socket_group: for a unix socket only")
		}

		if len(a.ApproverUIDs) > 0 {
			return errors.New("admin.approver_uids: for a unix socket only (a TCP connection has no user)")
		}
	default:
		return fmt.Errorf("admin.address: unix:///absolute/path or tcp://<loopback>:<port>, not %q", a.Address)
	}

	if a.SocketGroup != "" && !group.MatchString(a.SocketGroup) {
		return fmt.Errorf("admin.socket_group: %q must be a group's name or number", a.SocketGroup)
	}

	for _, l := range c.Listeners {
		if l.Address == a.Address {
			return fmt.Errorf("admin.address: listener %s has it too", l.Name)
		}
	}

	return nil
}
