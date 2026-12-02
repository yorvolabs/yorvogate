package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Approvable (scoped) is what a person may approve beyond the listener's own policy: a second policy,
// wider than the first and bounded. A request that breaks the listener's policy but keeps within this
// one is asked; anything beyond it is refused, as without it.
type Approvable struct {
	// Capabilities that may be added on approval: only those of ApprovableCapabilities.
	Capabilities []string `yaml:"capabilities"`
	// MaxMemory, in bytes: the memory limit a container may have on approval (above the listener's
	// max_memory).
	MaxMemory int64 `yaml:"max_memory"`
	// MaxPids: the process limit a container may have on approval (above the listener's max_pids).
	MaxPids int64 `yaml:"max_pids"`
	// Registries a pull may reach on approval, besides the listener's.
	Registries []string `yaml:"registries"`
}

// Approvals (scoped, with approvable) is how a listener's asks are held and kept.
type Approvals struct {
	// Hold is how long a request waits for an answer ("30s"; from 0s to 60s; by default 30s).
	Hold string `yaml:"hold"`
	// Lifetime is how long an ask waits to be answered, and an approval to be used ("10m"; from 1m to
	// 1h; by default 10m).
	Lifetime string `yaml:"lifetime"`
	// Pending is how many asks one scope may have waiting (from 1 to 16; by default 4).
	Pending int `yaml:"pending"`
	// Webhook, when set, is told of each new ask. It only notifies: an ask is answered on the admin
	// socket alone. Where asks are told isn't policy, so it's no part of the policy's digest.
	Webhook *Webhook `yaml:"webhook" json:"-"`

	hold, lifetime time.Duration
}

// Webhook is where a listener's new asks are posted, signed.
type Webhook struct {
	// URL is https, or http to a loopback address (a relay on the host); never with credentials.
	URL string `yaml:"url"`
	// SecretFile is the absolute name of the file of the key the posts are signed with (HMAC-SHA256).
	SecretFile string `yaml:"secret_file"`
}

const (
	// DefaultHold is how long a request waits for an answer.
	DefaultHold = 30 * time.Second
	// DefaultLifetime is how long an ask, or an approval, lasts.
	DefaultLifetime = 10 * time.Minute
	// DefaultPending is how many asks one scope may have waiting.
	DefaultPending = 4
)

// ApprovableCapabilities are the only capabilities a listener may make approvable, each with why: what
// it gives a container stays in the container's own namespaces and cgroup, given everything else a
// scope's container is held to (no host namespaces, devices, host paths or privileged mode). Every
// other capability, including one a later kernel adds, can never be approved.
var ApprovableCapabilities = map[string]string{
	"NET_ADMIN":       "configures the container's own network namespace (interfaces, routes, firewall rules); the host's network isn't one a scope may join",
	"NET_RAW":         "opens raw and packet sockets in the container's own network namespace (ping, a capture of its own traffic)",
	"NET_BROADCAST":   "broadcasts, and listens to multicast, in the container's own network namespace",
	"IPC_LOCK":        "locks memory (mlock), within the container's memory limit",
	"SYS_NICE":        "raises its own processes' priority and sets their CPU affinity, within its cgroup's CPU share",
	"SYS_RESOURCE":    "raises its own processes' resource limits, within its cgroup's limits",
	"LINUX_IMMUTABLE": "sets the immutable and append-only flags on files of its own filesystem",
}

// Asks tells whether a scoped listener may ask a person.
func (l *Listener) Asks() bool {
	return l.Approvable != nil
}

// Hold is how long a request waits for an answer.
func (l *Listener) Hold() time.Duration {
	if l.Approvals == nil {
		return DefaultHold
	}

	return l.Approvals.hold
}

// Lifetime is how long an ask, or an approval, lasts.
func (l *Listener) Lifetime() time.Duration {
	if l.Approvals == nil {
		return DefaultLifetime
	}

	return l.Approvals.lifetime
}

// Pending is how many asks one scope may have waiting.
func (l *Listener) Pending() int {
	if l.Approvals == nil || l.Approvals.Pending == 0 {
		return DefaultPending
	}

	return l.Approvals.Pending
}

// Webhook is where the listener's new asks are posted; nil when nowhere.
func (l *Listener) Webhook() *Webhook {
	if l.Approvals == nil {
		return nil
	}

	return l.Approvals.Webhook
}

// Widened is the listener's policy with what's approvable added: what an approved request is held to.
func (l *Listener) Widened() (Containers, Pulls) {
	containers, pulls := l.Containers, l.Pulls

	a := l.Approvable
	if a == nil {
		return containers, pulls
	}

	containers.Capabilities = append(slices.Clone(l.Containers.Capabilities), a.Capabilities...)

	if a.MaxMemory > 0 {
		containers.MaxMemory = a.MaxMemory
	}

	if a.MaxPids > 0 {
		containers.MaxPids = a.MaxPids
	}

	if len(a.Registries) > 0 {
		pulls.Registries = append(slices.Clone(l.Pulls.RegistryValues()), a.Registries...)
	}

	return containers, pulls
}

// PolicyDigest is the SHA-256 (hex) of everything the listener's decisions depend on: an approval is
// for the policy it was asked under, and no other.
func (l *Listener) PolicyDigest() string {
	encoded, _ := json.Marshal(struct {
		Listener  Listener
		Approvals *Approvals
		Hold      time.Duration
		Lifetime  time.Duration
	}{*l, l.Approvals, l.Hold(), l.Lifetime()})
	sum := sha256.Sum256(encoded)

	return hex.EncodeToString(sum[:])
}

// checkApprovals holds a scoped listener's approvable policy to the allowlist, and wider than its own.
func (l *Listener) checkApprovals() error {
	if l.Approvals != nil && l.Approvable == nil {
		return errors.New("approvals: only with approvable")
	}

	a := l.Approvable
	if a == nil {
		return nil
	}

	if l.Mode != Scoped {
		return errors.New("approvable and approvals: only a scoped listener has them")
	}

	if len(a.Capabilities) == 0 && a.MaxMemory == 0 && a.MaxPids == 0 && len(a.Registries) == 0 {
		return errors.New("approvable: at least one of capabilities, max_memory, max_pids or registries")
	}

	for _, c := range a.Capabilities {
		if _, ok := ApprovableCapabilities[c]; !ok {
			return fmt.Errorf("approvable.capabilities: %q can never be approved (only %s)", c, strings.Join(approvableList(), ", "))
		}

		if slices.Contains(l.Containers.Capabilities, c) {
			return fmt.Errorf("approvable.capabilities: %s is allowed already (containers.capabilities)", c)
		}
	}

	if a.MaxMemory != 0 && (l.Containers.MaxMemory == 0 || a.MaxMemory <= l.Containers.MaxMemory) {
		return errors.New("approvable.max_memory: above containers.max_memory, which it needs")
	}

	if a.MaxPids != 0 && (l.Containers.MaxPids == 0 || a.MaxPids <= l.Containers.MaxPids) {
		return errors.New("approvable.max_pids: above containers.max_pids, which it needs")
	}

	for _, r := range a.Registries {
		if !registryHost.MatchString(r) {
			return fmt.Errorf("approvable.registries: %q must be a registry's host, with a port if it has one (no scheme, path or *)", r)
		}

		if l.Pulls.Allows(r) {
			return fmt.Errorf("approvable.registries: %s is allowed already (pulls.registries)", r)
		}
	}

	if l.Approvals == nil {
		l.Approvals = &Approvals{}
	}

	return l.Approvals.settle()
}

func (a *Approvals) settle() error {
	a.hold, a.lifetime = DefaultHold, DefaultLifetime

	if a.Hold != "" {
		d, err := time.ParseDuration(a.Hold)
		if err != nil || d < 0 || d > time.Minute {
			return fmt.Errorf("approvals.hold: %q must be a duration from 0s to 60s (\"30s\")", a.Hold)
		}

		a.hold = d
	}

	if a.Lifetime != "" {
		d, err := time.ParseDuration(a.Lifetime)
		if err != nil || d < time.Minute || d > time.Hour {
			return fmt.Errorf("approvals.lifetime: %q must be a duration from 1m to 1h (\"10m\")", a.Lifetime)
		}

		a.lifetime = d
	}

	if a.Pending != 0 && (a.Pending < 1 || a.Pending > 16) {
		return errors.New("approvals.pending: between 1 and 16")
	}

	if a.Webhook != nil {
		return a.Webhook.check()
	}

	return nil
}

// check holds a webhook to https, or http to a loopback address, with no credentials in its URL
// (they'd be logged), and to a secret file named absolutely.
func (w *Webhook) check() error {
	u, err := url.Parse(w.URL)

	switch {
	case w.URL == "" || err != nil || u.Host == "" || u.Opaque != "":
		return fmt.Errorf("approvals.webhook.url: %q must be a URL (\"https://approvals.example/yorvogate\")", w.URL)
	case u.User != nil:
		return errors.New("approvals.webhook.url: no user or password in it (it's logged): give the receiver the secret_file's key instead")
	case u.Fragment != "" || strings.Contains(w.URL, "#"):
		return errors.New("approvals.webhook.url: no fragment")
	case u.Scheme == "https":
	case u.Scheme == "http" && loopback(u.Hostname()):
	default:
		return fmt.Errorf("approvals.webhook.url: %q must be https, or http to a loopback address (127.0.0.1, ::1)", w.URL)
	}

	if !filepath.IsAbs(w.SecretFile) || filepath.Clean(w.SecretFile) != w.SecretFile {
		return fmt.Errorf("approvals.webhook.secret_file: %q must be an absolute file name", w.SecretFile)
	}

	return nil
}

// loopback tells whether a URL's host is a loopback address, written as one (a name could resolve
// elsewhere).
func loopback(host string) bool {
	a, err := netip.ParseAddr(host)

	return err == nil && a.IsLoopback()
}

func approvableList() []string {
	names := make([]string, 0, len(ApprovableCapabilities))
	for n := range ApprovableCapabilities {
		names = append(names, n)
	}

	slices.Sort(names)

	return names
}
