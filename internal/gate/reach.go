package gate

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"

	"github.com/yorvolabs/yorvogate/internal/scope"
)

// hostnameOn tells whether a container's hostname may be one of its DNS names on a network: Docker
// gives a container's hostname as a DNS name on every user-defined network it joins
// (buildEndpointDNSNames, as it does its name and aliases), so it's decided as an alias is. On the
// scope's own networks it's free, as aliases are there. On a shared network, it's one of the scope's
// names (under its prefixes, as its containers' names are there), or one of the scope's aliases there.
// Left unset, Docker makes it the container's short ID (id, once the container exists), which is the
// container's own; any other name of an ID's form could be another container's.
func (s *scoped) hostnameOn(hostname, id, network string) bool {
	shared, isShared := s.scope.Networks[network]
	if !isShared || hostname == "" || (len(id) >= 12 && hostname == id[:12]) {
		return true
	}

	name, ok := scope.NormaliseAlias(hostname)
	if !ok {
		return false
	}

	return s.scope.Names(name) || slices.Contains(shared.Aliases, name)
}

// connectHostname checks the hostname of a container joining a network. One Docker didn't report is
// refused on a shared network: what Docker's DNS would answer for it is unknown. (A container whose
// configuration Docker doesn't report has no owner label either, so it's refused before this, as no
// scope's.)
func (s *scoped) connectHostname(c *object, network string, add adder) {
	_, shared := s.scope.Networks[network]

	switch {
	case c.inspection == nil || c.inspection.Config == nil:
		if shared {
			add(CodeNetwork, at(inBody, "Container"), nothingAllowed, "the container's hostname, a DNS name on the shared network %s, wasn't reported by Docker", network)
		}
	case !s.hostnameOn(c.inspection.Config.Hostname, string(c.ID), network):
		add(CodeNetwork, at(inBody, "Container"), allowPrefixed(s.scope.Prefixes), "the container's hostname %q would be a DNS name on the shared network %s, and isn't one of scope %s's names, nor one of its aliases there", c.inspection.Config.Hostname, network, s.scope.Name)
	}
}

// hostname checks a new container's hostname on each network it joins, by the names the request gives
// them (a shared network is joined only by its name: by its ID, it's refused as another's).
func (s *scoped) hostname(hostname string, mode container.NetworkMode, endpoints map[string]bool, add adder) {
	if hostname == "" {
		return
	}

	networks := slices.Sorted(func(yield func(string) bool) {
		for n := range endpoints {
			if !yield(n) {
				return
			}
		}
	})

	// The default bridge has no DNS, and a container in another's network namespace takes its
	// hostname (Docker refuses one of its own)
	if m := string(mode); m != "" && m != "default" && m != "bridge" && m != "none" && !mode.IsContainer() && !endpoints[m] {
		networks = append(networks, m)
	}

	for _, n := range networks {
		if !s.hostnameOn(hostname, "", n) {
			add(CodeNetwork, at(inBody, "Hostname"), allowPrefixed(s.scope.Prefixes), "the hostname %q would be a DNS name on the shared network %s, and isn't one of scope %s's names, nor one of its aliases there", hostname, n, s.scope.Name)
		}
	}
}

// reachesIn is how each endpoint on a container (or its exec) treats it: true when it runs code in
// it, reads or writes its files, or lists its processes, which a scope does only in a container that
// has nothing the scope may not have (hostAccess); false when it only looks at the container or
// ends it, which a scope may do with any of its own, so it can see and remove one made elsewhere.
// Every such endpoint is here (a test holds forScopes to it).
var reachesIn = map[string]bool{
	"container.attach":           true,
	"container.attach-websocket": true,
	"container.start":            true,
	"container.restart":          true,
	"container.unpause":          true,
	"container.export":           true,
	"container.archive-info":     true,
	"container.archive-get":      true,
	"container.archive-put":      true,
	"container.top":              true,
	"exec.create":                true,
	"exec.start":                 true,
	"exec.resize":                true,

	"container.inspect": false,
	"container.changes": false,
	"container.logs":    false,
	"container.stats":   false,
	"container.resize":  false,
	"container.stop":    false,
	"container.kill":    false,
	"container.pause":   false,
	"container.wait":    false,
	"container.delete":  false,
	"container.update":  false,
	"container.rename":  false,
	"exec.inspect":      false,
}

// reachable refuses an endpoint that reaches into one of the scope's containers that has something
// the scope may not have: its owner label says whose it is, not that YorvoGate made it. One made
// outside YorvoGate (by an orchestrator, or before the scope existed) may have the host's namespaces,
// devices or paths, and running code in it would give them to the scope.
func (s *scoped) reachable(c *object) error {
	if !reachesIn[s.req.Endpoint.Name] {
		return nil
	}

	if found := s.hostAccess(c, nil); len(found) > 0 {
		return refuse(http.StatusForbidden, CodeContainerHostAccess, at(inPath, "id"), nothingAllowed, "%s: the container %s has %s, which scope %s may not have: it was made outside YorvoGate, so recreate it through YorvoGate", s.req.Endpoint.Name, strings.TrimPrefix(c.Name, "/"), strings.Join(found, ", "), s.scope.Name)
	}

	return nil
}

// joined checks a container that a new one joins (its PID, IPC or network namespace, or its volumes):
// one of the scope's own, with nothing the scope may not have; nil (and a problem added) otherwise.
// notOwn is what it says of one that isn't the scope's.
func (s *scoped) joined(other string, field where, what, notOwn string, add adder) *object {
	c, err := s.docker.Container(s.ctx, s.version, other)
	if err != nil || !s.owned(c) {
		add(CodeObjectNotOwn, field, allowOwn(nil), "%s", notOwn)

		return nil
	}

	if found := s.hostAccess(c, nil); len(found) > 0 {
		add(CodeContainerHostAccess, field, nothingAllowed, "%s: the container %s has %s, which scope %s may not have: it was made outside YorvoGate, so recreate it through YorvoGate", what, other, strings.Join(found, ", "), s.scope.Name)

		return nil
	}

	return c
}

// hostAccess is what a container has, as Docker reports it, that reaches beyond the container and
// that create refuses: the settings that give a process in it the host's devices, namespaces, paths,
// capabilities or confinement, or another's container or volume. It reads Docker's own values for
// what was left unset (its default runtime and namespaces, its masked paths), so a container made
// with nothing set has none. Create refuses more (published ports, sysctls, a cgroup parent, log
// drivers, limits): those don't give what runs in the container more than its own, so they aren't
// checked here. Containers it joins are checked too (seen: those already checked).
func (s *scoped) hostAccess(c *object, seen map[string]bool) []string {
	if c == nil || c.inspection == nil || c.inspection.HostConfig == nil {
		return []string{"a configuration Docker didn't report"}
	}

	if seen == nil {
		seen = map[string]bool{}
	}

	seen[string(c.ID)] = true

	h := c.inspection.HostConfig
	p := s.policy

	var found []string

	note := func(format string, args ...any) { found = append(found, fmt.Sprintf(format, args...)) }

	if h.Privileged {
		note("Privileged")
	}

	if len(h.Devices) > 0 || len(h.DeviceRequests) > 0 || len(h.DeviceCgroupRules) > 0 {
		note("devices")
	}

	for _, n := range []struct {
		name string
		host bool
	}{{"PidMode", h.PidMode.IsHost()}, {"IpcMode", h.IpcMode.IsHost()}, {"NetworkMode", h.NetworkMode.IsHost()}, {"UTSMode", h.UTSMode.IsHost()}, {"UsernsMode", h.UsernsMode.IsHost()}, {"CgroupnsMode", h.CgroupnsMode.IsHost()}} {
		if n.host {
			note("%s host", n.name)
		}
	}

	joins := []struct{ field, other string }{
		{"PidMode", h.PidMode.Container()},
		{"IpcMode", h.IpcMode.Container()},
		{"NetworkMode", h.NetworkMode.ConnectedContainer()},
	}
	for _, from := range h.VolumesFrom {
		other, _, _ := strings.Cut(from, ":")
		joins = append(joins, struct{ field, other string }{"VolumesFrom", other})
	}

	for _, j := range joins {
		if j.other == "" {
			continue
		}

		o, err := s.docker.Container(s.ctx, s.version, j.other)

		switch {
		case err != nil || !s.owned(o):
			note("%s container:%s, which isn't one of its own", j.field, j.other)
		case seen[string(o.ID)]:
		default:
			if more := s.hostAccess(o, seen); len(more) > 0 {
				note("%s container:%s, which has %s", j.field, j.other, strings.Join(more, ", "))
			}
		}
	}

	// A capability a person may approve here is held in the container's own namespaces: one that has it
	// (approved, or given by the orchestrator) reaches nothing of the host's through it
	for _, c := range h.CapAdd {
		if name := strings.TrimPrefix(strings.ToUpper(c), "CAP_"); !slices.Contains(p.Capabilities, name) && !slices.Contains(s.approvable, name) {
			note("the capability %s", name)
		}
	}

	for _, o := range h.SecurityOpt {
		if !slices.Contains(noNewPrivileges, o) && !slices.Contains(p.SecurityOptions, o) && o != "seccomp=builtin" {
			note("the security option %s", o)
		}
	}

	if h.Runtime != "" && h.Runtime != s.daemon.runtime && !slices.Contains(p.Runtimes, h.Runtime) {
		note("the runtime %s", h.Runtime)
	}

	// Docker fills in its masked and read-only paths when they're left unset; empty, the host's /proc
	// and /sys files are open to the container (systempaths=unconfined)
	if len(h.MaskedPaths) == 0 || len(h.ReadonlyPaths) == 0 {
		note("the host's /proc and /sys paths unmasked")
	}

	if !plainLocal(h.VolumeDriver, nil) {
		note("the volume driver %s", h.VolumeDriver)
	}

	for _, b := range h.Binds {
		source, _, _ := strings.Cut(b, ":")
		if strings.HasPrefix(source, "/") {
			note("a bind mount of %s", source)
		} else if _, err := s.volumeSource(source); err != nil {
			note("a mount of the volume %s (%v)", source, err)
		}
	}

	for _, m := range h.Mounts {
		switch {
		case m.Type == mount.TypeTmpfs:
		case m.Type != mount.TypeVolume:
			note("a %s mount of %s", m.Type, m.Source)
		case m.VolumeOptions != nil && m.VolumeOptions.DriverConfig != nil && !plainLocal(m.VolumeOptions.DriverConfig.Name, m.VolumeOptions.DriverConfig.Options):
			note("a mount of the volume %s with driver options", m.Source)
		case m.Source != "":
			if _, err := s.volumeSource(m.Source); err != nil {
				note("a mount of the volume %s (%v)", m.Source, err)
			}
		}
	}

	return found
}
