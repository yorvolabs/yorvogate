package gate

import (
	"encoding/json"
	"errors"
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

	// So does its name, which may be older than a prefix another scope has now
	if !s.nameOn(c.Name, network) {
		add(CodeNetwork, at(inBody, "Container"), allowPrefixed(s.scope.Prefixes), "the container's name %q would be a DNS name on the shared network %s, and isn't one of scope %s's names, nor one of its aliases there", c.Name, network, s.scope.Name)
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

// reachable refuses an endpoint that reaches into one of the scope's containers that has something
// the scope may not have: its owner label says whose it is, not that YorvoGate made it. One made
// outside YorvoGate (by an orchestrator, or before the scope existed) may have the host's namespaces,
// devices or paths, and running code in it would give them to the scope.
func (s *scoped) reachable(c *object) error {
	if s.does.reaches == no {
		return nil
	}

	if found := s.hostAccess(c, nil); len(found) > 0 {
		return refuse(http.StatusForbidden, CodeContainerHostAccess, at(inPath, "id"), nothingAllowed, "%s: the container %s has %s, which scope %s may not have: recreate it through YorvoGate", s.req.Endpoint.Name, strings.TrimPrefix(c.Name, "/"), strings.Join(found, ", "), s.scope.Name)
	}

	return nil
}

// joined checks a container that a new one joins (its PID, IPC or network namespace, or its volumes):
// one of the scope's own, with nothing the scope may not have; nil (and a problem added) otherwise.
// notOwn is what it says of one that isn't the scope's.
func (s *scoped) joined(other string, field where, what, notOwn string, add adder) *object {
	c, err := s.namedContainer(other)
	if err != nil || !s.owned(c) {
		add(CodeObjectNotOwn, field, allowOwn(nil), "%s%s", notOwn, tooShort(other))

		return nil
	}

	if found := s.hostAccess(c, nil); len(found) > 0 {
		add(CodeContainerHostAccess, field, nothingAllowed, "%s: the container %s has %s, which scope %s may not have: recreate it through YorvoGate", what, other, strings.Join(found, ", "), s.scope.Name)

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
// checked here, nor are Docker's default capabilities and a missing no-new-privileges, which every
// container made elsewhere has (docs/configuration.md says so). Its networks are checked when it starts
// (attached.go). Containers it joins are checked too (seen: those already checked). A test holds this to
// every field of Docker's HostConfig.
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

	for _, p := range powers(h, append([]string{s.daemon.runtime}, p.Runtimes...)) {
		found = append(found, p.own)
	}

	joins := []struct{ field, other string }{
		{"PidMode", h.PidMode.Container()},
		{"IpcMode", h.IpcMode.Container()},
		{"NetworkMode", h.NetworkMode.ConnectedContainer()},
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

	// Docker fills in its masked and read-only paths when they're left unset. Without one of them, the
	// host's /proc and /sys files are open to the container (systempaths=unconfined, or a list of its own)
	if missing := append(without(h.MaskedPaths, maskedAlways), without(h.ReadonlyPaths, readonlyAlways)...); len(missing) > 0 {
		note("the host's /proc and /sys paths unmasked (%s)", strings.Join(missing, ", "))
	}

	if !plainLocal(h.VolumeDriver, nil) {
		note("the volume driver %s", h.VolumeDriver)
	}

	return append(found, s.mounted(c.inspection)...)
}

// power is a setting that gives a container the host, or another container, whoever it's for: as a refusal
// says it of a scope's own container, and of a builder.
type power struct{ own, builder string }

// powers are those a container has: what neither a scope's own container nor a builder may, so both are
// held to one list. runtimes are those it may run under, Docker's default among them.
func powers(h *container.HostConfig, runtimes []string) []power {
	var found []power

	has := func(yes bool, own, builder string) {
		if yes {
			found = append(found, power{own, builder})
		}
	}

	has(h.Privileged, "Privileged", "it's privileged")
	has(len(h.Devices) > 0 || len(h.DeviceRequests) > 0 || len(h.DeviceCgroupRules) > 0, "devices", "it has devices")

	const namespaces = "it shares the host's namespaces"

	has(h.PidMode.IsHost(), "PidMode host", namespaces)
	has(h.IpcMode.IsHost(), "IpcMode host", namespaces)
	has(h.NetworkMode.IsHost(), "NetworkMode host", namespaces)
	has(h.UTSMode.IsHost(), "UTSMode host", namespaces)
	has(h.UsernsMode.IsHost(), "UsernsMode host", namespaces)
	has(h.CgroupnsMode.IsHost(), "CgroupnsMode host", namespaces)
	// Another container's address, and its environment
	has(len(h.Links) > 0, "legacy links", "it has legacy links")
	has(h.Cgroup != "", "the cgroup "+string(h.Cgroup), "it's in another container's cgroup")
	has(h.Runtime != "" && !slices.Contains(runtimes, h.Runtime), "the runtime "+h.Runtime, "it runs under "+h.Runtime+", which isn't Docker's default runtime nor one of the listener's")
	// Runtimes read them, and some give the host for one
	has(len(h.Annotations) > 0, "annotations for its runtime", "it has annotations for its runtime")

	return found
}

// Paths every Docker since 19.03 masks, or makes read-only, in a container left to its defaults. Later
// ones mask more (/sys/devices/virtual/powercap since 20.10), but a container keeps the list it was made
// with: it's held to these, not to its Docker's own list, so one made before an update still passes.
var (
	maskedAlways   = []string{"/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/sched_debug", "/proc/scsi", "/proc/timer_list", "/proc/timer_stats", "/sys/firmware"}
	readonlyAlways = []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"}
)

// without are the wanted paths that aren't among the ones there.
func without(there, wanted []string) []string {
	return slices.DeleteFunc(slices.Clone(wanted), func(p string) bool { return slices.Contains(there, p) })
}

// mounted is what a container mounts that its scope may not have. It's decided on the mounts Docker
// reports the container has, whose volumes it keeps while the container is there, never by looking up
// again what the create named (a volume, or a container in VolumesFrom): the scope can remove that and
// make another with its name.
func (s *scoped) mounted(c *container.InspectResponse) []string {
	asked := len(c.HostConfig.Binds)
	for _, m := range c.HostConfig.Mounts {
		if m.Type != mount.TypeTmpfs {
			asked++
		}
	}

	if asked > 0 && len(c.Mounts) == 0 {
		return []string{"mounts Docker didn't report"}
	}

	var found []string

	seen := map[string]bool{}

	for _, m := range c.Mounts {
		switch {
		case m.Type == mount.TypeTmpfs:
		case m.Type != mount.TypeVolume:
			found = append(found, fmt.Sprintf("a %s mount of %s", m.Type, m.Source))
		case !seen[m.Name]:
			seen[m.Name] = true

			if err := s.keepsVolume(m.Name); err != nil {
				found = append(found, fmt.Sprintf("a mount of the volume %s (%v)", m.Name, err))
			}
		}
	}

	return found
}

// keepsVolume tells why a container of the scope's may not have a volume it mounts: nil for a plain
// local one that's the scope's by its label, or that has no owner's label and only the scope's own
// containers mount (an image's VOLUME makes such a volume, and so did docker run -v name:/path before
// YorvoGate labeled it). Its name isn't a condition: one the scope made keeps being its own when
// another scope's prefix covers the name later.
func (s *scoped) keepsVolume(name string) error {
	v, err := s.docker.Volume(s.ctx, s.version, name)

	switch {
	case err != nil:
		return err
	case v == nil:
		return errors.New("it isn't there")
	case !plainLocal(v.Driver, v.Options):
		return errors.New("it has driver options that could bind a host path")
	case s.scope.OwnsAlone(v.Labels):
		return nil
	case s.scope.OtherOwner(v.Labels) != "":
		return errors.New("it isn't its own")
	}

	filters, err := json.Marshal(map[string][]string{"volume": {name}})
	if err != nil {
		return err
	}

	users, others := 0, 0

	err = s.docker.list(s.ctx, s.version, "container", string(filters), s.large, func(o listed) {
		users++

		if !s.scope.OwnsAlone(o.Labels) {
			others++
		}
	})

	switch {
	case err != nil:
		return err
	case users == 0 || others > 0:
		return errors.New("it has no owner's label, and not only its own containers mount it")
	}

	return nil
}
