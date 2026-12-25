package gate

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/yorvolabs/yorvogate/internal/scope"
)

// What a container may have on a network is written when it's created or connected, and Docker applies
// it when the container starts: until its first start Docker keeps a network's name, and looks it up
// then. In between, the name can become another scope's network, and the scope can lose a shared
// network, an alias or a name. So the rule is checked at both ends: endpoint (create, connect) and
// stillAllowed (start, restart, unpause) decide on a shared network with the one onShared.

// attachment is what a container has, or asks for, on a network.
type attachment struct {
	aliases   []string
	addresses []netip.Addr // IPv4, IPv6, then link-local ones
}

// requested are the addresses an endpoint asks for, never the ones Docker assigned it.
func requested(c *network.EndpointIPAMConfig) []netip.Addr {
	if c == nil {
		return nil
	}

	return append([]netip.Addr{c.IPv4Address, c.IPv6Address}, c.LinkLocalIPs...)
}

// sharedFault is one thing an attachment has on a shared network that its scope may not.
type sharedFault struct {
	field string   // where in an endpoint's settings
	may   []string // what the scope has there
	text  string
}

// onShared is what an attachment has on a shared network beyond the aliases and addresses its scope has
// there now.
func onShared(name string, shared scope.Network, a attachment) []sharedFault {
	var found []sharedFault

	// As Docker's DNS keeps it: "WEB" is the scope's "web", "web." another name
	for i, asked := range a.aliases {
		alias, ok := scope.NormaliseAlias(asked)

		switch {
		case !ok:
			found = append(found, sharedFault{index("Aliases", i), shared.Aliases, fmt.Sprintf("the alias %q on the shared network %s isn't a name as Docker's DNS keeps it (ASCII, no trailing dot)", asked, name)})
		case !slices.Contains(shared.Aliases, alias):
			found = append(found, sharedFault{index("Aliases", i), shared.Aliases, fmt.Sprintf("the alias %q on the shared network %s isn't one of its own", asked, name)})
		}
	}

	for i, ip := range a.addresses {
		field := [...]string{"IPv4Address", "IPv6Address"}[min(i, 1)]
		if i >= 2 {
			field = index("LinkLocalIPs", i-2)
		}

		if ip.IsValid() && !slices.Contains(shared.Addresses, ip.String()) {
			found = append(found, sharedFault{"IPAMConfig." + field, shared.Addresses, fmt.Sprintf("the address %s on the shared network %s isn't one of its own", ip, name)})
		}
	}

	return found
}

// nameOn tells whether a container's own name may be one of its DNS names on a network: free on the
// scope's own; on a shared one, a name the scope could give a container, or one of its aliases there.
func (s *scoped) nameOn(name, network string) bool {
	shared, isShared := s.scope.Networks[network]
	if !isShared || s.scope.NamesContainer(name) {
		return true
	}

	alias, ok := scope.NormaliseAlias(name)

	return ok && slices.Contains(shared.Aliases, alias)
}

// joins are the networks Docker puts a container on when it starts (lookedUp tells how it finds each).
// It's the one its NetworkMode names only when it has none (moby, daemon/container_operations.go,
// allocateNetwork): a container disconnected from its first network doesn't go back to it.
func joins(c *container.InspectResponse) map[string]*network.EndpointSettings {
	if c.NetworkSettings != nil && len(c.NetworkSettings.Networks) > 0 {
		return c.NetworkSettings.Networks
	}

	mode := string(c.HostConfig.NetworkMode)
	if mode == "" || mode == "default" {
		mode = "bridge"
	}

	return map[string]*network.EndpointSettings{mode: nil}
}

// lookedUp is how Docker finds one of a container's networks: by the ID it has, else by its name. Its
// own (bridge, host) are found by name even so, since their IDs can change when it restarts (moby,
// daemon/container_operations.go, getNetworkID).
func lookedUp(name string, e *network.EndpointSettings) string {
	if e != nil && e.NetworkID != "" && container.NetworkMode(name).IsUserDefined() {
		return e.NetworkID
	}

	return name
}

// networked is the container whose networks a container has: itself, or the one whose network namespace
// it joins (as many deep as Docker lets them go).
func networked(ctx context.Context, d *Docker, version string, c *container.InspectResponse) (*container.InspectResponse, error) {
	for range 8 {
		if c == nil || c.HostConfig == nil {
			return nil, fmt.Errorf("its configuration couldn't be read")
		}

		if !c.HostConfig.NetworkMode.IsContainer() {
			return c, nil
		}

		other := c.HostConfig.NetworkMode.ConnectedContainer()

		o, err := d.Container(ctx, version, other)
		if err != nil {
			return nil, err
		}

		if o == nil {
			return nil, fmt.Errorf("the container %s whose network it joins isn't there", other)
		}

		c = o.inspection
	}

	return nil, fmt.Errorf("it joins another container's network, too many deep")
}

// withdrawn is what a container has on its networks that its scope may not have now, in order: a
// network that is gone or another's, a shared one it no longer names, or an alias, an address or a name
// there that isn't its own. Each is told by its name on the container only, so a network that's gone
// reads the same as one that's another's.
func (s *scoped) withdrawn(c *object) ([]string, error) {
	on, err := networked(s.ctx, s.docker, s.version, c.inspection)
	if err != nil {
		return nil, err
	}

	if on.HostConfig.NetworkMode.IsNone() {
		return nil, nil
	}

	var found []string

	all := joins(on)

	for _, name := range slices.Sorted(maps.Keys(all)) {
		e := all[name]

		n, err := s.docker.Network(s.ctx, s.version, lookedUp(name, e))
		if err != nil {
			return nil, err
		}

		if n != nil {
			if shared, ok := s.scope.Networks[n.Name]; ok && !s.scope.OwnedByAnother(n.Labels) {
				found = append(found, s.keptOn(n.Name, shared, on, e)...)

				continue
			}
		}

		// One it has only by its name is found by that name again: a name another scope's prefix covers
		// may be that scope's network by then
		byName := lookedUp(name, e) == name
		if n == nil || !s.scope.OwnsAlone(n.Labels) || (byName && s.scope.NamesAnothers(n.Name)) {
			found = append(found, fmt.Sprintf("the network %s, which isn't one of its own, nor a shared one it may join", name))
		}
	}

	return found, nil
}

// keptOn is what a container has on a shared network its scope names, beyond what it may have there.
func (s *scoped) keptOn(name string, shared scope.Network, c *container.InspectResponse, e *network.EndpointSettings) []string {
	if c.Config == nil {
		return []string{fmt.Sprintf("a hostname on the shared network %s that Docker didn't report", name)}
	}

	var a attachment

	if e != nil {
		a.addresses = requested(e.IPAMConfig)

		// Below API 1.45, Docker lists the container's short ID and hostname with its aliases: the first
		// is its own, and the second is checked below
		for _, alias := range e.Aliases {
			if alias != c.Config.Hostname && (len(c.ID) < 12 || alias != c.ID[:12]) {
				a.aliases = append(a.aliases, alias)
			}
		}
	}

	var found []string
	for _, f := range onShared(name, shared, a) {
		found = append(found, f.text)
	}

	if !s.hostnameOn(c.Config.Hostname, c.ID, name) {
		found = append(found, fmt.Sprintf("the hostname %q on the shared network %s isn't one of its names or aliases there", c.Config.Hostname, name))
	}

	if own := strings.TrimPrefix(c.Name, "/"); !s.nameOn(own, name) {
		found = append(found, fmt.Sprintf("the container's name %q on the shared network %s isn't one of its names or aliases there", own, name))
	}

	return found
}

// stillAllowed refuses to start a container that would be on a network, or have a name or address
// there, that its scope may not have now.
func (s *scoped) stillAllowed(c *object) error {
	if s.does.starts == no {
		return nil
	}

	found, err := s.withdrawn(c)
	if err != nil {
		return refuse(http.StatusForbidden, CodeNetwork, at(inPath, "id"), nothingAllowed, "%s: the networks of the container %s couldn't be checked: %v", s.req.Endpoint.Name, c.Name, err)
	}

	if len(found) > 0 {
		return refuse(http.StatusForbidden, CodeNetwork, at(inPath, "id"), s.joinable(), "%s: the container %s has what scope %s may not have now: %s: recreate it", s.req.Endpoint.Name, c.Name, s.scope.Name, strings.Join(found, "; "))
	}

	return nil
}
