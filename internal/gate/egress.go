package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/moby/moby/api/types/container"
)

// A scope with "egress": "none" (its own, or its listener's containers.egress) keeps its containers off
// every network with a way out. A container reaches outside as soon as one of its networks has a
// gateway, and the resolver forwards outside names only then (moby 29.9.2,
// daemon/libnetwork/sandbox_dns_unix.go:60-66, resolver.go:518-525). So every network its containers
// and builders join, its own or shared, must be internal. The way out, when there's one, is a proxy
// the orchestrator puts on a shared internal network. Internal is set when a network is created and
// never changes, so a network is checked when it's joined; and what was made before the setting is
// checked each time a container runs code (start, restart, unpause, attach, exec).

// egressFree tells whether the scope's containers may join only internal networks.
func (s *scoped) egressFree() bool {
	return s.scope.Egress == "none" || s.policy.Egress == "none"
}

// external names the networks of a container that aren't internal: its own, or, in another
// container's network namespace, that one's.
func external(ctx context.Context, d *Docker, version string, c *container.InspectResponse) ([]string, error) {
	c, err := networked(ctx, d, version, c)
	if err != nil {
		return nil, err
	}

	if c.HostConfig.NetworkMode.IsNone() {
		return nil, nil
	}

	var outside []string

	for name, e := range joins(c) {
		n, err := d.Network(ctx, version, lookedUp(name, e))
		if err != nil {
			return nil, err
		}

		if n == nil || !n.Internal {
			outside = append(outside, name)
		}
	}

	slices.Sort(outside)

	return outside, nil
}

// runsInside checks a container an egress-free scope runs code in: all its networks are internal.
// Disconnecting it from the others, or recreating it, is the way to run it again.
func (s *scoped) runsInside(c *object, builder bool) error {
	if !s.egressFree() || builder || s.does.runs == no {
		return nil
	}

	outside, err := external(s.ctx, s.docker, s.version, c.inspection)
	if err != nil {
		return err
	}

	if len(outside) > 0 {
		return refuse(http.StatusForbidden, CodeEgress, at(inPath, "id"), nothingAllowed, "%s: the container %s is on a network that isn't internal (%s; egress: none): disconnect it, or recreate the container", s.req.Endpoint.Name, c.Name, strings.Join(outside, ", "))
	}

	return nil
}

// EgressLeaks names a scope's running containers that are on a network that isn't internal, each
// with those networks: what turning "egress": "none" on doesn't stop, until they're disconnected or
// recreated.
func EgressLeaks(ctx context.Context, d *Docker, version, label, value string) ([]string, error) {
	filters, _ := json.Marshal(map[string][]string{"label": {label + "=" + value}, "status": {"running"}})

	var running []string

	if err := d.list(ctx, version, "container", string(filters), nil, func(o listed) { running = append(running, o.ID) }); err != nil {
		return nil, err
	}

	var (
		leaks     []string
		unchecked []error
	)

	for _, id := range running {
		c, err := d.Container(ctx, version, id)

		switch {
		case err != nil:
			unchecked = append(unchecked, fmt.Errorf("container %s: %w", id, err))

			continue
		case c == nil:
			// Gone since the list: it runs no more
			continue
		}

		outside, err := external(ctx, d, version, c.inspection)
		if err != nil {
			unchecked = append(unchecked, fmt.Errorf("the networks of container %s: %w", c.Name, err))

			continue
		}

		if len(outside) > 0 {
			leaks = append(leaks, fmt.Sprintf("%s (%s)", c.Name, strings.Join(outside, ", ")))
		}
	}

	slices.Sort(leaks)

	return leaks, errors.Join(unchecked...)
}
