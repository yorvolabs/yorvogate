package gate

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/moby/moby/api/types/container"
)

// Effects are what an asked request would do, decoded from what the gate would forward (the checked
// Docker type), never from the client's bytes: what it asks beyond the listener's policy, and the
// rest of what it does, by count and kind. Never an environment, a command, an entrypoint, a label's
// value or a registry's credentials.
type Effects struct {
	Asks    []Effect      `json:"asks"`
	Context EffectContext `json:"context"`
	Summary string        `json:"summary"`
}

// Effect is one thing a request asks beyond the listener's policy.
type Effect struct {
	// What kind: capability.add, limit.memory, limit.pids, registry.pull
	Kind string `json:"kind"`
	// What's asked (a capability, a number of bytes or processes, a registry)
	Value string `json:"value"`
	// Where it is in the request
	Field string `json:"field"`
	// What the listener's policy allows there, without approval
	Policy string `json:"policy"`
}

// EffectContext is the rest of what a request does: the same fields for every ask of its endpoint.
type EffectContext struct {
	Container string   `json:"container,omitempty"`
	Image     string   `json:"image,omitempty"`
	Networks  []string `json:"networks,omitempty"`
	Mounts    *int     `json:"mounts,omitempty"`
	Memory    int64    `json:"memory,omitempty"`
	Pids      int64    `json:"pids,omitempty"`
	Registry  string   `json:"registry,omitempty"`
	Platform  string   `json:"platform,omitempty"`
	// Whether it reaches the host: always false, since a request that does is refused, never asked
	HostAccess bool `json:"host_access"`
}

// The kinds of effect, one for each thing a listener may make approvable.
const (
	effectCapability = "capability.add"
	effectMemory     = "limit.memory"
	effectPids       = "limit.pids"
	effectRegistry   = "registry.pull"
)

// effectKinds are every kind, for the test that each has a renderer.
var effectKinds = []string{effectCapability, effectMemory, effectPids, effectRegistry}

// effects decodes what a request asks of its listener's own policy (s's base policy: the listener's,
// not widened) from what it would forward.
func (s *scoped) effects(base *scoped, forwarded []byte) (Effects, error) {
	var e Effects

	switch s.req.Endpoint.Name {
	case "container.create":
		var req container.CreateRequest
		if err := json.Unmarshal(forwarded, &req); err != nil {
			return e, err
		}

		e.Context.Container = s.query.Get("name")
		e.Context.Image = req.Image

		if req.HostConfig != nil {
			h := req.HostConfig

			for i, c := range h.CapAdd {
				name := strings.TrimPrefix(strings.ToUpper(c), "CAP_")
				if !slices.Contains(base.policy.Capabilities, name) {
					e.Asks = append(e.Asks, Effect{Kind: effectCapability, Value: name, Field: index("HostConfig.CapAdd", i), Policy: "capabilities allowed: " + list(base.policy.Capabilities)})
				}
			}

			e.Asks = append(e.Asks, limitEffects(base, h.Resources, "HostConfig.")...)
			e.Context.Memory = h.Memory

			if h.PidsLimit != nil {
				e.Context.Pids = *h.PidsLimit
			}

			if h.NetworkMode != "" {
				e.Context.Networks = append(e.Context.Networks, string(h.NetworkMode))
			}

			mounts := len(h.Mounts) + len(h.Binds)
			e.Context.Mounts = &mounts
		}

		if req.NetworkingConfig != nil {
			for name := range req.NetworkingConfig.EndpointsConfig {
				if !slices.Contains(e.Context.Networks, name) {
					e.Context.Networks = append(e.Context.Networks, name)
				}
			}
		}

		slices.Sort(e.Context.Networks)

		if e.Context.Mounts != nil {
			*e.Context.Mounts += len(req.Volumes)
		}
	case "container.update":
		var req container.UpdateConfig
		if err := json.Unmarshal(forwarded, &req); err != nil {
			return e, err
		}

		if s.target != nil {
			e.Context.Container = strings.TrimPrefix(s.target.Name, "/")
		}

		e.Asks = limitEffects(base, req.Resources, "")
		e.Context.Memory = req.Memory

		if req.PidsLimit != nil {
			e.Context.Pids = *req.PidsLimit
		}
	case "image.create":
		from := s.query.Get("fromImage")
		registry := ReferenceRegistry(from)

		e.Context.Image = from
		if tag := s.query.Get("tag"); tag != "" {
			e.Context.Image += ":" + tag
		}

		e.Context.Registry, e.Context.Platform = registry, s.query.Get("platform")

		if !base.pulls.Allows(registry) {
			e.Asks = append(e.Asks, Effect{Kind: effectRegistry, Value: registry, Field: "fromImage", Policy: "registries allowed: " + base.pulls.RegistryList()})
		}
	default:
		return e, fmt.Errorf("%s is never asked", s.req.Endpoint.Name)
	}

	if len(e.Asks) == 0 {
		return e, fmt.Errorf("%s asks nothing beyond the policy", s.req.Endpoint.Name)
	}

	e.Summary = summary(s.scope.Name, s.req.Endpoint.Name, e)

	// A person is asked only about what they'd read as it is
	c := e.Context
	for _, name := range append([]string{c.Container, c.Image, c.Registry, c.Platform}, c.Networks...) {
		if !plain(name) {
			return e, fmt.Errorf("%s: a name in it doesn't show as it is", s.req.Endpoint.Name)
		}
	}

	if Shown(e.Summary, maxText) != e.Summary {
		return e, fmt.Errorf("%s: what it does is too long to show", s.req.Endpoint.Name)
	}

	return e, nil
}

// limitEffects are the limits a container's resources ask beyond the listener's own.
func limitEffects(base *scoped, r container.Resources, prefix string) []Effect {
	var asks []Effect

	p := base.policy
	if p.MaxMemory > 0 && r.Memory > p.MaxMemory {
		asks = append(asks, Effect{Kind: effectMemory, Value: fmt.Sprint(r.Memory), Field: prefix + "Memory", Policy: fmt.Sprintf("up to %d bytes", p.MaxMemory)})
	}

	if p.MaxPids > 0 && r.PidsLimit != nil && *r.PidsLimit > p.MaxPids {
		asks = append(asks, Effect{Kind: effectPids, Value: fmt.Sprint(*r.PidsLimit), Field: prefix + "PidsLimit", Policy: fmt.Sprintf("up to %d", p.MaxPids)})
	}

	return asks
}

// summary says an ask's effects in one sentence, for a person.
func summary(scope, endpoint string, e Effects) string {
	var asks []string

	for _, a := range e.Asks {
		switch a.Kind {
		case effectCapability:
			asks = append(asks, "the capability "+a.Value)
		case effectMemory:
			asks = append(asks, "a memory limit of "+a.Value+" bytes")
		case effectPids:
			asks = append(asks, "a process limit of "+a.Value)
		case effectRegistry:
			asks = append(asks, "a pull from the registry "+a.Value)
		}
	}

	what := strings.Join(asks, ", ")
	c := e.Context

	switch endpoint {
	case "container.create":
		s := fmt.Sprintf("Creates the container %s of scope %s (image %s), with %s.", orUnnamed(c.Container), scope, c.Image, what)

		mounts := 0
		if c.Mounts != nil {
			mounts = *c.Mounts
		}

		networks := "Docker's default network"
		if len(c.Networks) > 0 {
			networks = "networks " + strings.Join(c.Networks, ", ")
		}

		return s + fmt.Sprintf(" No host access; %d mounts of its own; %s.", mounts, networks)
	case "container.update":
		return fmt.Sprintf("Updates the container %s of scope %s to %s. No host access.", orUnnamed(c.Container), scope, what)
	default:
		return fmt.Sprintf("Pulls the image %s for scope %s: %s.", c.Image, scope, what)
	}
}

func orUnnamed(name string) string {
	if name == "" {
		return "(unnamed)"
	}

	return name
}
