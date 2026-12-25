package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

// A scope's names are those under its prefixes that no longer prefix of another scope's claims. A
// name under its prefixes can still be another owner's object, made before the scope's file was
// valid: by a scope with a shorter prefix while this one didn't exist (a nested sibling, jane
// creating jane-shop-web-1 before site jane-shop), or by one that was removed. Once the scope's file
// is valid, no other scope can make such a name (it's the longest prefix's), so what's there then is
// all there is: it's listed (taken) for the operator, and the scope's own create of that name is
// refused, saying so but not whose (another's objects are answered as ones that aren't there).

// Taken is a name under a scope's prefixes that another owner's object has.
type Taken struct {
	Kind  string `json:"kind"` // container, network or volume; hostname or alias of another's container
	Name  string `json:"name"`
	Owner string `json:"owner"` // "scope <name>", or "<label>=<value>" of an owner no scope has now
	// A hostname's or an alias's: the shared network whose DNS answers it
	Network string `json:"network,omitempty"`
}

// Withdrawn is one of a scope's containers with something the scope may not have now: it's refused a
// start, and while it runs, it keeps it.
type Withdrawn struct {
	Container string   `json:"container"`
	Has       []string `json:"has"`
}

// TakenFrom lists what's taken under a scope's prefixes, as Docker has it now.
func TakenFrom(ctx context.Context, d *Docker, version string, s *scope.Scope) ([]Taken, error) {
	var taken []Taken

	note := func(kind, name string, labels map[string]string) {
		name = strings.TrimPrefix(name, "/")
		if !named(s, name) || s.Builds(name) {
			return
		}

		if owner := s.OtherOwner(labels); owner != "" {
			taken = append(taken, Taken{Kind: kind, Name: name, Owner: owner})
		}
	}

	for _, kind := range []string{"container", "network", "volume"} {
		err := d.list(ctx, version, kind, "", nil, func(o listed) {
			if kind != "container" {
				note(kind, o.Name, o.Labels)

				return
			}

			for _, n := range o.Names {
				note(kind, n, o.Labels)
			}
		})
		if err != nil {
			return nil, err
		}
	}

	answering, err := answeringFor(ctx, d, version, s)
	if err != nil {
		return nil, err
	}

	taken = append(taken, answering...)

	slices.SortFunc(taken, func(a, b Taken) int {
		return strings.Compare(a.Kind+" "+a.Name+" "+a.Network, b.Kind+" "+b.Name+" "+b.Network)
	})

	return taken, nil
}

// named tells whether a name is the scope's in any case: Docker's DNS doesn't tell cases apart.
func named(s *scope.Scope, name string) bool { return s.Names(strings.ToLower(name)) }

// answeringFor are the hostnames and aliases under the scope's prefixes that other owners' containers
// have on its shared networks, stopped containers included: Docker's DNS answers with them there.
func answeringFor(ctx context.Context, d *Docker, version string, s *scope.Scope) ([]Taken, error) {
	var found []Taken

	for _, network := range slices.Sorted(maps.Keys(s.Networks)) {
		filters, err := json.Marshal(map[string][]string{"network": {network}})
		if err != nil {
			return nil, err
		}

		var others []string

		err = d.list(ctx, version, "container", string(filters), nil, func(o listed) {
			if s.OtherOwner(o.Labels) != "" {
				others = append(others, o.ID)
			}
		})
		if err != nil {
			return nil, err
		}

		for _, id := range others {
			c, err := d.Container(ctx, version, id)
			if err != nil {
				return nil, err
			}

			// Gone since the list
			if c == nil || c.inspection.Config == nil {
				continue
			}

			hostname, owner := c.inspection.Config.Hostname, s.OtherOwner(c.Labels)
			if named(s, hostname) {
				found = append(found, Taken{Kind: "hostname", Name: hostname, Owner: owner, Network: network})
			}

			if c.inspection.NetworkSettings == nil || c.inspection.NetworkSettings.Networks[network] == nil {
				continue
			}

			// Below API 1.45, Docker lists the hostname with the aliases
			for _, alias := range c.inspection.NetworkSettings.Networks[network].Aliases {
				if alias != hostname && named(s, alias) {
					found = append(found, Taken{Kind: "alias", Name: alias, Owner: owner, Network: network})
				}
			}
		}
	}

	return found, nil
}

// WithdrawnFrom lists the scope's containers, stopped ones included, that have on their networks what
// the scope may not have now.
func WithdrawnFrom(ctx context.Context, d *Docker, version string, scope *scope.Scope) ([]Withdrawn, error) {
	var own []string

	err := d.labeled(ctx, version, "container", scope.Owner.Key, scope.Owner.Value, nil, func(o listed) {
		if scope.OwnsAlone(o.Labels) {
			own = append(own, o.ID)
		}
	})
	if err != nil {
		return nil, err
	}

	s := &scoped{ctx: ctx, docker: d, version: version, scope: scope}

	var found []Withdrawn

	for _, id := range own {
		c, err := d.Container(ctx, version, id)
		if err != nil {
			return nil, err
		}

		// Gone since the list
		if c == nil {
			continue
		}

		// One that joins a container that's gone, say: it isn't started either
		has, err := s.withdrawn(c)
		if err != nil {
			has = []string{"networks that couldn't be checked: " + err.Error()}
		}

		if len(has) > 0 {
			found = append(found, Withdrawn{Container: c.Name, Has: has})
		}
	}

	slices.SortFunc(found, func(a, b Withdrawn) int { return strings.Compare(a.Container, b.Container) })

	return found, nil
}

// warning is what check --docker says of a taken name.
func (t Taken) warning(s *scope.Scope) string {
	switch {
	case t.Network != "":
		return fmt.Sprintf("scope %s's name %q is the %s of a container of %s on the shared network %s: Docker's DNS answers it there with that container", s.Name, t.Name, t.Kind, t.Owner, t.Network)
	case !s.Names(t.Name):
		return fmt.Sprintf("scope %s's %s name %q is taken in another case by %s: Docker's DNS doesn't tell them apart", s.Name, t.Kind, t.Name, t.Owner)
	default:
		return fmt.Sprintf("scope %s's %s name %q is taken by %s: the scope can't create it", s.Name, t.Kind, t.Name, t.Owner)
	}
}

// notTaken refuses a scope's create of, or a rename to, a name another owner's object has, by its exact name.
func (s *scoped) notTaken(kind, name string, field where, lookup func(context.Context, string, string) (*object, error)) error {
	o, err := lookup(s.ctx, s.version, name)
	if err != nil {
		return err
	}

	if o == nil || strings.TrimPrefix(o.Name, "/") != name || s.owned(o) {
		return nil
	}

	return refuse(http.StatusConflict, CodeNameTaken, field, allowPrefixed(s.scope.Prefixes), "%s: the name %q is taken: another owner's %s had it before scope %s's file was valid (the operator sees whose in the scope's status)", s.req.Endpoint.Name, name, kind, s.scope.Name)
}

// TakenWarnings are check --docker's: every scoped listener's loaded scopes with taken names, and their
// containers with what was withdrawn.
func TakenWarnings(ctx context.Context, c *config.Config, registry *scope.Registry) []string {
	d := NewDocker(c.UpstreamSocket())
	lowest, _ := c.Versions()

	var warnings []string

	for _, l := range c.Listeners {
		if l.Mode != config.Scoped {
			continue
		}

		store := registry.Store(l.Name)
		names, _, err := store.Scopes()
		if err != nil {
			continue
		}

		for _, name := range names {
			s, err := store.Get(name)
			if err != nil {
				continue
			}

			taken, err := TakenFrom(ctx, d, lowest.String(), s)
			if err != nil {
				return append(warnings, fmt.Sprintf("taken names couldn't be listed: %v", err))
			}

			for _, t := range taken {
				warnings = append(warnings, l.Name+": "+t.warning(s))
			}

			withdrawn, err := WithdrawnFrom(ctx, d, lowest.String(), s)
			if err != nil {
				return append(warnings, fmt.Sprintf("what scopes' containers have on their networks couldn't be checked: %v", err))
			}

			for _, w := range withdrawn {
				warnings = append(warnings, fmt.Sprintf("%s: scope %s's container %s has what the scope may not have now (%s): it isn't started again: recreate it", l.Name, name, w.Container, strings.Join(w.Has, "; ")))
			}
		}
	}

	return warnings
}
