package gate

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/yorvolabs/yorvogate/internal/scope"
)

// Docker selects what a list or a prune is of by label, and matches an object that has the scope's
// owner label whatever others it has. An object another scope's owner label also marks is no scope's
// own (scope.OwnsAlone), so the label alone isn't enough here either: a list leaves it out of
// Docker's answer, and a prune has Docker skip it, or is refused.

// maxLoggedObjects is how many objects of another scope's too a line of the log names.
const maxLoggedObjects = 10

// ownerLabel is the scope's owner label as Docker's label filter takes it.
func (s *scoped) ownerLabel() string {
	return labelFilter(s.scope.Owner)
}

func labelFilter(l scope.Label) string {
	return l.Key + "=" + l.Value
}

// listOwn lists the scope's own containers or networks: Docker filters by its label, and what another
// scope's label also marks is left out of the answer.
func (s *scoped) listOwn() error {
	s.answerStream = s.ownFrom

	return s.filterOwn(nil)
}

// listOwnVolumes is listOwn for volumes, whose list is a field of Docker's answer.
func (s *scoped) listOwnVolumes() error {
	s.answerStream = s.ownVolumesFrom

	return s.filterOwn(nil)
}

// pruneOwn has Docker prune only what is the scope's own alone. Docker deletes by label, so what
// another scope's label also marks is looked up first, whatever filters came (they may hide one).
// When one label of another scope's is on all of those, Docker skips them by it ("label!"). It can't
// skip more: given several "label!", Docker skips only an object that has them all. Then nothing is
// pruned, and the operator removes them.
func (s *scoped) pruneOwn() error {
	kind, _, _ := strings.Cut(s.req.Endpoint.Name, ".")

	var (
		common []scope.Label
		names  []string
		total  int
	)

	err := s.docker.labeled(s.ctx, s.version, kind, s.scope.Owner.Key, s.scope.Owner.Value, s.large, func(o listed) {
		others := s.scope.OtherOwners(o.Labels)
		if len(others) == 0 {
			return
		}

		if total == 0 {
			common = others
		} else {
			common = slices.DeleteFunc(common, func(l scope.Label) bool { return !slices.Contains(others, l) })
		}

		if total++; len(names) < maxLoggedObjects {
			names = append(names, cut(o.Name, 128))
		}
	})
	if err != nil {
		return err
	}

	if total == 0 {
		return s.filterOwn(nil)
	}

	logged := []any{"other_owners_objects", names, "other_owners_total", total}

	var skip *scope.Label
	if len(common) > 0 {
		skip = &common[0]
	}

	err = s.filterOwn(func(filters map[string][]string) error {
		why := ""

		switch {
		case skip == nil:
			why = "no one label has Docker leave them all out"
		case len(filters["label!"]) > 0:
			why = "Docker can't leave it out beside the request's own label! filter"
		}

		if why != "" {
			r := refuse(http.StatusForbidden, CodeObjectNotOwn, at(inQuery, "filters"), nothingAllowed, "%s: a %s of scope %s's is also marked as another scope's, and %s: the operator must remove it", s.req.Endpoint.Name, kind, s.scope.Name, why)
			r.logged = logged

			return r
		}

		filters["label!"] = []string{labelFilter(*skip)}

		return nil
	})
	if err != nil {
		return err
	}

	s.logged = logged

	return nil
}

// filterOwn adds the scope's label to the request's filters, and what more does to them (when set).
func (s *scoped) filterOwn(more func(filters map[string][]string) error) error {
	filters := map[string][]string{}

	if given := s.query["filters"]; len(given) > 0 {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal([]byte(given[0]), &raw); err != nil {
			return refuse(http.StatusBadRequest, CodeQueryInvalid, at(inQuery, "filters"), nothingAllowed, "filters isn't JSON: %v", err)
		}

		for key, value := range raw {
			// Docker takes both {"label": ["a=b"]} and the older {"label": {"a=b": true}}.
			var values []string
			if err := json.Unmarshal(value, &values); err != nil {
				var set map[string]bool
				if err := json.Unmarshal(value, &set); err != nil {
					return refuse(http.StatusBadRequest, CodeQueryInvalid, at(inQuery, "filters"), nothingAllowed, "filters.%s isn't a list", key)
				}

				for v, on := range set {
					if on {
						values = append(values, v)
					}
				}
			}

			filters[strings.ToLower(key)] = append(filters[strings.ToLower(key)], values...)
		}
	}

	filters["label"] = append(filters["label"], s.ownerLabel())

	if more != nil {
		if err := more(filters); err != nil {
			return err
		}
	}

	encoded, err := json.Marshal(filters)
	if err != nil {
		return err
	}

	s.query.Set("filters", string(encoded))

	return nil
}

// ownFrom filters a container or network list's answer as it's read: what's the scope's own alone, as
// Docker wrote it.
func (s *scoped) ownFrom(ctx context.Context, r io.Reader, w io.Writer) error {
	kind, _, _ := strings.Cut(s.req.Endpoint.Name, ".")

	return newListReader(ctx, r, kind, maxEntry, failsList, s.large).filter(w, s.ownList)
}

// ownVolumesFrom is ownFrom for a volume list: an object whose Volumes are the list.
func (s *scoped) ownVolumesFrom(ctx context.Context, r io.Reader, w io.Writer) error {
	l := newListReader(ctx, r, "volume", maxEntry, failsList, s.large)
	before := "{"

	field := func(name string) error {
		key, err := json.Marshal(name)
		if err != nil {
			return err
		}

		_, err = io.WriteString(w, before+string(key)+":")
		before = ","

		return err
	}

	err := l.volumes(func(name string) error {
		if err := field(name); err != nil {
			return err
		}

		return l.filter(w, s.ownList)
	}, func(name string, value json.RawMessage) error {
		if err := field(name); err != nil {
			return err
		}

		_, err := w.Write(value)

		return err
	})
	if err != nil {
		return err
	}

	if before == "{" {
		_, err = io.WriteString(w, "{}")
	} else {
		_, err = io.WriteString(w, "}")
	}

	return err
}

// ownList keeps an entry of a list when it's the scope's own alone.
func (s *scoped) ownList(raw json.RawMessage) (json.RawMessage, error) {
	var o struct{ Labels map[string]string }
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, err
	}

	if !s.scope.OwnsAlone(o.Labels) {
		return nil, nil
	}

	return raw, nil
}
