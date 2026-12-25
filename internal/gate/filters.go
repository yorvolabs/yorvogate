package gate

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
)

// Docker reads some of a list's filters against every object of the host, before the scope's label or
// YorvoGate's own filtering leaves the others out: by its answer, a scope would learn of another's
// objects. So each filter Docker takes is decided on, by endpoint, and one that isn't here is refused
// (moby v2.0.0-beta.31; test/differential holds the table to Docker's own).

// filterKey is how a filter is decided on: why Docker reads it only against each object it lists, or
// what the gate has Docker get in place of its values.
type filterKey struct {
	why     string
	resolve func(s *scoped, values []string) ([]string, error)
}

func perObject(why string) filterKey { return filterKey{why: why} }

const ofEach = "compared with each object Docker lists, its own once filtered"

var pruneFilters = map[string]filterKey{"label": perObject(ofEach), "label!": perObject(ofEach), "until": perObject(ofEach)}

var filterKeys = map[string]map[string]filterKey{
	"container.list": {
		"annotation": perObject(ofEach), "exited": perObject(ofEach), "expose": perObject(ofEach), "health": perObject(ofEach),
		"is-task": perObject(ofEach), "isolation": perObject(ofEach), "label": perObject(ofEach), "name": perObject(ofEach),
		"network": perObject("compared with the networks of each container"), "publish": perObject(ofEach), "status": perObject(ofEach),
		"volume": perObject("compared with the mounts of each container"),
		// Docker looks these up among all the host's containers, and images
		"ancestor": {resolve: (*scoped).ancestors},
		"before":   {resolve: (*scoped).ownContainers},
		"id":       {resolve: (*scoped).wholeIDs},
		"since":    {resolve: (*scoped).ownContainers},
	},
	"container.prune": pruneFilters,
	"network.list": {
		"dangling": perObject(ofEach), "driver": perObject(ofEach), "id": perObject(ofEach), "label": perObject(ofEach), "name": perObject(ofEach),
		"scope": perObject(ofEach), "type": perObject(ofEach),
	},
	"network.prune": pruneFilters,
	"volume.list":   {"dangling": perObject(ofEach), "driver": perObject(ofEach), "label": perObject(ofEach), "name": perObject(ofEach)},
	"volume.prune":  {"all": perObject("which of the volumes it lists are pruned"), "label": perObject(ofEach), "label!": perObject(ofEach)},
	"image.list": {
		"dangling": perObject(ofEach), "label": perObject(ofEach), "label!": perObject(ofEach), "until": perObject(ofEach),
		// An image is then listed with the names that match alone, and left out when the scope may
		// see none of those
		"reference": perObject("compared with each name of an image"),
		"before":    {resolve: (*scoped).readableImages},
		"since":     {resolve: (*scoped).readableImages},
	},
}

// FilterKeys are the filters an endpoint's lists take, for the differential suite.
func FilterKeys(endpoint string) []string {
	return slices.Sorted(maps.Keys(filterKeys[endpoint]))
}

// givenFilters reads the request's filters, each decided on: what Docker gets of them.
func (s *scoped) givenFilters() (map[string][]string, error) {
	filters := map[string][]string{}

	given := s.query["filters"]
	if len(given) == 0 || given[0] == "" {
		return filters, nil
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(given[0]), &raw); err != nil {
		return nil, refuse(http.StatusBadRequest, CodeQueryInvalid, at(inQuery, "filters"), nothingAllowed, "filters isn't JSON: %v", err)
	}

	// In order, so the same request is always refused for the same reason
	for _, key := range slices.Sorted(maps.Keys(raw)) {
		// Docker takes both {"label": ["a=b"]} and the older {"label": {"a=b": true}}.
		var values []string
		if err := json.Unmarshal(raw[key], &values); err != nil {
			var set map[string]bool
			if err := json.Unmarshal(raw[key], &set); err != nil {
				return nil, refuse(http.StatusBadRequest, CodeQueryInvalid, at(inQuery, "filters"), nothingAllowed, "filters.%s isn't a list", key)
			}

			for _, v := range slices.Sorted(maps.Keys(set)) {
				if set[v] {
					values = append(values, v)
				}
			}
		}

		name := strings.ToLower(key)

		k, ok := filterKeys[s.req.Endpoint.Name][name]
		if !ok {
			return nil, refuse(http.StatusBadRequest, CodeQueryInvalid, at(inQuery, "filters"), allowOneOf(FilterKeys(s.req.Endpoint.Name)), "%s: the filter %q isn't one YorvoGate forwards", s.req.Endpoint.Name, cut(key, 64))
		}

		if k.resolve != nil {
			// Each is looked up in Docker, so each once, and no more than a client has a use for
			slices.Sort(values)

			if values = slices.Compact(values); len(values) > maxLookedUp {
				return nil, refuse(http.StatusBadRequest, CodeQueryInvalid, at(inQuery, "filters"), allowAtMost(maxLookedUp, ""), "%s: the filter %s names %d objects, and at most %d are looked up", s.req.Endpoint.Name, name, len(values), maxLookedUp)
			}

			var err error
			if values, err = k.resolve(s, values); err != nil {
				return nil, err
			}
		}

		filters[name] = append(filters[name], values...)
	}

	return filters, nil
}

// maxLookedUp is how many objects one filter may name.
const maxLookedUp = 100

// setFilters has Docker get these filters.
func (s *scoped) setFilters(filters map[string][]string) error {
	encoded, err := json.Marshal(filters)
	if err != nil {
		return err
	}

	s.query.Set("filters", string(encoded))

	return nil
}

// ownContainers resolves the containers a list is before or since: the scope's own, by the ID checked.
func (s *scoped) ownContainers(values []string) ([]string, error) {
	var ids []string

	for _, v := range values {
		c, err := s.namedContainer(v)
		if err != nil {
			return nil, err
		}

		if !s.owned(c) {
			return nil, noSuch("No such container: %s", v)
		}

		ids = append(ids, string(c.ID))
	}

	return ids, nil
}

// readableImages resolves the images a list is before or since: ones the scope may read, by the ID
// checked.
func (s *scoped) readableImages(values []string) ([]string, error) {
	var ids []string

	for _, v := range values {
		img, err := s.readsImage(v)
		if err != nil {
			return nil, err
		}

		ids = append(ids, string(img.ID))
	}

	return ids, nil
}

// noImage is an ID no image has: Docker lists nothing for it.
var noImage = "sha256:" + strings.Repeat("0", 64)

// ancestors resolves the images a list's containers run. One the scope can't read, or that isn't there,
// lists nothing, as Docker answers for one it doesn't have. The filter always stays: without it, the
// list would be longer than asked. The ID of an image with no name left lists nothing either, for the
// scope's own container that still runs it too: such an image may be anyone's.
func (s *scoped) ancestors(values []string) ([]string, error) {
	var ids []string

	for _, v := range values {
		img, err := s.readsImage(v)

		var refused *refusal

		switch {
		case err == nil:
			ids = append(ids, string(img.ID))
		case errors.As(err, &refused) && refused.code == CodeNotFound:
			ids = append(ids, noImage)
		default:
			return nil, err
		}
	}

	return ids, nil
}

// wholeIDs checks the IDs a list is of, by their form alone: Docker takes a prefix only one of all the
// host's containers has, so a shorter one would tell of another scope's.
func (s *scoped) wholeIDs(values []string) ([]string, error) {
	for _, v := range values {
		if !exactID.MatchString(v) {
			return nil, refuse(http.StatusBadRequest, CodeQueryInvalid, at(inQuery, "filters"), nothingAllowed, "%s: the filter id takes a container's ID, by 12 to 64 of its digits", s.req.Endpoint.Name)
		}
	}

	return values, nil
}
