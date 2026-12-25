package gate

import (
	"encoding/json"
	"reflect"

	imagetypes "github.com/moby/moby/api/types/image"
	"github.com/moby/moby/api/types/network"
)

// An answer of Docker's about an object scopes share says more than the object: who else uses it. So
// each field of such an answer is decided on, as a request's are: kept as Docker wrote it, changed, or
// left out. One that isn't here is left out, so what a newer Docker adds stays closed, and
// TestEveryAnswerFieldIsDecidedOn fails until it's decided on.

// reply is what a scope gets of one of Docker's answers, or of an object inside it.
type reply struct {
	of   reflect.Type
	keep []string
	// How a field is changed; nil leaves it out
	change map[string]func(s *scoped, raw json.RawMessage) (json.RawMessage, error)
	// What's left out, and why
	out map[string]string
	// Kept fields Docker gives to older API versions only, which its type doesn't have
	legacy []string
}

// filter leaves in an answer what its reply gives of it.
func (r *reply) filter(s *scoped, object map[string]json.RawMessage) error {
	kept := map[string]bool{}
	for _, names := range [][]string{r.keep, r.legacy} {
		for _, name := range names {
			kept[name] = true
		}
	}

	for name, raw := range object {
		if kept[name] {
			continue
		}

		change, ok := r.change[name]
		if !ok {
			delete(object, name)

			continue
		}

		changed, err := change(s, raw)
		if err != nil {
			return err
		}

		if changed == nil {
			delete(object, name)
		} else {
			object[name] = changed
		}
	}

	return nil
}

type changing = map[string]func(*scoped, json.RawMessage) (json.RawMessage, error)

var (
	historyReply = &reply{of: reflect.TypeFor[imagetypes.HistoryResponseItem](),
		keep:   []string{"Comment", "Created", "CreatedBy", "Id", "Size"},
		change: changing{"Tags": (*scoped).visibleNames}}

	networkReply = &reply{of: reflect.TypeFor[network.Inspect](),
		keep: []string{"Name", "Id", "Created", "Scope", "Driver", "EnableIPv4", "EnableIPv6", "IPAM", "Internal", "Attachable",
			"Ingress", "ConfigFrom", "ConfigOnly", "Options", "Labels"},
		change: changing{"Containers": (*scoped).ownEndpoints},
		out: map[string]string{
			"Status":   "how many addresses are in use counts others' containers",
			"Services": "the swarm's", "Peers": "the swarm's",
		}}

	imageListReply = &reply{of: reflect.TypeFor[imagetypes.Summary](),
		keep: []string{"Created", "Id", "Labels", "ParentId", "Size"},
		change: changing{
			"RepoTags": (*scoped).visibleNames, "RepoDigests": (*scoped).visibleNames,
			// How many of the host's containers run it, and what it shares with the host's other images:
			// -1 is Docker's own "not calculated"
			"Containers": notCalculated, "SharedSize": notCalculated,
			"Descriptor": (*scoped).descriptor, "Manifests": listOf(manifestReply),
		}}

	imageInspectReply = &reply{of: reflect.TypeFor[imagetypes.InspectResponse](),
		keep: []string{"Id", "Comment", "Created", "Author", "Config", "Architecture", "Variant", "Os", "OsVersion", "Size",
			"GraphDriver", "RootFS"},
		out: map[string]string{"Metadata": "when the image was last tagged, by anyone and under any name"},
		// Before API 1.52. Not "Container" and "ContainerConfig" (before 1.45), the container it was
		// committed from, which may be another scope's
		legacy: []string{"Parent", "DockerVersion"},
		change: changing{
			"RepoTags": (*scoped).visibleNames, "RepoDigests": (*scoped).visibleNames,
			"Descriptor": (*scoped).descriptor, "Manifests": listOf(manifestReply), "Identity": objectOf(identityReply),
		}}

	manifestReply = &reply{of: reflect.TypeFor[imagetypes.ManifestSummary](),
		keep:   []string{"ID", "Available", "Size", "Kind", "AttestationData"},
		change: changing{"Descriptor": (*scoped).descriptor, "ImageData": objectOf(platformReply)}}

	platformReply = &reply{of: reflect.TypeFor[imagetypes.ImageProperties](),
		keep: []string{"Platform", "Size"},
		change: changing{
			// The IDs of every container of the host's that runs it
			"Containers": func(*scoped, json.RawMessage) (json.RawMessage, error) { return json.RawMessage("[]"), nil },
			"Identity":   objectOf(identityReply),
		}}

	identityReply = &reply{of: reflect.TypeFor[imagetypes.Identity](),
		keep:   []string{"Build"},
		change: changing{"Signature": listOf(signatureReply), "Pull": listOf(pullReply)}}

	pullReply = &reply{of: reflect.TypeFor[imagetypes.PullIdentity](), change: changing{"Repository": (*scoped).visibleName}}

	signatureReply = &reply{of: reflect.TypeFor[imagetypes.SignatureIdentity](),
		keep:   []string{"Name", "Timestamps", "KnownSigner", "Signer", "SignatureType", "Error", "Warnings"},
		change: changing{"DockerReference": (*scoped).visibleName}}
)

func notCalculated(*scoped, json.RawMessage) (json.RawMessage, error) {
	return json.RawMessage("-1"), nil
}

// objectOf changes a field that holds an object by its own reply; a null stays null.
func objectOf(r *reply) func(*scoped, json.RawMessage) (json.RawMessage, error) {
	return func(s *scoped, raw json.RawMessage) (json.RawMessage, error) {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil || object == nil {
			return raw, err
		}

		if err := r.filter(s, object); err != nil {
			return nil, err
		}

		return encodeJSON(object)
	}
}

// listOf changes a field that holds a list, each entry by its own reply. An entry with nothing left
// isn't listed.
func listOf(r *reply) func(*scoped, json.RawMessage) (json.RawMessage, error) {
	return func(s *scoped, raw json.RawMessage) (json.RawMessage, error) {
		var list []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &list); err != nil || list == nil {
			return raw, err
		}

		kept := []map[string]json.RawMessage{}

		for _, object := range list {
			if err := r.filter(s, object); err != nil {
				return nil, err
			}

			if len(object) > 0 {
				kept = append(kept, object)
			}
		}

		return encodeJSON(kept)
	}
}

// visibleNames keeps, in a list of image names ("name:tag" or "name@digest"), those the scope may see;
// a null stays null.
func (s *scoped) visibleNames(raw json.RawMessage) (json.RawMessage, error) {
	var names []string
	if err := json.Unmarshal(raw, &names); err != nil || names == nil {
		return raw, err
	}

	return encodeJSON(append([]string{}, s.visible(names)...))
}

// visibleName leaves out an image's name the scope may not see.
func (s *scoped) visibleName(raw json.RawMessage) (json.RawMessage, error) {
	var name string
	if err := json.Unmarshal(raw, &name); err != nil {
		return nil, err
	}

	if s.image(name) != nil {
		return nil, nil
	}

	return raw, nil
}

// descriptor leaves out of a descriptor's annotations a name the scope may not see: containerd keeps
// the name an image was loaded by there.
func (s *scoped) descriptor(raw json.RawMessage) (json.RawMessage, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		return raw, err
	}

	var annotations map[string]string
	if given, ok := object["annotations"]; !ok {
		return raw, nil
	} else if err := json.Unmarshal(given, &annotations); err != nil {
		return nil, err
	}

	for key, value := range annotations {
		if s.image(value) != nil {
			delete(annotations, key)
		}
	}

	var err error
	if object["annotations"], err = encodeJSON(annotations); err != nil {
		return nil, err
	}

	return encodeJSON(object)
}
