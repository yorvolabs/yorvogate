package gate

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// What a scope names, it names exactly: by the object's name, or by its ID, of which at least 12
// digits (what Docker prints). Docker takes any prefix of an ID that only one object has, and looks
// among every object of the host, so its answer to a shorter one depends on other scopes' objects.
// Every container, network or image a client names is looked up here. What Docker itself reports (an
// exec's container, a container's namespaces) is looked up as Docker has it.

var (
	// An ID by enough of its digits, and by too few
	exactID = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
	shortOf = regexp.MustCompile(`^(sha256:)?[0-9a-f]{1,11}$`)
	// "name@digest" names one image's content, by a whole digest
	wholeDigest = regexp.MustCompile(`.@sha(256:[0-9a-f]{64}|512:[0-9a-f]{128})$`)
)

// exactly looks up what a client named; nil when there's none, or when ref isn't its exact name (is)
// or enough of its ID.
func exactly[T any](s *scoped, ref string, lookup func(ctx context.Context, version, ref string) (*T, error), is func(*T) (id resolvedID, named bool)) (*T, error) {
	found, err := lookup(s.ctx, s.version, ref)

	var (
		status  *statusError
		refused *refusal
	)

	switch {
	case errors.As(err, &status) && status.code == http.StatusBadRequest:
		// A prefix several objects have, or a reference Docker can't read: no one object's name
		return nil, nil
	case errors.As(err, &refused) && shortOf.MatchString(ref):
		// Too large to read, or to read now, which says a short prefix is some object's
		return nil, nil
	case err != nil || found == nil:
		return nil, err
	}

	if id, named := is(found); named || byID(ref, id) {
		return found, nil
	}

	return nil, nil
}

// byID tells whether a client's reference is an ID, whole or by at least 12 digits.
func byID(ref string, id resolvedID) bool {
	digits, image := strings.CutPrefix(string(id), "sha256:")
	if image {
		ref = strings.TrimPrefix(ref, "sha256:")
	}

	return exactID.MatchString(ref) && strings.HasPrefix(digits, ref)
}

func (s *scoped) namedContainer(ref string) (*object, error) {
	return exactly(s, ref, s.docker.Container, func(o *object) (resolvedID, bool) {
		return o.ID, strings.TrimPrefix(ref, "/") == o.Name
	})
}

func (s *scoped) namedNetwork(ref string) (*object, error) {
	return exactly(s, ref, s.docker.Network, func(o *object) (resolvedID, bool) { return o.ID, ref == o.Name })
}

func (s *scoped) namedImage(ref string) (*image, error) {
	return exactly(s, ref, s.docker.Image, func(img *image) (resolvedID, bool) {
		return img.ID, imageNamed(img, ref)
	})
}

// imageNamed tells whether a reference is one of an image's names, or names its content by a digest.
func imageNamed(img *image, ref string) bool {
	return wholeDigest.MatchString(ref) || slices.ContainsFunc(img.Tags, func(tag string) bool {
		return imageName(tag) == imageName(tagged(ref))
	})
}

// tagged is an image's name with the tag Docker gives it when it has none.
func tagged(ref string) string {
	if repository(ref) == ref {
		return ref + ":latest"
	}

	return ref
}

// tooShort is what a refusal adds for a reference that could only be an ID by too few digits: said of
// the reference alone, whatever Docker has.
func tooShort(ref string) string {
	if shortOf.MatchString(ref) {
		return " (an ID needs at least 12 of its digits)"
	}

	return ""
}

// noSuch answers what isn't the scope's as what doesn't exist.
func noSuch(format, ref string) *refusal {
	return refuse(http.StatusNotFound, CodeNotFound, nowhere, nothingAllowed, format+"%s", ref, tooShort(ref))
}
