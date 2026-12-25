package gate

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

// A refusal names the field it's about, and a value only where a client can't do without it (a name, a
// mode, a path): what a refusal says is in YorvoGate's log too, whose readers aren't who a client's
// secret is for. TestAClientsValuesArentWritten puts a canary in every field, and quotedValues says why
// each value that's written may be.

// dockersField is a name a field of Docker's could have (letters, or an IPv4…/IPv6… one): an unknown
// one is named, so a newer Docker's is recognized. Anything else may be a value in a key's place.
var dockersField = regexp.MustCompile(`^[A-Za-z]{1,40}([46][A-Za-z]{0,24})?$`)

// unreadable is what a refusal says of a body that couldn't be read, without the values in it: Go's own
// error quotes an unknown key, and an address, a port or a number that isn't one.
func unreadable(err error) string {
	var syntax *json.SyntaxError

	var kind *json.UnmarshalTypeError

	switch {
	case errors.As(err, &kind):
		value, _, _ := strings.Cut(kind.Value, " ") // "number 1.5" has the number
		if kind.Field == "" {
			return "json: cannot unmarshal " + value + " into " + kind.Type.String()
		}

		return "json: cannot unmarshal " + value + " into " + kind.Field + " of type " + kind.Type.String()
	case errors.As(err, &syntax), strings.HasPrefix(err.Error(), "unexpected EOF"), err.Error() == "EOF":
		return err.Error()
	}

	if name, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
		if name = strings.Trim(name, `"`); dockersField.MatchString(name) {
			return `json: unknown field "` + name + `"`
		}

		return "json: an unknown field, whose name isn't one Docker's fields have"
	}

	return "an address, a port or another value in it isn't one"
}

var (
	// loginEnd is where a login before a registry's host ends, in a text or an escaped path.
	loginEnd = regexp.MustCompile(`@|%40`)
	// digestStart is what follows an @ that isn't a login's: "name:tag@sha256:…".
	digestStart = regexp.MustCompile(`^sha(256|512)(:|%3[Aa])`)
	// word is a text's part that could be an image's name.
	word = regexp.MustCompile(`[^\s"']+`)
	// endpoint is how a path to Docker begins, before what a client named.
	endpoint = regexp.MustCompile(`^(/v[0-9.]+)?/[a-z_]+/`)
)

// withoutLogin is a text with any login in it left out: in an image's name, an @ comes only before a
// digest, so whatever is before another one may be a user, a password or a token, slashes and all.
func withoutLogin(s string) string {
	return word.ReplaceAllStringFunc(s, func(w string) string {
		ends := loginEnd.FindAllStringIndex(w, -1)
		for _, at := range slices.Backward(ends) {
			if !digestStart.MatchString(w[at[1]:]) {
				return "…@" + w[at[1]:]
			}
		}

		return w
	})
}

// loggedPath is a request's escaped path as it's logged: without a login, and not too long.
func loggedPath(path string) string {
	begins := endpoint.FindString(path)

	return cut(begins+withoutLogin(path[len(begins):]), 256)
}
