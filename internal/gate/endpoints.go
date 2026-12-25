package gate

import (
	"maps"
	"net/http"
	"slices"
)

// What a scope may ask of each endpoint: the rule that decides on it, each query parameter Docker
// gets, and whether it takes a JSON body. An endpoint that isn't here is refused, and so is any
// query parameter its entry doesn't list: a parameter a newer Docker adds stays closed until it's
// added here. Each says what it does (does), or it's refused too. The parameters are those Docker's handlers read (moby's daemon/server/router, Docker
// 29.9.2), which are more than its API description lists; a test checks that every one the API
// description lists is decided on.
type descriptor struct {
	rule func(s *scoped, body []byte) ([]byte, error)
	// The query parameters forwarded, and how each is decided on
	query map[string]param
	// The parameters Docker reads that a scope may not give, and why
	refused map[string]string
	// Takes a JSON body, which its rule reads (any other has none, a stream's aside)
	body bool
	// A parameter that may be given more than once (Docker reads each)
	many string
	// What it does with the scope's objects, and with Docker's answer
	does declared
}

// param is how a query parameter is decided on.
type param int

const (
	// free: Docker reads it, and it can't reach past the object the rule checked (a format, a
	// timeout, which streams of the scope's own container, a platform of an image it may read)
	free param = iota + 1
	// checked: the endpoint's rule reads it and decides
	checked
)

// rule adapts a check of the request (no body) to a descriptor's rule.
func rule(check func(s *scoped) error) func(*scoped, []byte) ([]byte, error) {
	return func(s *scoped, _ []byte) ([]byte, error) { return nil, check(s) }
}

func allowed(*scoped) error { return nil }

func freely(names ...string) map[string]param {
	q := make(map[string]param, len(names))
	for _, n := range names {
		q[n] = free
	}

	return q
}

func with(q map[string]param, checkedNames ...string) map[string]param {
	for _, n := range checkedNames {
		q[n] = checked
	}

	return q
}

// The parameters of a stream of a container's output or input (attach)
var attaching = []string{"detachKeys", "logs", "stream", "stdin", "stdout", "stderr"}

// The objects endpoints need, and why an answer goes as it is, where many say the same
var (
	ofContainer = needs(need{containerKind, at(inPath, "id")})
	ofExec      = needs(need{execKind, at(inPath, "id")})
	ofNetwork   = needs(need{networkKind, at(inPath, "id")})
	ofVolume    = needs(need{volumeKind, at(inPath, "name")})
	ofImage     = needs(need{imageKind, at(inPath, "name")})

	createNeeds = needs(need{imageKind, at(inBody, "Image")},
		need{networkKind, at(inBody, "HostConfig.NetworkMode")}, need{networkKind, at(inBody, "NetworkingConfig.EndpointsConfig")},
		need{containerKind, at(inBody, "HostConfig.NetworkMode")}, need{containerKind, at(inBody, "HostConfig.PidMode")},
		need{containerKind, at(inBody, "HostConfig.IpcMode")}, need{containerKind, at(inBody, "HostConfig.VolumesFrom")},
		need{volumeKind, at(inBody, "HostConfig.Binds")}, need{volumeKind, at(inBody, "HostConfig.Mounts")})
)

const itsOwn = "the scope's own object's"

var forScopes = map[string]descriptor{
	"system.ping": {does: outside.of(asIs("OK"), none),
		rule: rule(allowed)},
	"system.version": {does: outside.of(checks, none),
		rule: rule((*scoped).versionOfItsOwn)},
	"system.info": {does: outside.of(checks, none),
		rule: rule((*scoped).infoOfItsOwn)},

	"container.list": {does: outside.of(checks, none),
		rule: rule((*scoped).listOwn), query: with(freely("all", "limit", "size"), "filters")},
	"container.prune": {does: outside.of(asIs("the IDs of what it removed, the scope's own alone"), none),
		rule: rule((*scoped).pruneOwn), query: with(freely(), "filters")},
	"container.create": {does: outside.of(asIs("the new container's ID, and Docker's warnings"), createNeeds),
		rule: (*scoped).createContainer, body: true, query: with(freely("platform"), "name")},
	"container.update": {does: outside.of(asIs("Docker's warnings"), ofContainer),
		rule: (*scoped).updateOwnContainer, body: true},
	"container.rename": {does: outside.of(asIs("it has no body"), ofContainer),
		rule: rule((*scoped).rename), query: with(freely(), "name")},

	"container.inspect": {does: outside.of(asIs(itsOwn), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("size")},
	"container.top": {does: reaching.of(asIs(itsOwn), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("ps_args")},
	"container.logs": {does: outside.of(streamed(itsOwn), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely(
			"follow", "stdout", "stderr", "since", "until", "timestamps", "tail", "details", "format")},
	"container.changes": {does: outside.of(asIs(itsOwn), ofContainer),
		rule: rule((*scoped).onOwnContainer)},
	"container.export": {does: reaching.of(streamed(itsOwn), ofContainer),
		rule: rule((*scoped).onOwnContainer)},
	"container.stats": {does: outside.of(streamed(itsOwn), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("stream", "one-shot")},
	"container.resize": {does: outside.of(asIs("it has no body"), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("h", "w")},
	"container.start": {does: starting.of(asIs("it has no body"), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("detachKeys"), refused: map[string]string{
			"checkpoint":     "restoring a checkpoint isn't allowed",
			"checkpoint-dir": "restoring a checkpoint isn't allowed",
		}},
	"container.stop": {does: outside.of(asIs("it has no body"), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("signal", "t")},
	"container.restart": {does: starting.of(asIs("it has no body"), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("signal", "t")},
	"container.kill": {does: outside.of(asIs("it has no body"), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("signal")},
	"container.pause": {does: outside.of(asIs("it has no body"), ofContainer),
		rule: rule((*scoped).onOwnContainer)},
	"container.unpause": {does: starting.of(asIs("it has no body"), ofContainer),
		rule: rule((*scoped).onOwnContainer)},
	"container.attach": {does: running.of(streamed(itsOwn), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely(attaching...)},
	"container.attach-websocket": {does: running.of(streamed(itsOwn), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely(attaching...)},
	"container.wait": {does: outside.of(asIs("its exit code"), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("condition")},
	"container.delete": {does: outside.of(asIs("it has no body"), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("v", "force"), refused: map[string]string{
			"link": "it removes a legacy link by name, which isn't a container YorvoGate checked",
		}},
	"container.archive-info": {does: reaching.of(asIs(itsOwn), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("path")},
	"container.archive-get": {does: reaching.of(streamed(itsOwn), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("path")},
	"container.archive-put": {does: reaching.of(asIs("it has no body"), ofContainer),
		rule: rule((*scoped).onOwnContainer), query: freely("path", "noOverwriteDirNonDir", "copyUIDGID")},

	"exec.create": {does: running.of(asIs("the new exec's ID"), ofContainer),
		rule: (*scoped).createExecIn, body: true},
	"exec.start": {does: running.of(streamed(itsOwn), ofExec),
		rule: (*scoped).startOwnExec, body: true},
	"exec.resize": {does: reaching.of(asIs("it has no body"), ofExec),
		rule: rule((*scoped).exec), query: freely("h", "w")},
	"exec.inspect": {does: outside.of(asIs(itsOwn), ofExec),
		rule: rule((*scoped).exec)},

	"image.list": {does: outside.of(checks, none),
		rule: rule((*scoped).listImages), query: with(freely("all", "shared-size", "digests", "manifests", "identity"), "filters"), refused: map[string]string{
			"filter": "it's the filter of API versions before 1.25",
		}},
	"image.create": {does: outside.of(streamed("a pull's progress, of the image it asked for"), needs(need{imageKind, at(inQuery, "fromImage")})),
		rule: rule((*scoped).pull), query: with(freely("platform"), "fromImage", "tag"), refused: map[string]string{
			"fromSrc": "importing (fromSrc) isn't allowed, only pulls", "repo": "importing (repo) isn't allowed, only pulls",
			"message": "importing (message) isn't allowed, only pulls", "changes": "importing (changes) isn't allowed, only pulls",
		}},
	"image.search": {does: outside.of(asIs("what a registry of the listener's answers"), none),
		rule: rule((*scoped).search), query: with(freely("limit", "filters"), "term")},
	"image.save-many": {does: outside.of(streamed("images it may read"), needs(need{imageKind, at(inQuery, "names")})),
		rule: rule((*scoped).saveMany), query: with(freely("platform"), "names"), many: "names"},
	"image.load": {does: outside.of(streamed("the names it loaded, which are in the archive YorvoGate checked"), none),
		rule: rule((*scoped).load), query: freely("quiet", "platform")},
	"image.inspect": {does: outside.of(checks, ofImage),
		rule: rule((*scoped).inspectImage), query: freely("manifests", "platform")},
	"image.history": {does: outside.of(checks, ofImage),
		rule: rule((*scoped).imageHistory), query: freely("platform")},
	"image.tag": {does: outside.of(asIs("it has no body"), needs(need{imageKind, at(inPath, "name")}, need{imageKind, at(inQuery, "repo")})),
		rule: rule((*scoped).tag), query: with(freely(), "repo", "tag")},
	"image.save": {does: outside.of(streamed("an image it may read"), ofImage),
		rule: rule((*scoped).saveImage), query: freely("platform")},
	"image.delete": {does: outside.of(asIs("the name it removed, and the IDs of layers no name is left on"), ofImage),
		rule: rule((*scoped).deleteImage), query: freely("force", "noprune"), refused: map[string]string{
			"platforms": "deleting a platform's content deletes it from every image that has it, other scopes' too",
		}},

	"network.list": {does: outside.of(checks, none),
		rule: rule((*scoped).listOwn), query: with(freely(), "filters")},
	"network.create": {does: outside.of(asIs("the new network's ID, and Docker's warnings"), none),
		rule: (*scoped).createNetwork, body: true},
	"network.prune": {does: outside.of(asIs("the names of what it removed, the scope's own alone"), none),
		rule: rule((*scoped).pruneOwn), query: with(freely(), "filters")},
	"network.inspect": {does: outside.of(checks, ofNetwork),
		rule: rule((*scoped).inspectNetwork), query: freely("verbose", "scope")},
	"network.delete": {does: outside.of(asIs("it has no body"), ofNetwork),
		rule: rule((*scoped).ownNetwork)},
	"network.connect": {does: outside.of(asIs("it has no body"), needs(need{networkKind, at(inPath, "id")}, need{containerKind, at(inBody, "Container")})),
		rule: (*scoped).connect, body: true},
	"network.disconnect": {does: outside.of(asIs("it has no body"), needs(need{networkKind, at(inPath, "id")}, need{containerKind, at(inBody, "Container")})),
		rule: (*scoped).disconnect, body: true},

	"volume.list": {does: outside.of(checks, none),
		rule: rule((*scoped).listOwnVolumes), query: with(freely(), "filters")},
	"volume.create": {does: outside.of(asIs("the volume, which is the scope's: createVolume refuses another's name"), none),
		rule: (*scoped).createVolume, body: true},
	"volume.prune": {does: outside.of(asIs("the names of what it removed, the scope's own alone"), none),
		rule: rule((*scoped).pruneOwn), query: with(freely(), "filters")},
	"volume.inspect": {does: outside.of(asIs(itsOwn), ofVolume),
		rule: rule((*scoped).volume)},
	"volume.delete": {does: outside.of(asIs("it has no body"), ofVolume),
		rule: rule((*scoped).volume), query: freely("force")},

	"distribution.inspect": {does: outside.of(asIs("the image's digest and platforms, from a registry of the listener's"), ofImage),
		rule: rule((*scoped).distribution)},
}

// parameters refuses a query parameter the endpoint's descriptor doesn't forward, and one given more
// than once (Docker reads the first; a check could read another).
func (d descriptor) parameters(endpoint string, query map[string][]string) error {
	// In order, so the same request is always refused for the same reason
	for _, key := range slices.Sorted(maps.Keys(query)) {
		values := query[key]
		if why, ok := d.refused[key]; ok {
			return refuse(http.StatusForbidden, CodeQueryNotAllowed, at(inQuery, key), allowUnset(), "%s: the parameter %q isn't allowed: %s", endpoint, key, why)
		}

		if d.query[key] == 0 {
			return refuse(http.StatusForbidden, CodeQueryNotAllowed, at(inQuery, key), allowUnset(), "%s: the parameter %q isn't one YorvoGate forwards", endpoint, key)
		}

		if len(values) > 1 && key != d.many {
			return refuse(http.StatusBadRequest, CodeQueryTwice, at(inQuery, key), allowRequired(), "the parameter %q is given more than once", key)
		}
	}

	return nil
}

// ScopeEndpoints is the names of the endpoints a scope may send: what the differential suite
// (test/differential) must have a request for.
func ScopeEndpoints() []string {
	return slices.Sorted(maps.Keys(forScopes))
}

// ParameterDecision is how a scope's endpoint decides on a query parameter: "free", "checked",
// "refused" (Docker reads it, and a scope may not give it), or "" when its descriptor doesn't name
// it (refused too, undecided). For apidiff.
func ParameterDecision(endpoint, name string) string {
	d, ok := forScopes[endpoint]
	switch {
	case !ok:
		return ""
	case d.query[name] == free:
		return "free"
	case d.query[name] == checked:
		return "checked"
	}

	if _, refused := d.refused[name]; refused {
		return "refused"
	}

	return ""
}

// HeaderForwarded tells whether a scope's request to an endpoint has a header forwarded. For apidiff.
func HeaderForwarded(endpoint, name string) bool {
	h, ok := forwardedHeaders[http.CanonicalHeaderKey(name)]

	return ok && (h.endpoints == nil || slices.Contains(h.endpoints, endpoint))
}
