package gate

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/moby/moby/api/types/network"
	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/route"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

// scoped decides on one request of a scope: whether it may, and what Docker gets. Objects the request
// names are looked up first; the request then names the object by the full ID that was checked, so
// what Docker acts on is what was checked, whatever the name meant by then.
type scoped struct {
	ctx   context.Context
	req   route.Request
	scope *scope.Scope
	// The digest of the token it was allowed with (a token listener's)
	token  string
	policy config.Containers
	// The registries and platforms its pulls may reach
	pulls config.Pulls
	// Docker's defaults, as last read (safe: an unsafe read refuses the request first)
	daemon *daemonState
	// The listener's AppArmor profiles for builders, and whether any builder is accepted
	builderProfiles []string
	// approvable: the capabilities a person may approve on this listener, which a container holds in
	// its own namespaces (config.ApprovableCapabilities)
	approvable []string
	anyBuilder bool
	// The builder the request names, if it names one
	builderName string
	docker      *Docker
	version     string

	// What's forwarded: the path (with its version) and the query, as the rules leave them
	path  string
	query url.Values

	// Whether the request asks for an HTTP upgrade
	upgrading bool

	// A stream's body (an image archive), the most read of it, and what's forwarded in its place
	stream io.ReadCloser
	// The body's length when the client gave it (-1 when it's chunked)
	length int64
	// Whether the request came with a body (one of unknown length included)
	hasBody       bool
	loadLimit     int64
	spool         *Spool
	spoolConfig   *config.Spool
	forwardBody   io.ReadCloser
	forwardLength int64
	// Done once the request is forwarded (e.g. an archive's copy removed)
	cleanup func()
	// What the endpoint does, as its row of forScopes declares it
	does declared
	// The container the request is for, as the gate inspected it
	target *object
	// Changes Docker's answer before the client sees it (e.g. other scopes' objects left out)
	answer func([]byte) ([]byte, error)
	// Or changes it as it's read (an image list: Docker's is the host's, read one image at a time)
	answerStream listFilter
	// The scope's slot for a large entry of a list, or a large answer a rule changes
	large *largeSlot
	// Its slot for the large objects this decision looks up
	lookups *largeSlot
	// The request's log, for what's found once it's answered
	log *slog.Logger
	// Logged with the decision when it's allowed (a refusal has its own)
	logged []any
}

// decide returns the body to forward (nil for none, or a stream forwarded as it comes).
func (s *scoped) decide(body []byte) ([]byte, error) {
	defer func() {
		// What's decided needs no more of it than its name, however long a person or Docker takes
		if s.target != nil {
			s.target = &object{ID: s.target.ID, Name: s.target.Name}
		}

		s.lookups.drop()
	}()

	name := s.req.Endpoint.Name

	d, ok := forScopes[name]
	if !ok {
		return nil, refuse(http.StatusForbidden, CodeScopeDenies, at(inPath, ""), allowNone(), "%s isn't allowed for scope %s", name, s.scope.Name)
	}

	if missing := d.does.undeclared(); missing != "" {
		return nil, refuse(http.StatusInternalServerError, CodeUndecided, nowhere, nothingAllowed, "%s doesn't declare %s", name, missing)
	}

	s.does = d.does

	if !s.req.Endpoint.Stream && !d.body && len(body) > 0 {
		return nil, refuse(http.StatusBadRequest, CodeBodyMissing, at(inBody, ""), allowUnset(), "%s has no body", name)
	}

	if err := d.parameters(name, s.query); err != nil {
		return nil, err
	}

	checked, err := d.rule(s, body)
	if err != nil {
		return nil, err
	}

	if set := s.answer != nil || s.answerStream != nil; set != (d.does.answers.how == isFiltered) {
		return nil, refuse(http.StatusInternalServerError, CodeUndecided, nowhere, nothingAllowed, "%s doesn't handle its answer as it declares", name)
	}

	return checked, nil
}

// onOwnContainer allows what acts on one of the scope's containers and takes no body; on a builder,
// only its inspection.
func (s *scoped) onOwnContainer() error {
	builder, err := s.container()
	if err == nil && builder && s.req.Endpoint.Name != "container.inspect" {
		return s.notOnBuilder()
	}

	return err
}

func (s *scoped) updateOwnContainer(body []byte) ([]byte, error) {
	if err := s.ownContainer(); err != nil {
		return nil, err
	}

	return s.updateContainer(body)
}

func (s *scoped) rename() error {
	if err := s.ownContainer(); err != nil {
		return err
	}

	if to := s.single("name"); !s.scope.Names(to) {
		return refuse(http.StatusForbidden, CodeNameNotOwn, at(inQuery, "name"), allowPrefixed(s.scope.Prefixes), "container.rename: the name %q isn't one of scope %s's", to, s.scope.Name)
	}

	return s.notTaken("container", s.single("name"), at(inQuery, "name"), s.docker.Container)
}

// createExecIn checks an exec: in a builder, only its dial-stdio.
func (s *scoped) createExecIn(body []byte) ([]byte, error) {
	builder, err := s.container()
	if err != nil {
		return nil, err
	}

	if builder {
		return s.createDialStdio(body)
	}

	return s.createExec(body)
}

func (s *scoped) startOwnExec(body []byte) ([]byte, error) {
	if err := s.exec(); err != nil {
		return nil, err
	}

	return s.startExec(body)
}

func (s *scoped) inspectNetwork() error {
	_, err := s.network()
	s.answer = s.networkAnswer

	return err
}

func (s *scoped) listImages() error {
	s.answerStream = s.imagesFrom

	if len(s.query["filters"]) == 0 {
		return nil
	}

	filters, err := s.givenFilters()
	if err != nil {
		return err
	}

	return s.setFilters(filters)
}

// inspectImage and imageHistory: another scope's image holds its code, and its configuration its
// environment.
// inspectImage, imageHistory: of an image the scope may read, the one checked (by its ID).
func (s *scoped) inspectImage() error {
	s.answer = s.imageNames

	return s.pinImage()
}

func (s *scoped) imageHistory() error {
	s.answer = s.history

	return s.pinImage()
}

func (s *scoped) pinImage() error {
	img, err := s.readsImage(s.req.Params["name"])
	if err != nil {
		return err
	}

	s.with("name", img.ID)

	return nil
}

// saveImage, saveMany: by the names asked, not the ID, which would leave the archive without them
// (Docker names what it saves by what it was asked). A name may move between the check and the
// save. A scope can't move one through image.tag (it tags only from what it may read, and only into
// its own namespaces). image.load can't give a name to content the scope doesn't hold (an archive
// must hold every blob it refers to), nor can a pull from a registry the listener doesn't list; a
// listed registry is trusted with every scope's images (docs/threat-model.md).
func (s *scoped) saveImage() error {
	_, err := s.readsImage(s.req.Params["name"])

	return err
}

func (s *scoped) saveMany() error {
	for _, n := range s.query["names"] {
		if _, err := s.readsImage(n); err != nil {
			return err
		}
	}

	return nil
}

// deleteImage: by name, not ID. By name, Docker removes that name; by ID, the image.
func (s *scoped) deleteImage() error {
	return s.ownsImageName(s.req.Params["name"], "image.delete", at(inPath, "name"))
}

// distribution: Docker answers it from the registry, never from the images it has, and the answer
// has no names to filter. A name in another scope's protected namespace is refused before any request.
// It reaches only a registry of the listener's (pulls.go).
func (s *scoped) distribution() error {
	if err := s.image(s.req.Params["name"]); err != nil {
		return refuse(http.StatusNotFound, CodeNotFound, nowhere, nothingAllowed, "No such image: %s", s.req.Params["name"])
	}

	return s.registry(ReferenceRegistry, s.req.Params["name"], "distribution.inspect", at(inPath, "name"))
}

// The streams whose body is an archive: one YorvoGate reads (image.load), or one that goes into the
// scope's own container as it comes (container.archive-put). Docker gets them as application/x-tar.
var sendsArchive = map[string]bool{"image.load": true, "container.archive-put": true}

// container checks that the container the path names is the scope's (by its label) or one of its
// builders, and names it by its full ID. Another scope's container is answered as Docker answers one
// that doesn't exist. It tells whether the container is a builder: what may be done with one is
// checked by the caller.
func (s *scoped) container() (bool, error) {
	id := s.req.Params["id"]

	c, err := s.namedContainer(id)
	if err != nil {
		return false, err
	}

	if c == nil || !(s.owned(c) || s.scope.Builds(c.Name)) {
		return false, noSuch("No such container: %s", id)
	}

	s.with("id", c.ID)
	s.target = c

	if s.scope.Builds(c.Name) {
		return true, s.builder(c)
	}

	if err := s.reachable(c); err != nil {
		return false, err
	}

	if err := s.stillAllowed(c); err != nil {
		return false, err
	}

	return false, s.runsInside(c, false)
}

// owned tells whether a container is the scope's own: by its label, and never one of its builders
// (whatever their labels, they're the orchestrator's).
func (s *scoped) owned(c *object) bool {
	return c != nil && s.scope.OwnsAlone(c.Labels) && !s.scope.Builds(c.Name)
}

// exec checks that an exec runs in one of the scope's containers, or is a builder's dial-stdio (only
// started, never resized or inspected).
func (s *scoped) exec() error {
	id := s.req.Params["id"]

	e, err := s.docker.Exec(s.ctx, s.version, id)
	if err != nil {
		return err
	}

	if e == nil {
		return refuse(http.StatusNotFound, CodeNotFound, nowhere, nothingAllowed, "No such exec instance: %s", id)
	}

	c, err := s.docker.Container(s.ctx, s.version, e.ContainerID)
	if err != nil {
		return err
	}

	switch {
	case s.owned(c):
		if err := s.reachable(c); err != nil {
			return err
		}

		// A scope can't create a privileged one. A trusted client made it, and it has every power over the
		// host
		if p := e.ProcessConfig; s.does.reaches != no && (p == nil || p.Privileged == nil || *p.Privileged) {
			return refuse(http.StatusForbidden, CodeContainerHostAccess, at(inPath, "id"), nothingAllowed, "%s: the exec is privileged (or Docker didn't report that it isn't), which scope %s may not have: create one through YorvoGate", s.req.Endpoint.Name, s.scope.Name)
		}

		// An exec made before the scope was egress-free runs code in a container with a way out.
		return s.runsInside(c, false)
	case c != nil && s.scope.Builds(c.Name):
		if s.req.Endpoint.Name != "exec.start" {
			return refuse(http.StatusForbidden, CodeBuilder, at(inPath, ""), allowNone(), "%s isn't allowed in builder %s: only buildctl dial-stdio, created and started", s.req.Endpoint.Name, c.Name)
		}

		// Docker reports an exec created without a user as the container's (the builder's own,
		// which isn't root).
		if p := e.ProcessConfig; p == nil || !dialStdio(append([]string{p.Entrypoint}, p.Arguments...)) || (p.Privileged != nil && *p.Privileged) || !builderUser(c, p.User) || p.Tty {
			return refuse(http.StatusForbidden, CodeBuilder, at(inPath, "id"), nothingAllowed, "exec.start: in builder %s, only buildctl dial-stdio is started", c.Name)
		}

		return s.builder(c)
	}

	return refuse(http.StatusNotFound, CodeNotFound, nowhere, nothingAllowed, "No such exec instance: %s", id)
}

// connect checks a container joining a network: one of the scope's containers, its own network or a
// shared one its scope names, with what it may have there.
func (s *scoped) connect(body []byte) ([]byte, error) {
	var req network.ConnectRequest
	if err := decode(body, &req); err != nil {
		return nil, err
	}

	if f := unset(req, networkConnect); len(f) > 0 {
		return nil, refusedFields(http.StatusForbidden, "network.connect", "", f)
	}

	name, err := s.network()
	if err != nil {
		return nil, err
	}

	c, err := s.namedContainer(req.Container)
	if err != nil {
		return nil, err
	}

	if !s.owned(c) {
		return nil, noSuch("No such container: %s", req.Container)
	}

	req.Container = string(c.ID)

	var found problems
	s.endpoint(name, req.EndpointConfig, at(inPath, "id"), "EndpointConfig.", found.add)

	// Its hostname becomes one of its DNS names on the network it joins
	s.connectHostname(c, name, found.add)

	if len(found) > 0 {
		return nil, found.refusal(http.StatusForbidden, "network.connect")
	}

	return encodeJSON(req)
}

func (s *scoped) disconnect(body []byte) ([]byte, error) {
	var req network.DisconnectRequest
	if err := decode(body, &req); err != nil {
		return nil, err
	}

	if f := unset(req, networkDisconnect); len(f) > 0 {
		return nil, refusedFields(http.StatusForbidden, "network.disconnect", "", f)
	}

	if _, err := s.network(); err != nil {
		return nil, err
	}

	c, err := s.namedContainer(req.Container)
	if err != nil {
		return nil, err
	}

	if !s.owned(c) {
		return nil, noSuch("No such container: %s", req.Container)
	}

	req.Container = string(c.ID)

	return encodeJSON(req)
}

// network checks that the network the path names is the scope's or a shared one it may join, names
// it by its full ID, and returns its name.
func (s *scoped) network() (string, error) {
	id := s.req.Params["id"]

	n, err := s.namedNetwork(id)
	if err != nil {
		return "", err
	}

	if n == nil {
		return "", noSuch("network %s not found", id)
	}

	if _, shared := s.scope.Networks[n.Name]; !shared && !s.scope.OwnsAlone(n.Labels) {
		return "", noSuch("network %s not found", id)
	}

	s.with("id", n.ID)

	return n.Name, nil
}

// volume checks that the volume the path names is the scope's.
func (s *scoped) volume() error {
	name := s.req.Params["name"]

	v, err := s.docker.Volume(s.ctx, s.version, name)
	if err != nil {
		return err
	}

	if v == nil || !s.scope.OwnsAlone(v.Labels) {
		return refuse(http.StatusNotFound, CodeNotFound, nowhere, nothingAllowed, "get %s: no such volume", name)
	}

	s.with("name", v.ID)

	return nil
}

// single is a query parameter (decide refused it given more than once).
func (s *scoped) single(name string) string {
	return s.query.Get(name)
}

// with names the object of the path by what was checked.
func (s *scoped) with(param string, id resolvedID) {
	s.req.Params[param] = string(id)
	escaped := url.PathEscape(string(id))
	// "{name*}" (an image's name, which may span segments) is replaced as "{id}" is
	s.path = "/v" + s.version + strings.NewReplacer("{"+param+"}", escaped, "{"+param+"*}", escaped).Replace(s.req.Endpoint.Pattern)
}
