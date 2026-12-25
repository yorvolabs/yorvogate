package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
)

// Docker is what YorvoGate asks Docker itself, to decide: who owns an object a request names. It
// only reads, and only what the decision needs, but for one thing: removing an expired scope's
// objects, where its file asks for it and its listener allows it (removal.go).
type Docker struct {
	client *http.Client
	// Reads lists, which have no time limit as a whole (listStall)
	lists *http.Client
	host  hostPlatform
	// Told when Docker didn't answer a lookup, and why (a gate's: Docker's defaults are read again
	// before anything is forwarded, when it's Docker that's down)
	onDown func(error)
}

// NewDocker asks Docker through its unix socket.
func NewDocker(socket string) *Docker {
	dialer := &net.Dialer{Timeout: 10 * time.Second}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns: 8,
		// A connection nobody uses goes, also when its listener has
		IdleConnTimeout: 90 * time.Second,
	}

	return &Docker{
		client: &http.Client{Timeout: 30 * time.Second, Transport: transport},
		lists:  &http.Client{Transport: transport},
	}
}

// Release closes the connections nobody uses.
func (d *Docker) Release() { d.client.CloseIdleConnections() }

// resolvedID is an object's full ID (a volume's name), as Docker answered it to YorvoGate's own
// lookup: what a checked request names its object by, never a name or prefix the client gave.
type resolvedID string

// object is what YorvoGate needs to know of a container, network or volume: its full ID or name,
// and its labels. A container's whole inspection comes with it (a builder's configuration is
// checked on each use).
type object struct {
	ID     resolvedID
	Name   string
	Labels map[string]string

	// Volumes only: the driver and its options, so a mount can refuse a volume that binds a host
	// path (a local volume with o=bind/device/type) even when its labels mark it as the scope's.
	Driver  string
	Options map[string]string

	// Networks only: whether it has no way out (no gateway)
	Internal bool

	inspection *container.InspectResponse
}

// Container looks a container up by ID or name; nil when there's none.
func (d *Docker) Container(ctx context.Context, version, id string) (*object, error) {
	var answer container.InspectResponse

	found, err := d.get(ctx, version, "/containers/"+url.PathEscape(id)+"/json", &answer)
	if !found || err != nil {
		return nil, err
	}

	var labels map[string]string
	if answer.Config != nil {
		labels = answer.Config.Labels
	}

	return &object{ID: resolvedID(answer.ID), Name: strings.TrimPrefix(answer.Name, "/"), Labels: labels, inspection: &answer}, nil
}

// Network looks a network up by ID or name; nil when there's none.
func (d *Docker) Network(ctx context.Context, version, id string) (*object, error) {
	var answer struct {
		ID       string `json:"Id"`
		Name     string
		Labels   map[string]string
		Internal bool
	}

	found, err := d.get(ctx, version, "/networks/"+url.PathEscape(id), &answer)
	if !found || err != nil {
		return nil, err
	}

	return &object{ID: resolvedID(answer.ID), Name: answer.Name, Labels: answer.Labels, Internal: answer.Internal}, nil
}

// Volume looks a volume up by name; nil when there's none.
func (d *Docker) Volume(ctx context.Context, version, name string) (*object, error) {
	var answer struct {
		Name    string
		Labels  map[string]string
		Driver  string
		Options map[string]string
	}

	found, err := d.get(ctx, version, "/volumes/"+url.PathEscape(name), &answer)
	if !found || err != nil {
		return nil, err
	}

	return &object{ID: resolvedID(answer.Name), Name: answer.Name, Labels: answer.Labels, Driver: answer.Driver, Options: answer.Options}, nil
}

// image is what YorvoGate needs to know of an image: its ID, its names, and whether the containerd
// store keeps it (there, the ID is the digest a name points to, so "name@ID" names it too).
type image struct {
	ID         resolvedID
	Tags       []string
	Labels     map[string]string
	Containerd bool
}

// Image looks an image up by name or ID; nil when there's none.
func (d *Docker) Image(ctx context.Context, version, ref string) (*image, error) {
	var answer struct {
		ID       string `json:"Id"`
		RepoTags []string
		// The image's own labels, from its config. Docker merges these into a container it creates
		// for keys the request leaves unset, so they decide the container's ownership too.
		Config *struct {
			Labels map[string]string
		}
		// Only the containerd store gives it (and only from API 1.48): the descriptor of what the ID
		// names, whose digest is then the ID.
		Descriptor *struct {
			Digest string `json:"digest"`
		}
	}

	found, err := d.fetchWithin(ctx, version, "/images/"+url.PathEscape(ref)+"/json", maxImage, &answer)
	if errors.Is(err, errAnswerTooLarge) {
		return nil, answerTooLarge("the image %s is described in over %d bytes (its labels, its environment): YorvoGate doesn't use an image that large", cut(ref, 128), maxImage)
	}

	if !found || err != nil {
		return nil, err
	}

	foundObject(ctx)

	var labels map[string]string
	if answer.Config != nil {
		labels = answer.Config.Labels
	}

	return &image{
		ID:         resolvedID(answer.ID),
		Tags:       answer.RepoTags,
		Labels:     labels,
		Containerd: answer.Descriptor != nil && answer.Descriptor.Digest == answer.ID,
	}, nil
}

// execInfo is what YorvoGate needs to know of an exec: its container, and what it runs.
type execInfo struct {
	ContainerID   string
	ProcessConfig *container.ExecProcessConfig
}

// Exec looks an exec up; nil when there's none.
func (d *Docker) Exec(ctx context.Context, version, id string) (*execInfo, error) {
	var answer execInfo

	found, err := d.get(ctx, version, "/exec/"+url.PathEscape(id)+"/json", &answer)
	if !found || err != nil {
		return nil, err
	}

	return &answer, nil
}

func (d *Docker) get(ctx context.Context, version, path string, into any) (bool, error) {
	found, err := d.fetch(ctx, version, path, into)
	if found {
		// The decision found an object: its time is remembered (refusals.go)
		foundObject(ctx)
	}

	return found, err
}

// fetch reads one of Docker's answers; false when it's a 404. An object may be as large as its entry
// in a list (maxEntry). A large one is read with the slot of the decision it's for, which keeps it
// until it has decided (the gate's own lookups have none).
func (d *Docker) fetch(ctx context.Context, version, path string, into any) (bool, error) {
	return d.fetchWithin(ctx, version, path, maxEntry, into)
}

// statusError is a lookup Docker answered with neither the object nor a 404.
type statusError struct {
	code int
	text string
}

func (e *statusError) Error() string { return e.text }

// errAnswerTooLarge is a lookup's: Docker's answer is over the bound.
var errAnswerTooLarge = errors.New("it's larger than YorvoGate reads")

func (d *Docker) fetchWithin(ctx context.Context, version, path string, bound int64, into any) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/v"+version+path, nil)
	if err != nil {
		return false, err
	}

	// Docker's logs (and tests) tell YorvoGate's own lookups from what it forwards.
	req.Header.Set("User-Agent", "yorvogate")

	res, err := d.client.Do(req)
	if err != nil {
		if d.onDown != nil && ctx.Err() == nil {
			d.onDown(err)
		}

		return false, fmt.Errorf("asking Docker: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode == http.StatusNotFound {
		return false, nil
	}

	if res.StatusCode != http.StatusOK {
		return false, &statusError{code: res.StatusCode, text: fmt.Sprintf("asking Docker %s: %s", path, res.Status)}
	}

	body := &io.LimitedReader{R: res.Body, N: bound}

	var head bytes.Buffer
	if _, err := io.CopyN(&head, body, min(largeEntry+1, bound)); err != nil && err != io.EOF {
		return false, fmt.Errorf("the answer of Docker to %s: %w", path, err)
	}

	if head.Len() > largeEntry {
		slot, _ := ctx.Value(lookupKey{}).(*largeSlot)
		if err := slot.keep(ctx); err != nil {
			return false, err
		}
	}

	if err := json.NewDecoder(io.MultiReader(&head, body)).Decode(into); err != nil {
		if body.N == 0 {
			return false, fmt.Errorf("the answer of Docker to %s: %w (%d bytes)", path, errAnswerTooLarge, bound)
		}

		return false, fmt.Errorf("the answer of Docker to %s: %w", path, err)
	}

	return true, nil
}

// listed is an object of a list: its ID (a volume's name), its name (a container's first) and labels;
// a container's names and state too.
type listed struct {
	ID     string
	Name   string
	Labels map[string]string
	Names  []string
	State  string
}

// labeled gives each the containers (all of them, stopped included), networks or volumes that carry a
// label, one by one, as Docker filters them. Nothing is kept of one once each returns. A large one is
// read with the slot of the scope that asks (nil for what the gate does itself).
func (d *Docker) labeled(ctx context.Context, version, kind, key, value string, large *largeSlot, each func(listed)) error {
	filter, err := json.Marshal(map[string][]string{"label": {key + "=" + value}})
	if err != nil {
		return err
	}

	return d.list(ctx, version, kind, string(filter), large, each)
}

// list gives each every container (stopped included), network or volume the filters match, one by one.
func (d *Docker) list(ctx context.Context, version, kind, filters string, large *largeSlot, each func(listed)) error {
	query := ""
	if filters != "" {
		query = "&filters=" + url.QueryEscape(filters)
	}

	one := func(raw json.RawMessage) error {
		var o struct {
			ID     string `json:"Id"`
			Name   string
			Names  []string
			State  string
			Labels map[string]string
		}
		if err := json.Unmarshal(raw, &o); err != nil {
			return err
		}

		l := listed{ID: o.ID, Name: o.Name, Labels: o.Labels, Names: o.Names, State: o.State}

		switch kind {
		case "container":
			if l.Name = ""; len(o.Names) > 0 {
				l.Name = strings.TrimPrefix(o.Names[0], "/")
			}
		case "volume":
			l.ID = o.Name
		}

		each(l)

		return nil
	}

	switch kind {
	case "container":
		return d.entries(ctx, version, "/containers/json?all=1"+query, kind, large, one)
	case "network":
		return d.entries(ctx, version, "/networks?"+strings.TrimPrefix(query, "&"), kind, large, one)
	case "volume":
		return d.entries(ctx, version, "/volumes?"+strings.TrimPrefix(query, "&"), kind, large, one)
	}

	return fmt.Errorf("no such kind: %s", kind)
}

// listStall is how long Docker may send nothing of a list. A list has no time limit as a whole: a long
// one is slow, not refused.
var listStall = 30 * time.Second

// entries gives each the entries of one of Docker's lists, as they're read.
func (d *Docker) entries(ctx context.Context, version, path, kind string, large *largeSlot, each func(json.RawMessage) error) error {
	return d.reading(ctx, version, path, func(r io.Reader) error {
		l := newListReader(ctx, r, kind, maxEntry, failsList, large)

		if kind == "volume" {
			return l.volumes(func(string) error {
				_, err := l.list(each)

				return err
			}, func(string, json.RawMessage) error { return nil })
		}

		_, err := l.list(each)

		return err
	})
}

// reading has read read one of Docker's lists as it comes.
func (d *Docker) reading(ctx context.Context, version, path string, read func(io.Reader) error) error {
	reading, cancel := context.WithCancel(ctx)
	defer cancel()

	stall := time.AfterFunc(listStall, cancel)
	defer stall.Stop()

	req, err := http.NewRequestWithContext(reading, http.MethodGet, "http://docker/v"+version+path, nil)
	if err != nil {
		return err
	}

	req.Header.Set("User-Agent", "yorvogate")

	res, err := d.lists.Do(req)
	if err != nil {
		if d.onDown != nil && ctx.Err() == nil {
			d.onDown(err)
		}

		return fmt.Errorf("asking Docker: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("asking Docker %s: %s", path, res.Status)
	}

	// Docker's silence alone counts: not the time what's read takes to be used, or to wait for its slot
	stall.Stop()

	err = read(readerFunc(func(p []byte) (int, error) {
		stall.Reset(listStall)
		defer stall.Stop()

		return res.Body.Read(p)
	}))
	if err != nil {
		return fmt.Errorf("the answer of Docker to %s: %w", path, err)
	}

	return nil
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// labels are an object's labels now; false when it's gone.
func (d *Docker) labels(ctx context.Context, version, kind, id string) (map[string]string, bool, error) {
	lookup := map[string]func(context.Context, string, string) (*object, error){"container": d.Container, "network": d.Network, "volume": d.Volume}[kind]

	o, err := lookup(ctx, version, id)
	if err != nil || o == nil {
		return nil, false, err
	}

	return o.Labels, true, nil
}

// remove removes a container (stopped first, as docker stop does, then removed with its anonymous
// volumes), a network or a volume, by its ID. One already gone is removed.
func (d *Docker) remove(ctx context.Context, version, kind, id string, grace time.Duration) error {
	switch kind {
	case "container":
		if err := d.send(ctx, version, http.MethodPost, fmt.Sprintf("/containers/%s/stop?t=%d", url.PathEscape(id), int(grace/time.Second))); err != nil {
			return err
		}

		return d.send(ctx, version, http.MethodDelete, "/containers/"+url.PathEscape(id)+"?v=1&force=1")
	case "network":
		return d.send(ctx, version, http.MethodDelete, "/networks/"+url.PathEscape(id))
	case "volume":
		return d.send(ctx, version, http.MethodDelete, "/volumes/"+url.PathEscape(id))
	}

	return fmt.Errorf("no such kind: %s", kind)
}

// send asks Docker to change something: fine when it's done, was already (304), or the object is
// gone (404); otherwise Docker's own message.
func (d *Docker) send(ctx context.Context, version, method, path string) error {
	req, err := http.NewRequestWithContext(ctx, method, "http://docker/v"+version+path, nil)
	if err != nil {
		return err
	}

	req.Header.Set("User-Agent", "yorvogate")

	res, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("asking Docker: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode/100 == 2 || res.StatusCode == http.StatusNotModified || res.StatusCode == http.StatusNotFound {
		return nil
	}

	var answer struct {
		Message string `json:"message"`
	}

	_ = json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&answer)

	return fmt.Errorf("asking Docker: %s: %s", res.Status, answer.Message)
}
