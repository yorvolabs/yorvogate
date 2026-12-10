package gate

import (
	"context"
	"encoding/json"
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
	host   hostPlatform
	// Told when Docker didn't answer a lookup, and why (a gate's: Docker's defaults are read again
	// before anything is forwarded, when it's Docker that's down)
	onDown func(error)
}

// NewDocker asks Docker through its unix socket.
func NewDocker(socket string) *Docker {
	dialer := &net.Dialer{Timeout: 10 * time.Second}

	return &Docker{client: &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", socket)
			},
			MaxIdleConns: 8,
		},
	}}
}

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

	found, err := d.get(ctx, version, "/images/"+url.PathEscape(ref)+"/json", &answer)
	if !found || err != nil {
		return nil, err
	}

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

// fetch reads one of Docker's answers; false when it's a 404.
func (d *Docker) fetch(ctx context.Context, version, path string, into any) (bool, error) {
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
		return false, fmt.Errorf("asking Docker %s: %s", path, res.Status)
	}

	if err := json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(into); err != nil {
		return false, fmt.Errorf("the answer of Docker to %s: %w", path, err)
	}

	return true, nil
}

// listed is an object a removal lists: its ID (a volume's name), its name and its labels.
type listed struct {
	ID     string
	Name   string
	Labels map[string]string
}

// labeled lists the containers (all of them, stopped included), networks or volumes that carry a
// label, as Docker filters them.
func (d *Docker) labeled(ctx context.Context, version, kind, key, value string) ([]listed, error) {
	filter, err := json.Marshal(map[string][]string{"label": {key + "=" + value}})
	if err != nil {
		return nil, err
	}

	query := "filters=" + url.QueryEscape(string(filter))

	var found []listed

	switch kind {
	case "container":
		var answer []struct {
			ID     string `json:"Id"`
			Names  []string
			Labels map[string]string
		}
		if _, err := d.fetch(ctx, version, "/containers/json?all=1&"+query, &answer); err != nil {
			return nil, err
		}

		for _, c := range answer {
			name := ""
			if len(c.Names) > 0 {
				name = strings.TrimPrefix(c.Names[0], "/")
			}

			found = append(found, listed{ID: c.ID, Name: name, Labels: c.Labels})
		}
	case "network":
		var answer []struct {
			ID     string `json:"Id"`
			Name   string
			Labels map[string]string
		}
		if _, err := d.fetch(ctx, version, "/networks?"+query, &answer); err != nil {
			return nil, err
		}

		for _, n := range answer {
			found = append(found, listed{ID: n.ID, Name: n.Name, Labels: n.Labels})
		}
	case "volume":
		var answer struct {
			Volumes []struct {
				Name   string
				Labels map[string]string
			}
		}
		if _, err := d.fetch(ctx, version, "/volumes?"+query, &answer); err != nil {
			return nil, err
		}

		for _, v := range answer.Volumes {
			found = append(found, listed{ID: v.Name, Name: v.Name, Labels: v.Labels})
		}
	default:
		return nil, fmt.Errorf("no such kind: %s", kind)
	}

	return found, nil
}

// remove removes a container (stopped first, as docker stop does, then removed with its anonymous
// volumes), a network or a volume, by its ID. One already gone is removed.
func (d *Docker) remove(ctx context.Context, version, kind, id string) error {
	switch kind {
	case "container":
		if err := d.send(ctx, version, http.MethodPost, "/containers/"+url.PathEscape(id)+"/stop?t=10"); err != nil {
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
