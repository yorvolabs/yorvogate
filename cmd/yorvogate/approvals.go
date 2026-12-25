package main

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

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/gate"
)

// approval is an ask as the admin socket says it (schemas/yorvogate-approval.v1.schema.json).
type approval struct {
	ID       string `json:"id"`
	Listener string `json:"listener"`
	Scope    string `json:"scope"`
	Endpoint string `json:"endpoint"`
	State    string `json:"state"`
	Expires  string `json:"expires"`
	Key      string `json:"request_key"`
	Effects  struct {
		Asks []struct {
			Kind   string `json:"kind"`
			Value  string `json:"value"`
			Field  string `json:"field"`
			Policy string `json:"policy"`
		} `json:"asks"`
		Summary string `json:"summary"`
	} `json:"effects"`
	Decided *struct {
		At      string  `json:"at"`
		PeerUID *uint32 `json:"peer_uid"`
		By      string  `json:"by"`
	} `json:"decided"`
}

// approvals lists, shows, approves or denies asks, on the admin listener's unix socket of the
// configuration at path, as args say (checkApprovals). With asJSON, it prints what the socket answers.
func approvals(path string, args []string, by string, asJSON bool, stdout io.Writer) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}

	socket, ok := strings.CutPrefix(adminAddress(c), "unix://")
	if !ok {
		return errors.New("approvals are answered on the admin listener's unix socket: the configuration has none (admin.address: unix:///…)")
	}

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}

	call := func(method, target string, body []byte) ([]byte, error) {
		req, err := http.NewRequest(method, "http://admin"+target, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}

		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()

		answer, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
		if err != nil {
			return nil, err
		}

		if res.StatusCode != http.StatusOK {
			var refused struct{ Message string }
			if json.Unmarshal(answer, &refused) == nil && refused.Message != "" {
				return answer, errors.New(strings.TrimPrefix(refused.Message, "yorvogate: "))
			}

			return answer, fmt.Errorf("the admin listener answered %s", res.Status)
		}

		return answer, nil
	}

	switch args[0] {
	case "list":
		answer, err := call(http.MethodGet, "/approvals", nil)
		if err != nil {
			return err
		}

		if asJSON {
			_, err := stdout.Write(answer)

			return err
		}

		var list struct{ Approvals []approval }
		if err := json.Unmarshal(answer, &list); err != nil {
			return err
		}

		if len(list.Approvals) == 0 {
			fmt.Fprintln(stdout, "no asks")
		}

		for _, a := range list.Approvals {
			printLine(stdout, "%s  %s  %s/%s  %s  until %s", a.ID, a.State, a.Listener, a.Scope, a.Endpoint, a.Expires)
			printLine(stdout, "  %s", a.Effects.Summary)
		}

		return nil
	case "show":
		answer, err := call(http.MethodGet, "/approvals/"+url.PathEscape(args[1]), nil)
		if err != nil {
			return err
		}

		return printApproval(stdout, answer, asJSON)
	default: // approve, deny (checkApprovals)
		body, _ := json.Marshal(map[string]string{"decision": args[0], "by": by})

		answer, err := call(http.MethodPost, "/approvals/"+url.PathEscape(args[1]), body)
		if err != nil {
			return err
		}

		return printApproval(stdout, answer, asJSON)
	}
}

func printApproval(stdout io.Writer, answer []byte, asJSON bool) error {
	if asJSON {
		_, err := stdout.Write(answer)

		return err
	}

	var a approval
	if err := json.Unmarshal(answer, &a); err != nil {
		return err
	}

	// What's asked first, then the sentence with the names the client chose
	printLine(stdout, "%s  %s  %s/%s  %s  until %s", a.ID, a.State, a.Listener, a.Scope, a.Endpoint, a.Expires)
	printLine(stdout, "  request key %s", a.Key)

	for _, x := range a.Effects.Asks {
		printLine(stdout, "  asks %s %s at %s (%s)", x.Kind, x.Value, x.Field, x.Policy)
	}

	printLine(stdout, "  %s", a.Effects.Summary)

	if a.Decided != nil {
		who := "a peer the socket didn't name"
		if a.Decided.PeerUID != nil {
			who = fmt.Sprintf("uid %d", *a.Decided.PeerUID)
		}

		if a.Decided.By != "" {
			who += " (" + a.Decided.By + ")"
		}

		printLine(stdout, "  decided at %s by %s", a.Decided.At, who)
	}

	return nil
}

// maxPrinted bounds a line a command prints.
const maxPrinted = 8 << 10

// printLine prints one line, safe to show whatever is in it: the gate that answers may be an earlier
// one, which doesn't escape what a client chose.
func printLine(stdout io.Writer, format string, args ...any) {
	fmt.Fprintln(stdout, gate.Shown(fmt.Sprintf(format, args...), maxPrinted))
}

func adminAddress(c *config.Config) string {
	if c.Admin == nil {
		return ""
	}

	return c.Admin.Address
}
