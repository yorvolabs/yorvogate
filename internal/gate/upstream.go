package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/route"
)

// Upstream is Docker's socket, which allowed requests are forwarded to.
type Upstream struct {
	proxy *httputil.ReverseProxy
	// The scopes' creates under way
	creating *creating
}

// NewUpstream forwards to the configuration's Docker socket. Every answer advertises an API version
// the gate accepts, never a newer one, so a client that negotiates (the Docker CLI, Compose, buildx)
// asks for a version the gate serves, whatever version Docker itself has.
func NewUpstream(c *config.Config, log *slog.Logger) *Upstream {
	socket := c.UpstreamSocket()

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 0, // pulls, builds and waits answer when they're done
		DisableCompression:    true,
	}

	creating := newCreating()

	return &Upstream{creating: creating, proxy: &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "docker"
			pr.Out.Host = "docker"
		},
		Transport: createTransport{transport, creating},
		// What the proxy itself says (a body cut short), as a JSON line like every other
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		// A rule may change Docker's answer before the client sees it (a list or an inspection with
		// other scopes' objects left out).
		ModifyResponse: func(res *http.Response) error {
			// Docker switches a stream to its own protocol, whatever was asked for. A client that asked
			// for another can't read it: its doing, not Docker's.
			if asked, got := res.Request.Header.Get("Upgrade"), res.Header.Get("Upgrade"); res.StatusCode == http.StatusSwitchingProtocols && !strings.EqualFold(asked, got) {
				return refuse(http.StatusBadRequest, CodeUpgradeOnly, at(inHeader, "Upgrade"), allowRequired(got), "Docker switched the stream to %s, which the request didn't ask for", cut(got, 64))
			}

			// The API versions of the request's configuration (a reload may change them)
			lowest, highest := configOf(res.Request.Context(), c).Versions()

			if v := res.Header.Get("Api-Version"); v != "" {
				res.Header.Set("Api-Version", clamp(v, highest))
			}

			rule, ok := res.Request.Context().Value(answerKey{}).(answerRule)
			if versionPath.MatchString(res.Request.URL.Path) && res.Request.Method == http.MethodGet {
				// Every listener's: the API versions both serve; then a scope's rule, if it has one
				change := rule.change
				rule.change, ok = func(body []byte) ([]byte, error) {
					body, err := versionAnswer(body, lowest, highest)
					if err != nil || change == nil {
						return body, err
					}

					return change(body)
				}, true
			}

			filter, streamed := res.Request.Context().Value(answerStreamKey{}).(listFilter)

			if !ok && !streamed {
				return nil
			}

			if res.StatusCode != http.StatusOK {
				// Docker's error goes as it is. Another success would go without the check it needs
				if res.StatusCode < 300 {
					return refuse(http.StatusBadGateway, CodeUndecided, nowhere, nothingAllowed, "Docker answered %d, and YorvoGate checks its answer only with 200", res.StatusCode)
				}

				return nil
			}

			if streamed {
				// A list: each entry that's the scope's is passed on as it's read. A fault once the
				// answer has started cuts the connection, so half a list never looks whole.
				list := newFilteredList(res.Request.Context(), res.Body, filter)
				res.Body = list

				length, err := list.begin()
				if err != nil {
					// The proxy closes the body
					return err
				}

				res.ContentLength = int64(length)
				res.Header.Del("Content-Length")
				res.Header.Del("Content-Encoding")

				if length >= 0 {
					res.Header.Set("Content-Length", strconv.Itoa(length))
				}

				return nil
			}

			// One object's: read whole, within its bound
			answer, err := rule.apply(res.Request.Context(), res.Body)
			if err != nil {
				return err
			}

			res.Body, res.ContentLength = answer, answer.Size()
			res.Header.Set("Content-Length", strconv.FormatInt(answer.Size(), 10))
			res.Header.Del("Content-Encoding")

			return nil
		},
		// Logs, attach, events and pulls are streams: each piece is passed on as it comes.
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// An answer YorvoGate doesn't pass on (too large): refused, saying so
			var refused *refusal
			if errors.As(err, &refused) {
				msg := "Docker's answer not passed on"
				if refused.code == CodeScopeExpired {
					msg = "not forwarded"
				}

				// As the request's other lines: its ID, its listener, its scope
				entry, ok := r.Context().Value(entryKey{}).(*slog.Logger)
				if !ok {
					entry = log.With("method", r.Method, "path", loggedPath(r.URL.EscapedPath()))
				}

				entry.Warn(msg, "code", refused.code, "reason", refused.reason)
				if refused.retryAfter > 0 {
					w.Header().Set("Retry-After", strconv.Itoa(refused.retryAfter))
				}

				answerRefusal(w, refused)

				return
			}

			// The client's body stopped arriving: the client's doing, not Docker's (the server ends
			// the request when its body's read fails, so the error here may be only that)
			if body, ok := r.Context().Value(stalledKey{}).(*stalled); errors.Is(err, errStalled) || ok && body.tripped.Load() {
				answerRefusal(w, refuse(http.StatusBadRequest, CodeBodyStalled, at(inBody, ""), nothingAllowed, "the request's body stopped arriving (nothing for %v)", loadStall))

				return
			}

			// The client went, or YorvoGate ended the request (its scope revoked): Docker didn't fail
			if failed, ok := r.Context().Value(dockerFailedKey{}).(func(error)); ok && r.Context().Err() == nil {
				failed(err)
			}

			answerRefusal(w, refuse(http.StatusBadGateway, CodeDockerUnreachable, nowhere, nothingAllowed, "Docker didn't answer"))
		},
	}}
}

// versionPath is system.version's path.
var versionPath = regexp.MustCompile(`^/v[0-9]+\.[0-9]+/version$`)

// clamp is the newest API version both Docker and the gate serve: Docker's, or the gate's highest
// if Docker's is newer. A Docker older than the gate's lowest keeps its own (no version is served by
// both, and its clients' requests are refused, saying why). One that isn't a version is left as it is.
func clamp(v string, highest route.Version) string {
	parsed, err := route.ParseVersion(v)
	if err != nil || !highest.Less(parsed) {
		return v
	}

	return highest.String()
}

// clampMin is the oldest API version both serve: Docker's minimum, or the gate's lowest if Docker's
// is older.
func clampMin(v string, lowest route.Version) string {
	parsed, err := route.ParseVersion(v)
	if err != nil || !parsed.Less(lowest) {
		return v
	}

	return lowest.String()
}

// versionAnswer is system.version's answer with the API versions both Docker and the gate serve: the
// server's, and its Engine component's. The rest is Docker's, as it was.
func versionAnswer(body []byte, lowest, highest route.Version) ([]byte, error) {
	var answer map[string]json.RawMessage
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, err
	}

	fix := func(fields map[string]json.RawMessage) {
		var v string
		if raw, ok := fields["ApiVersion"]; ok && json.Unmarshal(raw, &v) == nil {
			fields["ApiVersion"], _ = json.Marshal(clamp(v, highest))
		}

		if raw, ok := fields["MinAPIVersion"]; ok && json.Unmarshal(raw, &v) == nil {
			fields["MinAPIVersion"], _ = json.Marshal(clampMin(v, lowest))
		}
	}

	fix(answer)

	if raw, ok := answer["Components"]; ok {
		var components []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &components); err == nil {
			for _, component := range components {
				var details map[string]json.RawMessage
				if json.Unmarshal(component["Details"], &details) == nil && details != nil {
					fix(details)
					component["Details"], _ = encodeJSON(details)
				}
			}

			answer["Components"], _ = encodeJSON(components)
		}
	}

	return encodeJSON(answer)
}

// entryKey carries, in a forwarded request's context, the log its lines go to.
type entryKey struct{}

// answerKey carries, in a forwarded request's context, the answerRule Docker's answer goes through.
type answerKey struct{}

// answerStreamKey carries the listFilter a rule has Docker's answer go through.
type answerStreamKey struct{}

// maxAnswer bounds an answer of one object's that a rule changes (an inspection, info): kilobytes.
var maxAnswer int64 = 16 << 20

// Forward sends an allowed request to Docker, and its answer back. An HTTP upgrade (attach, exec)
// becomes a stream both ways once Docker accepts it.
func (u *Upstream) Forward(w http.ResponseWriter, r *http.Request) {
	u.proxy.ServeHTTP(w, r)
}

// encodeJSON is json.Marshal, but for "<", ">" and "&", which it leaves as they are: escaped, each
// takes six bytes, and a scope chooses how many there are.
func encodeJSON(v any) ([]byte, error) {
	var b bytes.Buffer

	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)

	if err := encoder.Encode(v); err != nil {
		return nil, err
	}

	// Without the line's end the encoder adds
	return b.Bytes()[:b.Len()-1], nil
}
