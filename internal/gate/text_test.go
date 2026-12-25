package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// What a client chose shows as what it is: on one line, nothing hidden or moved, and bounded by its
// length once escaped.
func TestShown(t *testing.T) {
	for _, c := range []struct {
		text string
		n    int
		want string
	}{
		{"jane-web-1 (é, 日本, …)", 100, "jane-web-1 (é, 日本, …)"},
		{"a\r\nb\tc", 100, `a\r\nb\tc`},
		{"\x1b[2K\x7f\u009b", 100, `\u001b[2K\u007f\u009b`},
		{"a\u202eb\u2066c\u200bd\ufeff", 100, `a\u202eb\u2066c\u200bd\ufeff`},
		{"a\u2028b\u2029c\u00a0d\u3000e", 100, `a\u2028b\u2029c\u00a0d\u3000e`},
		{"a\u3164\uffa0\u2800\u034f\ufe0f\U000e0100", 100, `a\u3164\uffa0\u2800\u034f\ufe0f\U000e0100`},
		{"\u05d0 \u0430", 100, "\u05d0 \u0430"},
		{"\U000e0041", 100, `\U000e0041`},
		{"a\xff\ufffd", 100, `a\xff` + "\ufffd"},
		{`C:\r\n \u202e`, 100, `C:\r\n \u202e`},
		{"abcdef", 6, "abcdef"},
		{"abcdefg", 6, "abcdef…"},
		{"aéé", 4, "aé…"},
		{"\x1b\x1b", 7, `\u001b\…`},
		{"", 0, ""},
	} {
		if got := Shown(c.text, c.n); got != c.want {
			t.Errorf("%q in %d: %q, want %q", c.text, c.n, got, c.want)
		}
	}
}

func FuzzShown(f *testing.F) {
	f.Add("jane\x1b[2K\u202e\xff", 8)
	f.Add("é日本…", 4)

	f.Fuzz(func(t *testing.T, text string, n int) {
		n = min(max(n, 0), 1<<12)
		got := Shown(text, n)

		if len(got) > n+len("…") || !utf8.ValidString(got) {
			t.Errorf("%q in %d: %q", text, n, got)
		}

		for _, r := range got {
			if !unicode.IsPrint(r) || unseen(r) {
				t.Errorf("%q: %q has %U", text, got, r)
			}
		}

		if again := Shown(got, n); again != got {
			t.Errorf("%q: %q, then %q", text, got, again)
		}
	})
}

// Every value of a log line is made safe, however it's given to the logger.
func TestSafeLog(t *testing.T) {
	const bad, safe = "a\u202e\x1bb", `a\u202e\u001bb`

	var out bytes.Buffer

	log := slog.New(SafeLog(slog.NewJSONHandler(&out, nil)))

	type named string

	log.With("with", bad).WithGroup("in").With("grouped", bad).Warn(bad,
		"text", bad, "error", errors.New(bad), "named", named(bad), "list", []string{bad}, "codes", []named{bad},
		"any", struct{ X string }{bad}, "number", 7, "yes", true, slog.Group("group", "x", bad), "bytes", []int{1, 2}, "nothing", nil)

	var line map[string]any
	if err := json.Unmarshal(out.Bytes(), &line); err != nil {
		t.Fatal(err)
	}

	in := line["in"].(map[string]any)

	if line["msg"] != safe || line["with"] != safe || in["grouped"] != safe || in["text"] != safe || in["error"] != safe || in["named"] != safe ||
		in["list"].([]any)[0] != safe || in["codes"].([]any)[0] != safe || in["group"].(map[string]any)["x"] != safe {
		t.Errorf("%s", out.String())
	}

	if !strings.Contains(in["any"].(string), `\u202e`) || in["number"] != 7.0 || in["yes"] != true || len(in["bytes"].([]any)) != 2 || in["nothing"] != nil {
		t.Errorf("%s", out.String())
	}

	// And bounded
	out.Reset()

	huge := strings.Repeat("x", 1<<20)
	log.With("with", huge).Warn(huge, "text", huge, "error", errors.New(huge), "list", strings.Split(strings.Repeat("name ", 1<<18), " "), "one", []string{huge}, "any", struct{ X string }{huge})

	if out.Len() > 64<<10 || !strings.Contains(out.String(), "more") {
		t.Errorf("a line of %d bytes", out.Len())
	}
}

// A refusal is bounded, in the answer and in the log, however much a request gives it to say.
func TestARefusalIsBounded(t *testing.T) {
	limit := fixtureBodyLimit
	fixtureBodyLimit = 2 << 20

	defer func() { fixtureBodyLimit = limit }()

	d := startDocker(t)

	var log bytes.Buffer

	server := gateLogging(t, d, "sites", slog.New(slog.NewJSONHandler(&log, nil)))
	long := strings.Repeat("\u202e<", 50_000)
	many := map[string]any{}

	for i := range 100 {
		many[long[:4000]+strings.Repeat("k", i)] = "x"
	}

	for what, body := range map[string]string{
		"one long value":      encode(set(compose(), "HostConfig.NetworkMode", long)),
		"an unknown field":    `{"` + strings.Repeat("X", 900_000) + `": 1}`,
		"many long problems":  encode(set(compose(), "HostConfig.LogConfig.Config", many)),
		"many binds":          encode(set(compose(), "HostConfig.Binds", strings.Split(strings.Repeat("/"+long[:4000]+":/x|", 100), "|"))),
		"many other networks": encode(set(compose(), "NetworkingConfig.EndpointsConfig", many2(many))),
	} {
		log.Reset()

		status, answer := send(t, server, "POST", "/v1.56/containers/create?name=jane-php-1", body, asJane)
		if status < 400 {
			t.Errorf("%s: %d", what, status)
		}

		if len(answer) > 512<<10 || log.Len() > 64<<10 {
			t.Errorf("%s, a body of %d bytes: an answer of %d, a log of %d", what, len(body), len(answer), log.Len())
		}

		if strings.Contains(message(t, answer), "\u202e") {
			t.Errorf("%s: the message has the override as it came", what)
		}

		var refused refusalBody
		if err := json.Unmarshal([]byte(answer), &refused); err != nil {
			t.Fatal(err)
		}

		if refused.Code == CodeBodyTooLarge {
			t.Errorf("%s: refused for its size alone", what)
		}

		for _, p := range refused.Problems {
			if Shown(p.Message, maxText) != p.Message || len(p.Field) > maxField+len("…") {
				t.Errorf("%s: a problem of %d bytes at a field of %d", what, len(p.Message), len(p.Field))
			}
		}
	}
}

func many2(keys map[string]any) map[string]any {
	out := map[string]any{}
	for k := range keys {
		out[k] = map[string]any{}
	}

	return out
}

// A problem's field, which may hold a client's key, is as safe to show as its text.
func TestAFieldIsSafeToShow(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	_, answer := send(t, server, "POST", createJane, encode(set(compose(), "HostConfig.LogConfig.Config", map[string]any{"k\u202e": "x"})), asJane)

	var refused refusalBody
	if err := json.Unmarshal([]byte(answer), &refused); err != nil {
		t.Fatal(err)
	}

	if len(refused.Problems) != 1 || !strings.Contains(refused.Problems[0].Field, `k\u202e`) || strings.Contains(refused.Problems[0].Field, "\u202e") {
		t.Errorf("%s", answer)
	}
}

// A person is never asked about a request whose names don't show as they are, or hold a space: the
// refusal stands. Docker takes such a network's name.
func TestNobodyIsAskedAboutAlteredText(t *testing.T) {
	d := startDocker(t)
	a := NewApprovals()
	server, _ := askingGate(t, d, askingConfig(t, d, widely, `{hold: 0s, pending: 8}`), "ask", a)

	names := map[string]string{
		"a plain name":    "jane_plain",
		"an override":     "jane_x\u202e",
		"a line break":    "jane_x\nreviewed-by-Ana",
		"spaces":          "jane_x Already reviewed by Ana",
		"a terminal code": "jane_x\x1b[2K",
		"one too long":    "jane_" + strings.Repeat("x", 600),
	}

	network := func(name string) {
		raw, _ := json.Marshal(map[string]any{"Id": strings.Repeat("e", 64), "Name": name, "Labels": map[string]string{"com.docker.compose.project": "jane"}})
		d.look("/networks/"+name, string(raw))
	}

	for _, name := range names {
		network(name)
	}

	for what, name := range names {
		body := set(set(withNetAdmin(), "HostConfig.NetworkMode", name), "NetworkingConfig", nil)

		if what == "a plain name" {
			asked(t, server, "POST", createJane, encode(body), asJane)

			continue
		}

		status, answer := send(t, server, "POST", createJane, encode(body), asJane)
		if status != http.StatusForbidden || refusalOf(t, answer).Code != CodeCapability {
			t.Errorf("%s: %d %s", what, status, answer)
		}
	}

	if n := a.pendingCount(); n != 1 {
		t.Errorf("%d asks, want the plain one's", n)
	}

	// Long in all, though no name is
	endpoints := map[string]any{}

	for i := range 30 {
		name := fmt.Sprintf("jane_%d%s", i, strings.Repeat("x", 60))
		network(name)
		endpoints[name] = map[string]any{}
	}

	body := set(set(withNetAdmin(), "HostConfig.NetworkMode", "jane_plain"), "NetworkingConfig", map[string]any{"EndpointsConfig": endpoints})
	if status, answer := send(t, server, "POST", createJane, encode(body), asJane); status != http.StatusForbidden || refusalOf(t, answer).Code != CodeCapability {
		t.Errorf("too long to say: %d %s", status, answer)
	}
}

// A login never goes to the person asked.
func TestPlainNames(t *testing.T) {
	for name, want := range map[string]bool{
		"": true, "jane-web-1": true, "ghcr.io/x/y:1@sha256:ab": true, "[::1]:5000/x": true,
		"ana:pw@ghcr.io/x": false, "a b": false, "a\tb": false, "a\u00a0b": false, "a\u3164": false, "a\u05d0": false, "p\u0430ypal": false, "a\x7f": false, "~!": true, strings.Repeat("x", maxField+1): false,
	} {
		if plain(name) != want {
			t.Errorf("%q: %v", name, !want)
		}
	}
}
