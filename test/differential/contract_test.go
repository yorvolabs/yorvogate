package differential

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// decision is what the gate does with a request: "allow", or "refuse <status> <code>".
func (s *suite) decision(r request) string {
	o := s.send(r)
	if o.kind != refusedByGate {
		return "allow"
	}

	var answer struct{ Code string }
	_ = json.Unmarshal(o.body, &answer)

	// (a HEAD's refusal has no body, so no code)
	return strings.TrimSpace(fmt.Sprintf("refuse %d %s", o.status, answer.Code))
}

// table is a contract file's rows, "<endpoint> | <request> | <decision> [| ...]", by endpoint and
// request.
func table(t *testing.T, path string) map[[2]string][]string {
	t.Helper()

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	rows := map[[2]string][]string{}

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		fields := strings.Split(line, " | ")
		if len(fields) < 3 {
			t.Fatalf("%s: %q", path, line)
		}

		key := [2]string{fields[0], fields[1]}
		if _, twice := rows[key]; twice {
			t.Fatalf("%s: %q twice", path, key)
		}

		rows[key] = fields[2:]
	}

	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}

	return rows
}

// frozenRequest is a row of requests.jsonl: a request as the suite writes it on the wire.
type frozenRequest struct {
	Endpoint string      `json:"endpoint"`
	Name     string      `json:"request"`
	Method   string      `json:"method"`
	Target   string      `json:"target"`
	Header   [][2]string `json:"header"`
	Body     []byte      `json:"body,omitempty"`
	Framing  string      `json:"framing,omitempty"`
}

func frozenRequests(t *testing.T, folder string) map[[2]string]request {
	t.Helper()

	content, err := os.ReadFile(folder + "inputs/differential/requests.jsonl")
	if err != nil {
		t.Fatal(err)
	}

	requests := map[[2]string]request{}

	for line := range strings.Lines(string(content)) {
		var r frozenRequest
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}

		requests[[2]string{r.Endpoint, r.Name}] = request{method: r.Method, target: r.Target, header: r.Header, body: r.Body, framing: r.Framing}
	}

	return requests
}

// sections are a changelog's, by version ("Unreleased" too).
func sections(changelog string) map[string]string {
	found := map[string]string{}

	for _, section := range strings.Split("\n"+changelog, "\n## [")[1:] {
		version, rest, _ := strings.Cut(section, "]")
		found[version] = rest
	}

	return found
}

// unlisted are the Breaking (security) entries of releases after 1.0.0, and of what's unreleased once
// 1.0.0 is out, with no row of security-exceptions.txt: each entry names its reason code, and a row of
// its version has it.
func unlisted(changelog string, exceptions map[[2]string][]string) []string {
	all := sections(changelog)
	if _, out := all["1.0.0"]; !out {
		return nil
	}

	rows := map[[2]string]bool{}
	for _, row := range exceptions {
		if decision := strings.Fields(row[0]); len(row) > 1 && len(decision) == 3 {
			rows[[2]string{row[1], decision[2]}] = true
		}
	}

	var missing []string

	for version, text := range all {
		if version != "Unreleased" && (!strings.HasPrefix(version, "1.") || strings.HasPrefix(version, "1.0.0")) {
			continue
		}

		_, entries, found := strings.Cut(text, "\n### Breaking (security)\n")
		if !found {
			continue
		}

		entries, _, _ = strings.Cut(entries, "\n### ")

		for _, entry := range strings.Split("\n"+entries, "\n- ")[1:] {
			listed := false

			for i, code := range strings.Split(entry, "`") {
				listed = listed || i%2 == 1 && rows[[2]string{version, code}]
			}

			if !listed {
				missing = append(missing, fmt.Sprintf("CHANGELOG %s: a Breaking (security) entry with no row in security-exceptions.txt for its version and code: %.80q", version, entry))
			}
		}
	}

	return missing
}

func TestASecurityEntryNeedsItsRow(t *testing.T) {
	const entry = "\n\n### Breaking (security)\n\n- X is refused (`policy.mount`).\n\n### Added\n\n- Y (`policy.exec`).\n"

	row := func(version, code string) map[[2]string][]string {
		return map[[2]string][]string{{"container.create", "x"}: {"refuse 403 " + code, version, "none"}}
	}

	for name, x := range map[string]struct {
		changelog string
		rows      map[[2]string][]string
		missing   int
	}{
		"before 1.0.0":          {"## [Unreleased]" + entry, nil, 0},
		"1.0.0's own":           {"## [1.0.0] - 2027-01-01" + entry + "## [1.0.0-rc.2] - 2026-12-30" + entry, nil, 0},
		"unreleased, after it":  {"## [Unreleased]" + entry + "## [1.0.0] - 2027-01-01\n", nil, 1},
		"a patch":               {"## [1.0.1] - 2027-01-02" + entry + "## [1.0.0] - 2027-01-01\n", nil, 1},
		"a patch with its row":  {"## [1.0.1] - 2027-01-02" + entry + "## [1.0.0] - 2027-01-01\n", row("1.0.1", "policy.mount"), 0},
		"another version's row": {"## [1.1.0] - 2027-01-02" + entry + "## [1.0.0] - 2027-01-01\n", row("1.0.1", "policy.mount"), 1},
		"another code's row":    {"## [1.0.1] - 2027-01-02" + entry + "## [1.0.0] - 2027-01-01\n", row("1.0.1", "policy.exec"), 1},
	} {
		if got := unlisted("# Changelog\n\n"+x.changelog, x.rows); len(got) != x.missing {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// 1.0's requests, decided on with 1.0's configuration and scopes, get 1.0's
// decisions: the same allow, or the same refusal (status and code). A row of
// security-exceptions.txt is the one way past: a request that reaches beyond its scope may be
// refused in any 1.x, as its CHANGELOG entry says (Breaking (security), with its code).
func TestThe10CorpusDecidesTheSame(t *testing.T) {
	s := newSuite(t)

	// To write decisions.txt and requests.jsonl before 1.0: YGD_PRINT_DECISIONS=1
	if os.Getenv("YGD_PRINT_DECISIONS") == "1" {
		show := func(endpoint, name string, r request) {
			encoded, _ := json.Marshal(frozenRequest{endpoint, name, r.method, r.target, r.header, r.body, r.framing})
			fmt.Printf("%s | %s | %s\n%s\n", endpoint, name, s.decision(r), encoded)
		}

		for _, b := range bases {
			show(b.endpoint, "base", b.req(t))
		}

		for _, a := range attacks {
			show(a.endpoint, a.name, a.req(t))
		}

		return
	}

	// What's sent is what 1.0 decided on, byte for byte, whatever the corpus says by now
	now := map[[2]string]string{}
	for key, r := range frozenRequests(t, "../contract/1.0/") {
		now[key] = s.decision(r)
	}

	changelog, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}

	exceptions := table(t, "../contract/1.0/security-exceptions.txt")
	for _, problem := range unlisted(string(changelog), exceptions) {
		t.Error(problem)
	}

	decisions := table(t, "../contract/1.0/decisions.txt")
	for key, row := range exceptions {
		// <decision> | <version> | <advisory>, and for a request 1.0's corpus hasn't, itself
		if len(row) < 3 || len(row) > 4 || !strings.HasPrefix(row[0], "refuse ") || len(strings.Fields(row[0])) != 3 {
			t.Errorf("security-exceptions.txt %q: %q is not a refusal | version | advisory [| request]", key, row)

			continue
		}

		why, none := strings.CutPrefix(key[1], "none: ")

		switch _, corpus := decisions[key]; {
		case len(row) == 4:
			method, rest, _ := strings.Cut(row[3], " ")
			target, body, _ := strings.Cut(rest, " ")

			ctype := ""
			if body != "" {
				ctype = "application/json"
			}

			if got := s.decision(asJane(method, target, ctype, []byte(body))); corpus || got != row[0] {
				t.Errorf("security-exceptions.txt %q: %s; the row says %s", key, got, row[0])
			}
		case !corpus && (!none || strings.TrimSpace(why) == ""):
			t.Errorf("security-exceptions.txt %q: neither a request of decisions.txt, nor one of its own, nor \"none: <why no request shows it>\"", key)
		}

		code := strings.Fields(row[0])[2]

		section := sections(string(changelog))[row[1]]

		if !strings.Contains(section, "Breaking (security)") || !strings.Contains(section, "`"+code+"`") || (row[2] != "none" && !strings.Contains(section, row[2])) {
			t.Errorf("security-exceptions.txt %q: no Breaking (security) entry with %s and %s in %s's CHANGELOG section", key, code, row[2], row[1])
		}
	}

	// The requests a later release froze, on the same world: a decision of its own can't be 1.0's row
	folders, err := filepath.Glob("../contract/[0-9]*.[0-9]*.[0-9]*/decisions.txt")
	if err != nil {
		t.Fatal(err)
	}

	for _, file := range folders {
		requests := frozenRequests(t, filepath.Dir(file)+"/")

		for key, row := range table(t, file) {
			if _, twice := decisions[key]; twice {
				t.Errorf("%s %q: decided by an earlier release", file, key)

				continue
			}

			decisions[key] = row
			if r, ok := requests[key]; ok {
				now[key] = s.decision(r)
			}
		}
	}

	for key, row := range decisions {
		want := row[0]
		if e, ok := exceptions[key]; ok {
			want = e[0]
		}

		got, ok := now[key]
		if !ok {
			t.Errorf("%s %q: a request of 1.0's corpus that's gone", key[0], key[1])

			continue
		}

		if got != want {
			t.Errorf("%s %q: %s; 1.0 decided %s", key[0], key[1], got, want)
		}
	}
}
