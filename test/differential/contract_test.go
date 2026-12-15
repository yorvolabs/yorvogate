package differential

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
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

	return fmt.Sprintf("refuse %d %s", o.status, answer.Code)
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

// The corpus's bases and attacks, decided on with 1.0's configuration and scopes, get 1.0's
// decisions: the same allow, or the same refusal (status and code). A row of
// security-exceptions.txt is the one way past: a request that reaches beyond its scope may be
// refused in any 1.x, as its CHANGELOG entry says (Breaking (security), with its code).
func TestThe10CorpusDecidesTheSame(t *testing.T) {
	s := newSuite(t)

	now := map[[2]string]string{}
	for _, b := range bases {
		now[[2]string{b.endpoint, "base"}] = s.decision(b.req(t))
	}

	for _, a := range attacks {
		now[[2]string{a.endpoint, a.name}] = s.decision(a.req(t))
	}

	// To write decisions.txt at 1.0, once: YGD_PRINT_DECISIONS=1
	if os.Getenv("YGD_PRINT_DECISIONS") == "1" {
		for _, b := range bases {
			fmt.Printf("%s | base | %s\n", b.endpoint, now[[2]string{b.endpoint, "base"}])
		}

		for _, a := range attacks {
			fmt.Printf("%s | %s | %s\n", a.endpoint, a.name, now[[2]string{a.endpoint, a.name}])
		}

		return
	}

	changelog, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}

	exceptions := table(t, "../contract/1.0/security-exceptions.txt")
	for key, row := range exceptions {
		// <decision> | <version> | <advisory>
		if len(row) != 3 || !strings.HasPrefix(row[0], "refuse ") {
			t.Errorf("security-exceptions.txt %q: %q is not a refusal | version | advisory", key, row)

			continue
		}

		code := strings.Fields(row[0])[2]

		section := string(changelog)
		if start := strings.Index(section, "## ["+row[1]+"]"); start >= 0 {
			section = section[start:]
			if end := strings.Index(section[3:], "\n## ["); end >= 0 {
				section = section[:end+3]
			}
		} else {
			section = ""
		}

		if !strings.Contains(section, "Breaking (security)") || !strings.Contains(section, "`"+code+"`") || (row[2] != "none" && !strings.Contains(section, row[2])) {
			t.Errorf("security-exceptions.txt %q: no Breaking (security) entry with %s and %s in %s's CHANGELOG section", key, code, row[2], row[1])
		}
	}

	for key, row := range table(t, "../contract/1.0/decisions.txt") {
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
