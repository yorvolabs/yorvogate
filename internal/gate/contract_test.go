package gate

import (
	"bufio"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What 1.0 promised every 1.x keeps (test/contract/1.0, never edited in 1.x): its reason codes, its
// metrics, and its own endpoint's answers. A 1.x may add to each, never take away.

const contract = "../../test/contract/1.0/"

// lines are a contract file's, without its comments and blank lines: each split into its fields.
func lines(t *testing.T, name string) [][]string {
	t.Helper()

	f, err := os.Open(contract + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var rows [][]string

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if line := strings.TrimSpace(scanner.Text()); line != "" && !strings.HasPrefix(line, "#") {
			rows = append(rows, strings.Fields(line))
		}
	}

	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}

	return rows
}

// Every code 1.0 has is a code still.
func TestThe10ReasonCodesStay(t *testing.T) {
	rows := lines(t, "codes.txt")
	for _, row := range rows {
		if _, ok := Codes[Code(row[0])]; !ok {
			t.Errorf("%s: a code of 1.0 that's gone", row[0])
		}
	}

	if len(rows) != 64 {
		t.Errorf("codes.txt has %d codes, 1.0 had 64", len(rows))
	}
}

// Every metric 1.0 serves is served still, of the same type, with its labels: in the code, and in
// the documentation's table that operators read.
func TestThe10MetricsStay(t *testing.T) {
	// Every metric's name is a string in the code (its family's, as written)
	inCode := map[string]bool{}
	name := regexp.MustCompile(`"(yorvogate_[a-z_]+)"`)

	for _, dir := range []string{".", "../../cmd/yorvogate"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}

		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}

			code, err := os.ReadFile(dir + "/" + e.Name())
			if err != nil {
				t.Fatal(err)
			}

			for _, m := range name.FindAllStringSubmatch(string(code), -1) {
				inCode[m[1]] = true
			}
		}
	}

	doc, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}

	monitoring := string(doc)[strings.Index(string(doc), "## Monitoring"):]
	monitoring = monitoring[:strings.Index(monitoring, "\n## Logs")]

	// The table's rows: the names, the type, the labels' description
	documented := map[string][2]string{}
	row := regexp.MustCompile("(?m)^\\| (`yorvogate_[^|]+) \\| ([a-z]+) \\| (.+) \\|$")

	for _, m := range row.FindAllStringSubmatch(monitoring, -1) {
		for _, n := range strings.Split(m[1], ", ") {
			documented[strings.Trim(n, "`")] = [2]string{m[2], m[3]}
		}
	}

	rows := lines(t, "metrics.txt")
	for _, r := range rows {
		metric, kind, labels := r[0], r[1], r[2]

		if !inCode[metric] {
			t.Errorf("%s: a metric of 1.0 that the code no longer serves", metric)
		}

		d, ok := documented[metric]
		if !ok || d[0] != kind {
			t.Errorf("%s: documented as %q, 1.0's is a %s", metric, d[0], kind)

			continue
		}

		if labels == "-" {
			continue
		}

		for _, label := range strings.Split(labels, ",") {
			if !strings.Contains(d[1], "`"+label+"`") {
				t.Errorf("%s: label %s of 1.0 isn't documented (%s)", metric, label, d[1])
			}
		}
	}

	if len(rows) != 22 {
		t.Errorf("metrics.txt has %d metrics, 1.0 had 22", len(rows))
	}
}

// YorvoGate's own endpoint answers what 1.0 answered.
func TestThe10EndpointAnswersTheSame(t *testing.T) {
	old := statusWait
	statusWait = 200 * time.Millisecond
	t.Cleanup(func() { statusWait = old })

	trusted, scoped, sites, scan := statusGate(t)
	sha := writeAtomically(t, sites, "jane", janeFile(token))
	scan()

	for _, r := range lines(t, "endpoints.txt") {
		listener, method, path := r[0], r[1], strings.ReplaceAll(r[2], "{sha256}", sha)

		want, err := strconv.Atoi(r[3])
		if err != nil {
			t.Fatal(err)
		}

		server := trusted
		if listener == "sites" {
			server = scoped
		}

		var header map[string]string
		if listener == "sites" {
			header = asJane
		}

		if got, body := send(t, server, method, path, "", header); got != want {
			t.Errorf("%s %s %s: %d, 1.0 answered %d (%s)", listener, method, path, got, want, body)
		}
	}
}
