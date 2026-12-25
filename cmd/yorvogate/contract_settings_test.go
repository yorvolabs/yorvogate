package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

// setting is a row of settings.txt.
type setting struct {
	release, file, path string
	absent              string
	taken, refused      []string
}

// everyRelease are the folders of test/contract that hold a file: 1.0's, then each later release's
// additions.
func everyRelease(t *testing.T, name string) []string {
	t.Helper()

	files, err := filepath.Glob("../../test/contract/[0-9]*/" + name)
	if err != nil || !slices.Contains(files, filepath.Clean(contract+name)) {
		t.Fatalf("%s: %v (%v)", name, files, err)
	}

	// 1.0's first, then by version
	slices.SortFunc(files, func(a, b string) int {
		return slices.Compare(versionOf(filepath.Dir(a)), versionOf(filepath.Dir(b)))
	})

	return files
}

func versionOf(folder string) []int {
	var numbers []int

	for part := range strings.SplitSeq(filepath.Base(folder), ".") {
		n, _ := strconv.Atoi(part)
		numbers = append(numbers, n)
	}

	return numbers
}

func settings(t *testing.T) []setting {
	t.Helper()

	var rows []setting

	for _, file := range everyRelease(t, "settings.txt") {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}

		for _, line := range strings.Split(string(content), "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}

			cells := strings.Split(line, "|")
			if len(cells) != 4 {
				t.Fatalf("%s: %q", file, line)
			}

			values := func(cell string) []string {
				if cell = strings.TrimSpace(cell); cell == "" {
					return nil
				}

				return strings.Split(cell, " ; ")
			}

			from, path, _ := strings.Cut(strings.TrimSpace(cells[0]), " ")
			rows = append(rows, setting{filepath.Dir(file), from, path, strings.TrimSpace(cells[1]), values(cells[2]), values(cells[3])})
		}
	}

	return rows
}

// scoped tells whether a row's file is a scope file.
func (s setting) scoped() bool { return s.file == "token" || s.file == "mtls" }

// field is the setting's path as the format has it: which listener, or which network, left out.
func (s setting) field() string {
	path := regexp.MustCompile(`\[[^]]*\]`).ReplaceAllString(s.path, "[]")
	if s.scoped() {
		return "scope " + strings.Replace(path, "networks.shared.", "networks.*.", 1)
	}

	return "config " + path
}

var several = regexp.MustCompile(`<([0-9]+) ([a-z]+)>`)

// value reads one of settings.txt's values.
func value(t *testing.T, text string) any {
	t.Helper()

	text = several.ReplaceAllStringFunc(text, func(m string) string {
		parts := several.FindStringSubmatch(m)
		n, _ := strconv.Atoi(parts[1])

		if parts[2] == "letters" {
			return strings.Repeat("a", n)
		}

		items := make([]string, n)
		for i := range items {
			switch parts[2] {
			case "numbers":
				items[i] = strconv.Itoa(i)
			case "tokens", "pins":
				items[i] = fmt.Sprintf(`{sha256: "%064x"}`, i+1000)
			default:
				t.Fatalf("%s isn't a list settings.txt has", m)
			}
		}

		return "[" + strings.Join(items, ", ") + "]"
	})

	var v any
	if err := yaml.Unmarshal([]byte(text), &v); err != nil {
		t.Fatalf("%q: %v", text, err)
	}

	return v
}

// change sets the setting at a path of a file's content, or leaves it out (v is absent).
func change(t *testing.T, tree any, path string, v any) {
	t.Helper()

	steps := strings.Split(strings.ReplaceAll(path, "[", ".["), ".")

	for i, step := range steps {
		last := i == len(steps)-1

		if name, ok := strings.CutPrefix(step, "["); ok {
			name = strings.TrimSuffix(name, "]")
			list, _ := tree.([]any)

			at := slices.IndexFunc(list, func(x any) bool { m, _ := x.(map[string]any); return m["name"] == name })
			if n, err := strconv.Atoi(name); err == nil {
				at = n
			}

			if at < 0 || at >= len(list) || last {
				t.Fatalf("%s: no %s", path, step)
			}

			tree = list[at]

			continue
		}

		m, ok := tree.(map[string]any)
		if !ok {
			t.Fatalf("%s: %s isn't in an object", path, step)
		}

		switch {
		case last && v == absent:
			delete(m, step)
		case last:
			m[step] = v
		default:
			if m[step] == nil {
				if v == absent {
					return
				}

				m[step] = map[string]any{}
			}

			tree = m[step]
		}
	}
}

type leftOut struct{}

var absent any = leftOut{}

// empties are the ways to write a row's setting empty, by its type.
func empties(s setting) []string {
	of := reflect.TypeFor[config.Config]()
	if s.scoped() {
		of = reflect.TypeFor[scope.Scope]()
	}

	for _, step := range strings.Split(strings.ReplaceAll(s.path, "[", ".["), ".") {
		for of.Kind() == reflect.Pointer {
			of = of.Elem()
		}

		if of.Kind() == reflect.Slice || of.Kind() == reflect.Map {
			of = of.Elem()

			continue
		}

		for i := range of.NumField() {
			if tagOf(of.Field(i)) == step {
				of = of.Field(i).Type

				break
			}
		}
	}

	if of.Kind() == reflect.Pointer && of.Elem().Kind() != reflect.Struct {
		of = of.Elem()
	}

	switch of.Kind() {
	case reflect.String:
		return []string{"null", `""`}
	case reflect.Slice:
		return []string{"null", "[]"}
	case reflect.Map:
		return []string{"null", "{}"}
	case reflect.Int, reflect.Int64:
		return []string{"null", "0"}
	default:
		return []string{"null"}
	}
}

// meaning is all a file read says, an empty list or text the same as none.
func meaning(t *testing.T, read any) string {
	t.Helper()

	encoded, err := json.Marshal(read)
	if err != nil {
		t.Fatal(err)
	}

	var tree any
	_ = json.Unmarshal(encoded, &tree)

	var trim func(v any) any
	trim = func(v any) any {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				if v[k] = trim(x); v[k] == nil {
					delete(v, k)
				}
			}

			if len(v) == 0 {
				return nil
			}
		case []any:
			for i := range v {
				v[i] = trim(v[i])
			}

			if len(v) == 0 {
				return nil
			}
		case string:
			if v == "" {
				return nil
			}
		}

		return v
	}

	said, _ := json.Marshal(trim(tree))

	c, ok := read.(*config.Config)
	if !ok {
		return string(said)
	}

	lowest, highest := c.Versions()
	out := fmt.Sprint(string(said), lowest, highest, c.Grace(), c.TotalConnections())

	for i := range c.Listeners {
		l := &c.Listeners[i]
		out += fmt.Sprint(" ", l.ScopeConnections(), l.ScopeRequests(), l.Hold(), l.Lifetime(), l.Pending(), l.Containers.LogBuffer(), l.Pulls.RegistryValues())
	}

	return out
}

// tree is the row's file with its setting changed.
func (s setting) tree(t *testing.T, v any) map[string]any {
	t.Helper()

	extension := ".yaml"
	if s.scoped() {
		extension = ".json"
	}

	// A later release's rows may change 1.0's files
	content, err := os.ReadFile(filepath.Join(s.release, "inputs/settings", s.file+extension))
	if os.IsNotExist(err) {
		content, err = os.ReadFile(contract + "inputs/settings/" + s.file + extension)
	}

	if err != nil {
		t.Fatal(err)
	}

	var tree map[string]any
	if err := yaml.Unmarshal(content, &tree); err != nil {
		t.Fatal(err)
	}

	if s.path != "" {
		change(t, tree, s.path, v)
	}

	return tree
}

// with reads the row's file with its setting changed: a *config.Config, or a *scope.Scope as the
// registry has it.
func (s setting) with(t *testing.T, v any) (any, error) {
	t.Helper()

	tree := s.tree(t, v)

	if !s.scoped() {
		changed, err := yaml.Marshal(tree)
		if err != nil {
			t.Fatal(err)
		}

		c, err := config.Parse(changed)

		return c, err
	}

	changed, err := json.Marshal(tree)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "jane.json"), changed, 0o600); err != nil {
		t.Fatal(err)
	}

	folder := scope.Folder{Listener: s.file, Dir: dir, ExpiryRemoval: true, PeerUIDs: s.file == "token", Tokenless: s.file == "mtls", Certificates: s.file == "mtls"}

	registry := scope.NewRegistry([]scope.Folder{folder}, "")
	if err := registry.Reload(); err != nil {
		t.Fatal(err)
	}

	return registry.Store(s.file).Get("jane")
}

// written is what a file read has at a path, as it would be written; false when it's nowhere, or an
// object, whose own settings have their own rows.
func written(t *testing.T, read any, path string) (any, bool) {
	t.Helper()

	v := reflect.ValueOf(read)

	for _, step := range strings.Split(strings.ReplaceAll(path, "[", ".["), ".") {
		for v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return nil, false
			}

			v = v.Elem()
		}

		switch v.Kind() {
		case reflect.Slice:
			at, err := strconv.Atoi(strings.Trim(step, "[]"))
			for i := range v.Len() {
				if f := v.Index(i).FieldByName("Name"); f.IsValid() && "["+f.String()+"]" == step {
					at, err = i, nil
				}
			}

			if err != nil {
				return nil, false // its name is what changed
			}

			v = v.Index(at)
		case reflect.Map:
			v = v.MapIndex(reflect.ValueOf(step))
		default:
			found := false

			for i := range v.NumField() {
				if tagOf(v.Type().Field(i)) == step {
					v, found = v.Field(i), true

					break
				}
			}

			if !found {
				t.Fatalf("%s: no %s", path, step)
			}
		}
	}

	if objects(v.Type()) != nil {
		return nil, false
	}

	encoded, err := json.Marshal(v.Interface())
	if err != nil {
		t.Fatal(err)
	}

	var out any
	_ = json.Unmarshal(encoded, &out)

	return out, !v.IsZero()
}

// tagOf is a field's name in its file ("" when it isn't in it).
func tagOf(f reflect.StructField) string {
	tag := f.Tag.Get("yaml")
	if tag == "" {
		tag = f.Tag.Get("json")
	}

	name, _, _ := strings.Cut(tag, ",")
	if name == "-" || !f.IsExported() {
		return ""
	}

	return name
}

// objects is the object a type is, points to, or lists; nil when it's none.
func objects(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map {
		t = t.Elem()
	}

	if t.Kind() == reflect.Struct {
		return t
	}

	return nil
}

// effective are the settings with a value when they're left out, as the gate reads them.
func effective(c *config.Config, path string) any {
	last := path[strings.LastIndex(path, ".")+1:]

	var l *config.Listener
	for i := range c.Listeners {
		if strings.HasPrefix(path, "listeners["+c.Listeners[i].Name+"]") {
			l = &c.Listeners[i]
		}
	}

	if l != nil {
		switch last {
		case "connections":
			return l.ScopeConnections()
		case "requests":
			return l.ScopeRequests()
		case "max_log_buffer":
			return l.Containers.LogBuffer()
		case "hold":
			return l.Hold()
		case "lifetime":
			return l.Lifetime()
		case "pending":
			return l.Pending()
		}

		return nil
	}

	lowest, highest := c.Versions()

	return map[string]any{
		"api.min": lowest.String(), "api.max": highest.String(), "body_limit": c.BodyLimit, "load_limit": c.LoadLimit,
		"spool.dir": c.Spool.Dir, "spool.limit": c.Spool.Limit, "spool.loads": c.Spool.Loads, "spool.ratio": *c.Spool.Ratio,
		"spool.unpacked": c.Spool.Unpacked, "shutdown_grace": c.Grace(), "limits.connections": c.TotalConnections(),
	}[path]
}

// same compares a value the gate reads with one as it's written.
func same(got, wrote any) bool {
	if d, ok := got.(time.Duration); ok {
		want, err := time.ParseDuration(fmt.Sprint(wrote))

		return err == nil && d == want
	}

	return fmt.Sprint(got) == fmt.Sprint(wrote)
}

// Every setting 1.0 has takes the values it took, at its bounds too, and means the same when it's left
// out; and it still refuses what's just past them, or the frozen bound isn't the build's.
func TestThe10SettingsStay(t *testing.T) {
	for _, file := range []string{"config", "approvals", "token", "mtls"} {
		if _, err := (setting{release: contract, file: file}).with(t, nil); err != nil {
			t.Fatalf("inputs/settings' %s: %v", file, err)
		}
	}

	rows := settings(t)

	// The bounds a later release wrote down for a setting are in place of those before
	bounds := map[string]string{}
	for _, s := range rows {
		bounds[s.file+" "+s.path] = s.release
	}

	schemas := map[bool]*jsonschema.Schema{false: compile(t, configSchema), true: compile(t, scopeSchema)}

	for _, s := range rows {
		at := s.file + " " + s.path

		// Whether the published schema takes the file too
		schema := func(v any) error {
			encoded, err := json.Marshal(s.tree(t, v))
			if err != nil {
				t.Fatal(err)
			}

			return schemas[s.scoped()].Validate(asJSON(t, string(encoded)))
		}

		for _, text := range s.taken {
			v := value(t, text)

			read, err := s.with(t, v)
			if err != nil {
				t.Errorf("%s: %s is refused, and 1.0 took it: %v", at, text, err)

				continue
			}

			if err := schema(v); err != nil {
				t.Errorf("%s: %s is taken, and the schema refuses it: %v", at, text, err)
			}

			got, set := written(t, read, s.path)
			encoded, _ := json.Marshal(v)

			var want any
			_ = json.Unmarshal(encoded, &want)

			if text, ok := got.(string); set && !reflect.DeepEqual(got, want) && (!ok || text != fmt.Sprint(want)) {
				t.Errorf("%s: %s is read as %v", at, text, got)
			}

			if c, ok := read.(*config.Config); ok {
				if e := effective(c, s.path); e != nil && !same(e, v) {
					t.Errorf("%s: %s is read as %v", at, text, e)
				}
			}
		}

		for _, text := range s.refused {
			if bounds[at] != s.release {
				break
			}

			if _, err := s.with(t, value(t, text)); err == nil {
				t.Errorf("%s: %s is taken: 1.0's bound was here, so what's taken now is a later release's to freeze", at, text)
			}
		}

		read, err := s.with(t, absent)

		// Written empty, it's as left out, but where its row says otherwise
		for _, text := range empties(s) {
			if slices.Contains(s.taken, text) || slices.Contains(s.refused, text) {
				continue
			}

			v := value(t, text)

			empty, emptyErr := s.with(t, v)
			if (emptyErr == nil) != (err == nil) {
				t.Errorf("%s: %s: %v; left out: %v", at, text, emptyErr, err)

				continue
			}

			if err != nil {
				continue
			}

			if a, b := meaning(t, empty), meaning(t, read); a != b {
				t.Errorf("%s: %s is read as\n%s\nand left out as\n%s", at, text, a, b)
			}

			if err := schema(v); err != nil && text != "null" {
				t.Errorf("%s: %s is taken, and the schema refuses it: %v", at, text, err)
			}
		}

		how, what, _ := strings.Cut(s.absent, " ")
		how = strings.TrimSuffix(how, ":")

		if how == "required" {
			if err == nil {
				t.Errorf("%s: left out, it's taken; settings.txt says it's required", at)
			}

			continue
		}

		if err != nil {
			t.Errorf("%s: left out, it's refused, and 1.0 took it so: %v", at, err)

			continue
		}

		if how == "none" {
			if got, set := written(t, read, s.path); set || what == "" {
				t.Errorf("%s: left out, it's %v; 1.0's was none", at, got)
			}

			continue
		}

		c, ok := read.(*config.Config)
		if !ok {
			t.Errorf("%s: %q, of a scope file", at, s.absent)

			continue
		}

		want := any(what)
		if how == "rule" {
			want = map[string]any{
				"oldest": config.Lowest.String(), "newest": config.Highest.String(), "load_limit": c.LoadLimit,
				"half": max(1, runtime.GOMAXPROCS(0)/2), "unpacked": max(64<<20, 4*c.LoadLimit), "beside": filepath.Dir(c.StateFile) + "/spool",
			}[what]
		}

		if got := effective(c, s.path); want == nil || got == nil || !same(got, want) {
			t.Errorf("%s: left out, it's %v; 1.0's was %v (%s)", at, got, want, s.absent)
		}
	}
}

// The derived defaults follow what they're derived from, and not only at the values the other files have.
func TestThe10DerivedSettings(t *testing.T) {
	for _, x := range []struct {
		load        int64
		state       string
		limit, open int64
		dir         string
	}{
		{1 << 20, "/srv/yorvogate/state.json", 1 << 20, 64 << 20, "/srv/yorvogate/spool"},
		{16 << 20, "", 16 << 20, 64 << 20, config.DefaultSpoolDir},
		{32 << 20, "", 32 << 20, 128 << 20, config.DefaultSpoolDir},
	} {
		text := fmt.Sprintf("version: 1\nupstream: unix:///var/run/docker.sock\nload_limit: %d\nstate_file: %q\nlisteners: [{name: a, address: 'unix:///run/a.sock', mode: trusted, allow: {system: read}}]\n", x.load, x.state)

		c, err := config.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}

		if c.Spool.Limit != x.limit || c.Spool.Unpacked != x.open || c.Spool.Dir != x.dir {
			t.Errorf("load_limit %d, state_file %q: %+v", x.load, x.state, c.Spool)
		}
	}
}

// Every file in a later release's folder is one the tests read in each release's: a file no test reads
// would hold nothing.
func TestTheLaterReleasesFilesAreRead(t *testing.T) {
	read := regexp.MustCompile(`^(admin|cli|codes|decisions|endpoints|metrics|settings|trusted|webhook)\.txt$|^schemas/[a-z.0-9-]+\.schema\.json$|^inputs/(settings/(config\.yaml|approvals\.yaml|token\.json|mtls\.json)|differential/requests\.jsonl)$`)

	folders, err := filepath.Glob("../../test/contract/[0-9]*.[0-9]*.[0-9]*")
	if err != nil {
		t.Fatal(err)
	}

	for _, folder := range folders {
		err := filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}

			if name, _ := filepath.Rel(folder, path); !read.MatchString(filepath.ToSlash(name)) {
				t.Errorf("%s: no test reads it in a later release's folder, so it holds nothing", path)
			}

			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// Every setting there is has a row in a release's settings.txt, or is said not to be frozen; and every
// command and flag is in a cli.txt.
func TestEverySettingAndCommandIsFrozen(t *testing.T) {
	frozen := map[string]bool{}
	for _, s := range settings(t) {
		frozen[s.field()] = true
	}

	var walk func(what, path string, of reflect.Type)
	walk = func(what, path string, of reflect.Type) {
		for i := range of.NumField() {
			f := of.Field(i)

			name := tagOf(f)
			if name == "" {
				continue
			}

			at := path + name

			inner := objects(f.Type)
			// An object that's always there has no meaning of its own: its settings have
			if f.Type.Kind() != reflect.Struct && !frozen[what+" "+at] && !unfrozen(t, "setting "+what+" "+at) {
				t.Errorf("%s %s: in no settings.txt of test/contract, nor in unfrozen.txt", what, at)
			}

			if inner == nil {
				continue
			}

			switch f.Type.Kind() {
			case reflect.Slice:
				at += "[]"
			case reflect.Map:
				at += ".*"
			}

			walk(what, at+".", inner)
		}
	}

	walk("config", "", reflect.TypeFor[config.Config]())
	walk("scope", "", reflect.TypeFor[scope.Scope]())

	cli := map[string]bool{}

	for _, file := range everyRelease(t, "cli.txt") {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}

		for _, line := range strings.Split(string(content), "\n") {
			if row := strings.Fields(line); len(row) > 1 {
				cli[row[0]+" "+row[1]] = true

				for _, f := range row[2:] {
					cli[row[0]+" "+row[1]+" "+f] = true
				}
			}
		}
	}

	for command, flags := range commandFlags {
		if !cli["command "+command] && !unfrozen(t, "command "+command) {
			t.Errorf("%s: a command in no cli.txt", command)
		}

		for _, f := range flags {
			if (!cli["flag "+f] || !cli["takes "+command+" "+f]) && !unfrozen(t, "flag "+command+" "+f) {
				t.Errorf("%s --%s: a flag in no cli.txt", command, f)
			}
		}
	}
}

// unfrozen tells whether test/contract/unfrozen.txt lists something that's in no frozen file, with why.
func unfrozen(t *testing.T, what string) bool {
	t.Helper()

	content, err := os.ReadFile("../../test/contract/unfrozen.txt")
	if err != nil {
		t.Fatal(err)
	}

	for _, line := range strings.Split(string(content), "\n") {
		if said, why, ok := strings.Cut(line, " | "); ok && said == what && why != "" {
			return true
		}
	}

	return false
}
