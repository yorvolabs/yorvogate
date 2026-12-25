package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

// What 1.0 promised every 1.x keeps (test/contract/1.0, never edited in 1.x).

const contract = "../../test/contract/1.0/"

// contractLines are a contract file's in every release's folder, without comments and blank lines, each
// split into fields.
func contractLines(t *testing.T, name string) [][]string {
	t.Helper()

	var rows [][]string

	for _, file := range everyRelease(t, name) {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}

		for line := range strings.Lines(string(content)) {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				rows = append(rows, strings.Fields(line))
			}
		}
	}

	return rows
}

// The command line has every command, subcommand and flag 1.0 has, each flag of its type and
// default and taken both ways, and the same exit codes.
func TestThe10CommandLineStays(t *testing.T) {
	flags, _, _, _, _ := flagSet("check", io.Discard)

	// An admin socket that answers every ask, for approvals' subcommands
	dir := t.TempDir()
	socket := filepath.Join(dir, "admin.sock")

	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(askJSON))
	})}

	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	configFile := filepath.Join(dir, "yorvogate.yaml")
	_ = os.WriteFile(configFile, []byte("version: 1\nupstream: unix:///var/run/docker.sock\nadmin: {address: 'unix://"+socket+"'}\nlisteners:\n  - {name: server, address: 'unix://"+filepath.Join(dir, "gate.sock")+"', mode: trusted, allow: {system: read}}\n"), 0o600)

	cli := func(args ...string) (int, string) {
		var out, errs bytes.Buffer
		code := run(args, &out, &errs)

		return code, errs.String()
	}

	for _, row := range contractLines(t, "cli.txt") {
		switch row[0] {
		case "command":
			// A command that's known isn't a usage error: whatever it then does, its exit isn't 2
			args := map[string][]string{"version": {"version"}, "approvals": {"approvals", "list", "--config", filepath.Join(dir, "none.yaml")}}[row[1]]
			if args == nil {
				args = []string{row[1], "--config", filepath.Join(dir, "none.yaml")}
			}

			if code, errs := cli(args...); code == 2 {
				t.Errorf("%q: %d %q", args, code, errs)
			}
		case "subcommand":
			args := []string{row[1], "--config", configFile, row[2]}
			if len(row) > 3 {
				args = append(args, "aaaabbbbccccddddeeeeffffgg")
			}

			if code, errs := cli(args...); code != 0 {
				t.Errorf("%q: %d %q", args, code, errs)
			}
		case "flag":
			f := flags.Lookup(row[1])
			if f == nil {
				t.Errorf("flag %s: gone", row[1])

				continue
			}

			kind := "string"
			if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
				kind = "bool"
			}

			value := ""
			if len(row) > 3 {
				value = row[3]
			}

			if kind != row[2] || f.DefValue != value {
				t.Errorf("flag %s: a %s, default %q; 1.0's is a %s, default %q", row[1], kind, f.DefValue, row[2], value)
			}

			// Both spellings, on the command that reads it: version --json, check -config
			arg := map[string][]string{"json": {"version"}, "config": {"check"}, "docker": {"check"}, "by": {"approvals", "approve", "aaaabbbbccccddddeeeeffffgg"}}[row[1]]
			for _, dash := range []string{"-", "--"} {
				with := append(append([]string(nil), arg...), dash+row[1])
				if kind != "bool" {
					with = append(with, configFile)
				}

				if code, errs := cli(with...); code == 2 {
					t.Errorf("%q: a usage error (%s)", with, errs)
				}
			}
		case "takes":
			for _, f := range row[2:] {
				if !slices.Contains(commandFlags[row[1]], f) {
					t.Errorf("%s no longer takes --%s", row[1], f)
				}
			}
		case "exit":
			var code int

			switch row[1] {
			case "0":
				code, _ = cli("version")
			case "1":
				code, _ = cli("check", "--config", filepath.Join(dir, "none.yaml"))
			case "2":
				for _, args := range [][]string{{}, {"rollback"}, {"version", "--no-such-flag"}, {"check", "--json"}, {"check", configFile},
					{"approvals"}, {"approvals", "revoke", "x"}, {"approvals", "show"}} {
					if c, _ := cli(args...); c != 2 {
						t.Errorf("%q: exit %d, 1.0's usage error is 2", args, c)
					}
				}

				continue
			}

			if code != int(row[1][0]-'0') {
				t.Errorf("exit %s: %d", row[1], code)
			}
		default:
			t.Errorf("cli.txt: %q", row)
		}
	}
}

// The schemas' keywords: those that only annotate, and those the walk compares.
var (
	annotations = []string{"description", "title", "examples", "x-list", "x-closed-because"}
	compared    = []string{"$schema", "$id", "type", "properties", "required", "additionalProperties", "const", "enum", "pattern", "format",
		"items", "minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems", "minProperties", "$ref", "$defs", "anyOf", "oneOf",
		"allOf", "not", "if", "then", "else", "propertyNames", "dependentRequired", "uniqueItems"}
)

// grows compares a schema with 1.0's, node by node, and says where it no longer takes what 1.0's
// took. An output's (input false) may gain optional properties, nothing else: what it has keeps its
// type, its requiredness, its bounds and its closed lists' values. An input's may also take more:
// more types, more values, wider bounds, a property no longer required. Keywords the walk doesn't
// know are refused, so a new kind of constraint can't pass unseen.
func grows(at string, was, now map[string]any, input bool) []string {
	var problems []string
	fail := func(format string, args ...any) { problems = append(problems, at+": "+fmt.Sprintf(format, args...)) }

	for _, node := range []map[string]any{was, now} {
		for k := range node {
			if !slices.Contains(annotations, k) && !slices.Contains(compared, k) {
				fail("keyword %s isn't one the walk knows", k)
			}
		}
	}

	same := func(k string) {
		if !reflect.DeepEqual(was[k], now[k]) {
			fail("%s changed: %v, 1.0's %v", k, now[k], was[k])
		}
	}

	set := func(v any) []string {
		var out []string

		switch v := v.(type) {
		case string:
			out = []string{v}
		case []any:
			for _, x := range v {
				out = append(out, fmt.Sprint(x))
			}
		}

		return out
	}

	contains := func(big, small []string) bool {
		for _, s := range small {
			if !slices.Contains(big, s) {
				return false
			}
		}

		return true
	}

	// Kept exactly, outputs and inputs alike
	for _, k := range []string{"$schema", "$id", "const", "pattern", "format", "$ref", "propertyNames", "dependentRequired", "uniqueItems", "not", "if"} {
		same(k)
	}

	if input {
		// A type or a list where 1.0 had none takes less
		if now["type"] != nil && (was["type"] == nil || !contains(set(now["type"]), set(was["type"]))) {
			fail("type %v doesn't take what 1.0's (%v) took", now["type"], was["type"])
		}

		if now["enum"] != nil && (was["enum"] == nil || !contains(set(now["enum"]), set(was["enum"]))) {
			fail("enum %v doesn't take what 1.0's (%v) took", now["enum"], was["enum"])
		}

		if !contains(set(was["required"]), set(now["required"])) {
			fail("required %v beyond 1.0's %v", now["required"], was["required"])
		}

		for _, k := range []string{"minimum", "minLength", "minItems", "minProperties"} {
			if a, b := was[k], now[k]; b != nil && (a == nil || b.(float64) > a.(float64)) {
				fail("%s %v above 1.0's %v", k, b, a)
			}
		}

		for _, k := range []string{"maximum", "maxLength", "maxItems"} {
			if a, b := was[k], now[k]; b != nil && (a == nil || b.(float64) < a.(float64)) {
				fail("%s %v below 1.0's %v", k, b, a)
			}
		}
	} else {
		for _, k := range []string{"type", "enum", "minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems", "minProperties"} {
			same(k)
		}

		if a, b := set(was["required"]), set(now["required"]); !contains(a, b) || !contains(b, a) {
			fail("required %v, 1.0's %v", b, a)
		}
	}

	// A closed object stays closed for an output; an open one stays open
	switch a, b := was["additionalProperties"], now["additionalProperties"]; {
	case a != false && b == false:
		fail("closed, and 1.0's was open")
	case !input && a == false && b != false:
		fail("open, and 1.0's output was closed")
	}

	// Into each sub-schema 1.0 had
	sub := func(k string, a, b any) {
		am, aok := a.(map[string]any)
		if !aok {
			return
		}

		bm, bok := b.(map[string]any)
		if !bok {
			fail("%s gone", k)

			return
		}

		problems = append(problems, grows(at+"/"+k, am, bm, input)...)
	}

	for _, k := range []string{"properties", "$defs"} {
		a, _ := was[k].(map[string]any)
		b, _ := now[k].(map[string]any)

		for name, schema := range a {
			sub(k+"/"+name, schema, b[name])
		}
	}

	for _, k := range []string{"items", "additionalProperties", "then", "else"} {
		sub(k, was[k], now[k])

		// Where 1.0 had none, or true, anything was taken
		if _, had := was[k].(map[string]any); input && !had {
			if schema, has := now[k].(map[string]any); has && len(schema) > 0 {
				fail("%s added, where 1.0 took anything", k)
			}
		}
	}

	// A property an open object took under any value, now held to a schema
	if input && was["additionalProperties"] != false {
		a, _ := was["properties"].(map[string]any)
		b, _ := now["properties"].(map[string]any)

		for name, schema := range b {
			if held, _ := schema.(map[string]any); a[name] == nil && slices.ContainsFunc(slices.Collect(maps.Keys(held)), func(k string) bool { return !slices.Contains(annotations, k) }) {
				fail("property %s held to a schema, where 1.0 took anything", name)
			}
		}
	}

	for _, k := range []string{"anyOf", "oneOf", "allOf"} {
		a, _ := was[k].([]any)
		b, _ := now[k].([]any)

		if len(a) != len(b) {
			fail("%s has %d schemas, 1.0's %d", k, len(b), len(a))

			continue
		}

		for i := range a {
			sub(fmt.Sprintf("%s/%d", k, i), a[i], b[i])
		}
	}

	return problems
}

// grows sees an input's schema take less by a constraint where 1.0 had none, and lets it take more.
func TestGrowsSeesAnInputTighten(t *testing.T) {
	type m = map[string]any

	for name, c := range map[string]struct {
		was, now m
		fails    bool
	}{
		"a pattern added":                   {m{"type": "string"}, m{"type": "string", "pattern": "^a"}, true},
		"items added to an open list":       {m{"type": "array"}, m{"type": "array", "items": m{"type": "string"}}, true},
		"additionalProperties' schema":      {m{"type": "object"}, m{"type": "object", "additionalProperties": m{"type": "integer"}}, true},
		"additionalProperties not true":     {m{"type": "object", "additionalProperties": true}, m{"type": "object", "additionalProperties": m{"type": "integer"}}, true},
		"then added beside an if":           {m{"if": m{}}, m{"if": m{}, "then": m{"required": []any{"x"}}}, true},
		"else added beside an if":           {m{"if": m{}}, m{"if": m{}, "else": m{"required": []any{"x"}}}, true},
		"a property an open object took":    {m{"type": "object"}, m{"type": "object", "properties": m{"a": m{"type": "integer"}}}, true},
		"a property a closed one refused":   {m{"additionalProperties": false}, m{"additionalProperties": false, "properties": m{"a": m{"type": "integer"}}}, false},
		"a property of any value":           {m{"type": "object"}, m{"type": "object", "properties": m{"a": m{"description": "x"}}}, false},
		"items that take anything":          {m{"type": "array"}, m{"type": "array", "items": m{}}, false},
		"items and additionalProperties go": {m{"items": m{"type": "string"}}, m{}, true},
	} {
		if got := grows("", c.was, c.now, true); (len(got) > 0) != c.fails {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Every schema 1.0 published takes, in its current form, what 1.0's took.
func TestThe10SchemasOnlyGrow(t *testing.T) {
	frozen, err := filepath.Glob(contract + "schemas/*.json")
	if err != nil || len(frozen) != 9 {
		t.Fatalf("1.0 published 9 schemas: %v %v", frozen, err)
	}

	read := func(path string) map[string]any {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		var schema map[string]any
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatalf("%s: %v", path, err)
		}

		return schema
	}

	for _, path := range frozen {
		name := filepath.Base(path)
		input := name == "yorvogate-config.v1.schema.json" || name == "yorvogate-scope.v1.schema.json"

		for _, problem := range grows("", read(path), read("../../schemas/"+name), input) {
			t.Errorf("%s %s", name, problem)
		}
	}

	// What a later release added to them, by the schemas it published
	later, err := filepath.Glob("../../test/contract/[0-9]*.[0-9]*.[0-9]*/schemas/*.json")
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range later {
		name := filepath.Base(path)
		input := name == "yorvogate-config.v1.schema.json" || name == "yorvogate-scope.v1.schema.json"

		for _, problem := range grows("", read(path), read("../../schemas/"+name), input) {
			t.Errorf("%s %s", path, problem)
		}
	}
}

// The files 1.0 reads are read by this build: its configurations parse with nothing deprecated, its
// scope files of every listener kind and every optional field load, one that isn't valid is held by
// the state file, and the state file is read whole.
func TestThe10InputsAreRead(t *testing.T) {
	for _, name := range []string{"quire.yaml", "example.yaml", "default-group.yaml"} {
		content, err := os.ReadFile(contract + "inputs/" + name)
		if err != nil {
			t.Fatal(err)
		}

		c, err := config.Parse(content)
		if err != nil {
			t.Errorf("%s: %v", name, err)

			continue
		}

		if d := c.Deprecations(); len(d) > 0 {
			t.Errorf("%s: deprecated in 1.x: %q", name, d)
		}
	}

	// The state file is the gate's own, writable by it only: a copy
	state := filepath.Join(t.TempDir(), "state.json")

	content, err := os.ReadFile(contract + "inputs/state.json")
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(state, content, 0o600); err != nil {
		t.Fatal(err)
	}

	scopes := contract + "inputs/scopes/"
	registry := scope.NewRegistry([]scope.Folder{
		{Listener: "token", Dir: scopes + "token", ExpiryRemoval: true},
		{Listener: "sockets", Dir: scopes + "sockets", Tokenless: true, PeerUIDs: true},
		{Listener: "mtls", Dir: scopes + "mtls", Tokenless: true, Certificates: true},
	}, state).ReadOnly()

	if err := registry.Reload(); err != nil {
		t.Fatal(err)
	}

	for listener, name := range map[string]string{"token": "jane", "sockets": "bob", "mtls": "carol"} {
		if s, err := registry.Store(listener).Get(name); err != nil || s == nil {
			t.Errorf("%s on %s: %v", name, listener, err)
		}
	}

	if err := registry.StateProblem(); err != nil || len(registry.StateKept()) > 0 {
		t.Errorf("the state file: %v, kept %q", err, registry.StateKept())
	}

	if !slices.Equal(registry.Reserved(), []string{"eve"}) || !registry.Removing("eve") {
		t.Errorf("eve's claims and removal, held by the state file: reserved %q, removing %v", registry.Reserved(), registry.Removing("eve"))
	}

	// What eve held is held: no scope may have its names
	jane, err := registry.Store("token").Get("jane")
	if err != nil || jane.Names("eve-1") || !jane.Names("jane-1") {
		t.Errorf("eve's names: %v", err)
	}
}

// A unix socket with no socket_group is 0660, its group the one a new file in its folder gets, as 1.0
// makes it: YorvoGate's own, or the folder's where the folder is set-group-ID. The admin listener's, a
// trusted listener's and a scope's alike.
func TestThe10DefaultSocketGroup(t *testing.T) {
	// A socket's path is at most 107 bytes: a short folder of its own
	dir, err := os.MkdirTemp("", "yg")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	content, err := os.ReadFile(contract + "inputs/default-group.yaml")
	if err != nil {
		t.Fatal(err)
	}

	configFile := filepath.Join(dir, "yorvogate.yaml")
	if err := os.WriteFile(configFile, bytes.ReplaceAll(content, []byte("/run/yorvogate"), []byte(dir)), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, sub := range []string{"sites", "scopes"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o770); err != nil {
			t.Fatal(err)
		}
	}

	// The scopes' sockets' folder set-group-ID, with a group that isn't the process's, where the
	// process may give it one (root, or a member of another group)
	want := map[string]int{"admin.sock": os.Getegid(), "trusted.sock": os.Getegid(), filepath.Join("sites", "blog.sock"): os.Getegid()}

	other := -1
	if os.Geteuid() == 0 {
		other = os.Getegid() + 1
	} else if groups, err := os.Getgroups(); err == nil {
		for _, g := range groups {
			if g != os.Getegid() {
				other = g

				break
			}
		}
	}

	if other < 0 {
		t.Log("no group but the process's to give a folder: the set-group-ID folder isn't tried")
	} else {
		sites := filepath.Join(dir, "sites")
		if err := os.Chown(sites, -1, other); err != nil {
			t.Fatal(err)
		}

		if err := os.Chmod(sites, os.ModeSetgid|0o770); err != nil {
			t.Fatal(err)
		}

		want[filepath.Join("sites", "blog.sock")] = other
	}

	blog := `{"version": 1, "owner": {"label": "com.docker.compose.project", "value": "blog"}, "prefixes": ["blog-"]}`
	if err := os.WriteFile(filepath.Join(dir, "scopes", "blog.json"), []byte(blog), 0o600); err != nil {
		t.Fatal(err)
	}

	docker, err := net.Listen("unix", filepath.Join(dir, "docker.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer docker.Close()

	go func() {
		_ = http.Serve(docker, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/info") {
				_, _ = w.Write([]byte(`{"SecurityOptions": ["name=apparmor,profile=default", "name=seccomp,profile=builtin", "name=cgroupns"], "DefaultRuntime": "runc"}`))

				return
			}

			_, _ = w.Write([]byte("OK"))
		}))
	}()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() { done <- serve(ctx, configFile, slog.New(slog.NewTextHandler(io.Discard, nil))) }()

	defer func() {
		cancel()

		select {
		case err := <-done:
			if err != nil {
				t.Errorf("stopped with %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("it didn't stop")
		}
	}()

	for name, group := range want {
		path := filepath.Join(dir, name)

		var info os.FileInfo
		for range 250 {
			if info, err = os.Lstat(path); err == nil {
				break
			}

			select {
			case err := <-done:
				t.Fatalf("serve stopped: %v", err)
			case <-time.After(20 * time.Millisecond):
			}
		}

		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		gid := int(info.Sys().(*syscall.Stat_t).Gid)
		if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o660 || gid != group {
			t.Errorf("%s: %v, group %d (want a socket, 0660, group %d)", name, info.Mode(), gid, group)
		}
	}
}
