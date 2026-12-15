package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What 1.0 promised every 1.x keeps (test/contract/1.0, never edited in 1.x).

const contract = "../../test/contract/1.0/"

// contractLines are a contract file's, without comments and blank lines, each split into fields.
func contractLines(t *testing.T, name string) [][]string {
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
			if code, errs := cli(row[1], "--config", filepath.Join(dir, "none.yaml")); code == 2 {
				t.Errorf("command %s: %d %q", row[1], code, errs)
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
			arg := map[string][]string{"json": {"version"}, "config": {"check"}, "docker": {"version"}, "by": {"version"}}[row[1]]
			for _, dash := range []string{"-", "--"} {
				with := append(append([]string(nil), arg...), dash+row[1])
				if kind != "bool" {
					with = append(with, configFile)
				}

				if code, errs := cli(with...); code == 2 {
					t.Errorf("%q: a usage error (%s)", with, errs)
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
				for _, args := range [][]string{{}, {"rollback"}, {"version", "--no-such-flag"}} {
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
