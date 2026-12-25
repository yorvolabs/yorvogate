package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// A command line is taken whole or not at all: exit 2, before the configuration is read.
func TestACommandLineIsTakenWhole(t *testing.T) {
	for _, line := range []string{
		"check extra", "serve now", "version 1", "check --config a.yaml b.yaml",
		"check --json", "check --by x", "serve --docker", "serve --json", "version --config a.yaml", "version --docker",
		"approvals list --docker", "approvals", "approvals list x", "approvals approve", "approvals approve a b", "approvals forget a",
		"approvals list --by Ana", "approvals show a --by Ana", "approvals approve a --no-such-flag", "approvals approve a --by", "rollback", "check --config",
	} {
		var out, errs bytes.Buffer
		if code := run(strings.Fields(line), &out, &errs); code != 2 || errs.Len() == 0 || strings.Contains(errs.String(), "no such file") {
			t.Errorf("%q: exit %d, %q", line, code, errs.String())
		}
	}
}

// Flags may be anywhere after the command.
func TestFlagsMayComeAfterTheSubcommand(t *testing.T) {
	want := &invocation{command: "approvals", config: "a.yaml", json: true, by: "Ana M", args: []string{"approve", "4zq"}}

	for _, args := range [][]string{
		{"approvals", "approve", "4zq", "--by", "Ana M", "--json", "-config", "a.yaml"},
		{"approvals", "--by", "Ana M", "approve", "--json", "4zq", "--config=a.yaml"},
		{"approvals", "--by", "Ana M", "--json", "--config", "a.yaml", "approve", "4zq"},
	} {
		var errs bytes.Buffer
		if got, err := parseCommand(args, &errs); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %+v %v %s", args, got, err, errs.String())
		}
	}
}

var (
	commandLine = regexp.MustCompile("(?m)^\\s*(?:sudo )?(yorvogate [a-z][^#\n]*)|`(yorvogate (?:serve|check|version|approvals)[^`]*)`")
	word        = regexp.MustCompile(`"[^"]*"|\S+`)
)

// Every command line in the documents is one YorvoGate takes.
func TestEveryCommandLineInTheDocsIsTaken(t *testing.T) {
	docs, _ := filepath.Glob("../../docs/*.md")
	found := 0

	for _, doc := range append(docs, "../../README.md", "../../CONTRIBUTING.md", "../../SUPPORT.md") {
		content, err := os.ReadFile(doc)
		if err != nil {
			t.Fatal(err)
		}

		for _, m := range commandLine.FindAllStringSubmatch(string(content), -1) {
			line := m[1] + m[2]

			var args []string
			for _, w := range word.FindAllString(line, -1)[1:] {
				args = append(args, strings.Trim(w, `"`))
			}

			// The command named alone, its subcommand said beside it
			if line == "yorvogate approvals" {
				continue
			}

			found++

			var errs bytes.Buffer
			if _, err := parseCommand(args, &errs); err != nil {
				t.Errorf("%s: %q: %v %s", filepath.Base(doc), line, err, errs.String())
			}
		}
	}

	if found < 10 {
		t.Errorf("only %d command lines found: the documents changed shape", found)
	}
}
