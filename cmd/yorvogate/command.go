package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
)

// commandFlags are each command's flags: any other is refused, since a command that ignored it would do
// something else than was asked ("check --dokcer" is refused as no flag, "serve --docker" as not serve's).
var commandFlags = map[string][]string{
	"serve":     {"config"},
	"check":     {"config", "docker"},
	"version":   {"json"},
	"approvals": {"config", "json", "by"},
}

const approvalsUsage = "approvals: list, show ID, approve ID or deny ID"

// invocation is a command line, checked whole before anything is read.
type invocation struct {
	command, config string
	docker, json    bool
	by              string
	// approvals' subcommand and ID
	args []string
}

// parseCommand reads a command line: a command, its flags, and for approvals its subcommand and ID, the
// flags anywhere after the command. Anything left over is an error.
func parseCommand(args []string, stderr io.Writer) (*invocation, error) {
	command := args[0]

	allowed, ok := commandFlags[command]
	if !ok {
		return nil, fmt.Errorf("unknown command %q (serve, check, version, approvals)", command)
	}

	flags, path, docker, asJSON, by := flagSet(command, stderr)

	var positional []string

	for rest := args[1:]; ; {
		// The flag package says what's wrong itself
		if err := flags.Parse(rest); err != nil {
			return nil, errSaid
		}

		if flags.NArg() == 0 {
			break
		}

		positional, rest = append(positional, flags.Arg(0)), flags.Args()[1:]
	}

	var err error

	flags.Visit(func(f *flag.Flag) {
		if err == nil && !slices.Contains(allowed, f.Name) {
			err = fmt.Errorf("%s doesn't take --%s", command, f.Name)
		}
	})

	if err != nil {
		return nil, err
	}

	if command == "approvals" {
		err = checkApprovals(positional, *by)
	} else if len(positional) > 0 {
		err = fmt.Errorf("%s takes no argument: %s", command, strings.Join(positional, " "))
	}

	if err != nil {
		return nil, err
	}

	return &invocation{command: command, config: *path, docker: *docker, json: *asJSON, by: *by, args: positional}, nil
}

// errSaid is a usage error already told.
var errSaid = errors.New("usage")

// checkApprovals holds approvals' arguments to its subcommands.
func checkApprovals(args []string, by string) error {
	want := map[string]int{"list": 1, "show": 2, "approve": 2, "deny": 2}
	if len(args) == 0 || want[args[0]] != len(args) {
		return errors.New(approvalsUsage)
	}

	if by != "" && args[0] != "approve" && args[0] != "deny" {
		return fmt.Errorf("approvals %s doesn't take --by", args[0])
	}

	return nil
}
