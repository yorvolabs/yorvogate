// Command yorvogate is YorvoGate: a policy gate for the Docker API.
//
//	yorvogate serve --config /etc/yorvogate/yorvogate.yaml
//	yorvogate check --config /etc/yorvogate/yorvogate.yaml
//	yorvogate version [--json]
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/yorvolabs/yorvogate/internal/config"
	"github.com/yorvolabs/yorvogate/internal/gate"
	"github.com/yorvolabs/yorvogate/internal/scope"
)

// version is set when a release is built (-ldflags "-X main.version=…").
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: yorvogate serve|check|version|approvals [--config FILE] [--docker (check)] [--json (version, approvals)] [--by NAME (approvals)] [list | show ID | approve ID | deny ID (approvals)]")

		return 2
	}

	asked, err := parseCommand(args, stderr)
	if err != nil {
		if !errors.Is(err, errSaid) {
			fmt.Fprintln(stderr, "yorvogate:", err)
		}

		return 2
	}

	switch asked.command {
	case "version":
		if asked.json {
			return printVersion(stdout, stderr)
		}

		fmt.Fprintln(stdout, "yorvogate", version)

		return 0
	case "check":
		err = check(asked.config, asked.docker, stdout)
	case "approvals":
		err = approvals(asked.config, asked.args, asked.by, asked.json, stdout)
	case "serve":
		log := slog.New(gate.SafeLog(slog.NewJSONHandler(stderr, nil)))
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()

		if err := serve(ctx, asked.config, log); err != nil {
			log.Error("stopped", "error", err)

			return 1
		}
	}

	if err != nil {
		fmt.Fprintln(stderr, "yorvogate:", err)

		return 1
	}

	return 0
}

// flagSet is every command's flags: one set, each flag taken as -name or --name.
func flagSet(command string, stderr io.Writer) (flags *flag.FlagSet, path *string, docker, asJSON *bool, by *string) {
	flags = flag.NewFlagSet("yorvogate "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	path = flags.String("config", "/etc/yorvogate/yorvogate.yaml", "the configuration file")
	docker = flags.Bool("docker", false, "check: also read Docker's defaults, through the configuration's upstream")
	asJSON = flags.Bool("json", false, "version: as JSON, with the Docker API versions this build serves; approvals: as the admin listener answers")
	by = flags.String("by", "", "approvals: who approves or denies, as a note beside the user the admin socket names")

	// Its help is of the flags the command takes
	flags.Usage = func() {
		taken := flag.NewFlagSet(flags.Name(), flag.ContinueOnError)
		taken.SetOutput(stderr)

		flags.VisitAll(func(f *flag.Flag) {
			if slices.Contains(commandFlags[command], f.Name) {
				taken.Var(f.Value, f.Name, f.Usage)
				taken.Lookup(f.Name).DefValue = f.DefValue
			}
		})

		fmt.Fprintf(stderr, "Usage of %s:\n", flags.Name())
		taken.PrintDefaults()
	}

	return flags, path, docker, asJSON, by
}

// writableWarnings names the configuration file, and the folders YorvoGate reads scopes from and makes
// sockets in, that every user on the host may write: who can write one decides what YorvoGate allows, or
// stands in for a scope's socket.
func writableWarnings(path string, c *config.Config) []string {
	var w []string

	look := func(what, path, then string) {
		if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o002 != 0 {
			w = append(w, fmt.Sprintf("%s %s can be written by every user on the host (mode %#o): %s", what, path, info.Mode().Perm(), then))
		}
	}

	look("the configuration file", path, "who can write it decides what YorvoGate allows")

	seen := map[string]bool{}

	for _, l := range c.Listeners {
		if l.Scopes != "" && !seen[l.Scopes] {
			seen[l.Scopes] = true
			look("the scopes folder", l.Scopes, "who can write it makes and replaces scopes")
		}

		if l.ScopeSockets != "" {
			look("the scope_sockets folder", l.ScopeSockets, "who can write it can put another socket in a scope's place")
		}
	}

	return w
}

// listenerWarnings names a listener's choices that are valid but dangerous, so `check` can point
// them out (it doesn't refuse them: an operator may mean them).
func listenerWarnings(l config.Listener) []string {
	var w []string

	if l.Plaintext != "" {
		switch {
		case l.Mode == config.Scoped && l.TLS == nil:
			w = append(w, "plaintext: scope tokens travel off loopback in cleartext, where anyone on the way can read and replay them: use tls with client_ca, or a unix socket")
		case l.Mode == config.Scoped:
			w = append(w, "plaintext: scope tokens travel off loopback, where whatever ends the TLS connection can replay them: use tls.client_ca, so the certificate is the scope")
		default:
			w = append(w, "plaintext: a trusted listener off loopback without client certificates lets anyone who reaches it in: use tls with client_ca")
		}
	}

	if l.Unix() && l.SocketGroup == "" {
		w = append(w, "no socket_group: the listener's unix sockets fall back to the process's primary group, which may let more than the intended clients connect")
	}

	if l.Unix() && (l.SocketGroup == "0" || l.SocketGroup == "root") {
		w = append(w, "socket_group "+l.SocketGroup+" is root's: YorvoGate must run as root to give its sockets that group, and every process in the root group may connect. Use a group of its own for each set of clients")
	}

	if l.AllowPrivilegedBuilders {
		w = append(w, "allow_privileged_builders is on: a scope's builder is accepted whatever its configuration, so the scope can become root on the host")
	}

	return w
}

// tlsWarnings: a listener's certificate expiring soon, and on an mTLS listener, the scopes that pin
// no certificate (any its CA issues with their name is theirs).
func tlsWarnings(l config.Listener, certificates *gate.TLS, store *scope.Store, names []string) []string {
	files := certificates.For(l.Name)
	if files == nil {
		return nil
	}

	var w []string

	if expires := files.Expires(); time.Until(expires) < gate.ExpiresSoon {
		w = append(w, fmt.Sprintf("tls.certificate expires %s: renew it (it's read again when it changes)", expires.UTC().Format(time.RFC3339)))
	}

	if store == nil || !l.MutualTLS() {
		return w
	}

	var unpinned []string

	for _, name := range names {
		if s, err := store.Get(name); err == nil && len(s.Certificates) == 0 {
			unpinned = append(unpinned, name)
		}
	}

	if len(unpinned) > 0 {
		w = append(w, fmt.Sprintf("scopes without certificates (%s): any certificate the listener's CA issues with one of their names is that scope, and one can't be revoked without changing the CA; pin their public keys", strings.Join(unpinned, ", ")))
	}

	return w
}

// TokensExpireSoon is how long before a scope's token expires it's warned about.
const TokensExpireSoon = 7 * 24 * time.Hour

// tokenWarnings names, on a token listener, the scopes' tokens that have expired (kept in the file,
// and refused) and those expiring within TokensExpireSoon: each by the first digits of its digest.
func tokenWarnings(l config.Listener, store *scope.Store, names []string) []string {
	if store == nil || l.SocketBound() || l.MutualTLS() {
		return nil
	}

	var w []string

	for _, name := range names {
		s, err := store.Get(name)
		if err != nil {
			continue
		}

		expired, soon := s.Expiring(time.Now(), TokensExpireSoon)
		if len(expired) > 0 {
			w = append(w, fmt.Sprintf("scope %s: tokens expired, and refused (%s): remove them from its file", name, strings.Join(expired, ", ")))
		}

		if len(soon) > 0 {
			w = append(w, fmt.Sprintf("scope %s: tokens expiring within 7 days (%s): give its client another", name, strings.Join(soon, ", ")))
		}
	}

	return w
}

// approvers says who may answer asks, when a listener makes any.
func approvers(c *config.Config) string {
	if c.Admin == nil || !slices.ContainsFunc(c.Listeners, func(l config.Listener) bool { return l.Asks() }) {
		return ""
	}

	if len(c.Admin.ApproverUIDs) == 0 {
		return "root alone may see and answer asks (admin.approver_uids lists others)"
	}

	uids := make([]string, len(c.Admin.ApproverUIDs))
	for i, uid := range c.Admin.ApproverUIDs {
		uids[i] = strconv.FormatUint(uint64(uid), 10)
	}

	return "users " + strings.Join(uids, ", ") + " may see and answer asks, on " + c.Admin.Address
}

// check reads the configuration, and every scope file of its scoped listeners, as a gate starting
// now would (it reads the state file, and never writes it). It names every scope file refused.
func check(path string, docker bool, stdout io.Writer) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}

	registry := gate.Registry(c).ReadOnly()
	if err := registry.Reload(); err != nil {
		return err
	}

	certificates, err := gate.LoadTLS(c, slog.New(slog.DiscardHandler))
	if err != nil {
		return err
	}

	// Where image loads are kept while they're checked: serve makes it, so check asks only whether it
	// could (refused the same way).
	if err := gate.CheckSpool(c); err != nil {
		return err
	}

	if err := gate.CheckSocketFolders(c); err != nil {
		return err
	}

	// A webhook's key, read as a post would read it
	if err := gate.CheckWebhooks(c); err != nil {
		return err
	}

	for _, d := range c.Deprecations() {
		fmt.Fprintf(stdout, "warning: %s\n", d)
	}

	for _, w := range writableWarnings(path, c) {
		fmt.Fprintf(stdout, "warning: %s\n", w)
	}

	var refused []string

	seen := map[string]bool{}
	scoped := false

	for _, l := range c.Listeners {
		if l.Mode != config.Scoped {
			fmt.Fprintf(stdout, "%s (%s, %s): ok\n", l.Name, l.Mode, l.Address)
			for _, warn := range append(listenerWarnings(l), tlsWarnings(l, certificates, nil, nil)...) {
				fmt.Fprintf(stdout, "  warning: %s\n", warn)
			}

			continue
		}

		scoped = true

		names, invalid, err := registry.Store(l.Name).Scopes()
		if err != nil {
			return err
		}

		address := l.Address
		if l.SocketBound() {
			address = "scope_sockets " + l.ScopeSockets
		}

		if len(invalid) == 0 {
			fmt.Fprintf(stdout, "%s (%s, %s): ok, %d scopes\n", l.Name, l.Mode, address, len(names))
		} else {
			fmt.Fprintf(stdout, "%s (%s, %s): %d scopes, %d refused\n", l.Name, l.Mode, address, len(names), len(invalid))
		}

		warnings := append(listenerWarnings(l), tlsWarnings(l, certificates, registry.Store(l.Name), names)...)
		for _, warn := range append(warnings, tokenWarnings(l, registry.Store(l.Name), names)...) {
			fmt.Fprintf(stdout, "  warning: %s\n", warn)
		}

		for _, notice := range unlistedRegistries(l, registry.Store(l.Name), names) {
			fmt.Fprintf(stdout, "  notice: %s\n", notice)
		}

		for _, name := range slices.Sorted(maps.Keys(invalid)) {
			if msg := invalid[name].Error(); !seen[msg] {
				seen[msg] = true
				refused = append(refused, msg)
			}
		}
	}

	for _, warn := range stateWarnings(c, registry, scoped) {
		fmt.Fprintf(stdout, "warning: %s\n", warn)
	}

	if who := approvers(c); who != "" {
		fmt.Fprintf(stdout, "approvals: %s\n", who)
	}

	if docker {
		unsafe, notes := gate.NewDefaults(c).Check(context.Background())
		if len(unsafe) == 0 {
			fmt.Fprintln(stdout, "Docker's defaults: ok")
		} else {
			fmt.Fprintln(stdout, "Docker's defaults: unsafe, scoped listeners would refuse every request")
			refused = append(refused, "Docker's defaults would widen what scopes may do: "+strings.Join(unsafe, "; "))
		}

		for _, n := range notes {
			fmt.Fprintf(stdout, "  notice: %s\n", n)
		}

		// They hold names scopes chose
		for _, warn := range append(egressLeaks(c, registry), gate.TakenWarnings(context.Background(), c, registry)...) {
			fmt.Fprintf(stdout, "  warning: %s\n", gate.Shown(warn, maxPrinted))
		}
	}

	if len(refused) == 1 {
		return errors.New(refused[0])
	} else if len(refused) > 1 {
		return fmt.Errorf("%d scope files refused:\n  %s", len(refused), strings.Join(refused, "\n  "))
	}

	return nil
}

// egressLeaks names, for each egress-free scope, its running containers on a network that isn't
// internal: they keep their way out until they're disconnected or recreated.
func egressLeaks(c *config.Config, registry *scope.Registry) []string {
	docker := gate.NewDocker(c.UpstreamSocket())

	var warnings []string

	for _, l := range c.Listeners {
		if l.Mode != config.Scoped {
			continue
		}

		store := registry.Store(l.Name)
		names, _, err := store.Scopes()
		if err != nil {
			continue
		}

		for _, name := range names {
			s, err := store.Get(name)
			if err != nil || s == nil || (s.Egress != "none" && l.Containers.Egress != "none") {
				continue
			}

			leaks, err := gate.EgressLeaks(context.Background(), docker, config.Lowest.String(), s.Owner.Key, s.Owner.Value)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("scope %s (egress: none): its running containers couldn't be checked: %v", name, err))
			} else if len(leaks) > 0 {
				warnings = append(warnings, fmt.Sprintf("scope %s (egress: none) has running containers on a network that isn't internal: %s; disconnect or recreate them", name, strings.Join(leaks, ", ")))
			}
		}
	}

	return warnings
}

// unlistedRegistries names each scope whose image namespaces are on a registry its listener's pulls
// don't list: its pulls from there are refused. (A registry is listed only for the whole listener:
// listing one trusts it with every scope's content.)
func unlistedRegistries(l config.Listener, store *scope.Store, names []string) []string {
	var notices []string

	for _, name := range names {
		s, err := store.Get(name)
		if err != nil || s == nil {
			continue
		}

		var unlisted []string

		for _, namespace := range s.Images {
			if r := gate.ReferenceRegistry(namespace); !l.Pulls.Allows(r) && !slices.Contains(unlisted, r) {
				unlisted = append(unlisted, r)
			}
		}

		if len(unlisted) > 0 {
			notices = append(notices, fmt.Sprintf("scope %s's images are on %s, which pulls.registries doesn't list: its pulls from there are refused", name, strings.Join(unlisted, ", ")))
		}
	}

	return notices
}

// stateWarnings tells what isn't held across a restart.
func stateWarnings(c *config.Config, registry *scope.Registry, scoped bool) []string {
	var w []string

	if scoped && c.StateFile == "" {
		w = append(w, "no state_file: scopes' claims are held only while the gate runs, so a scope file that isn't valid when it starts leaves its names to a scope whose prefix they start with")
	}

	if err := registry.StateProblem(); err != nil {
		w = append(w, err.Error())
	}

	for _, dir := range registry.Missing() {
		w = append(w, "the scopes folder "+dir+" doesn't exist: no scopes there yet, and every claim the state file holds stays reserved until it does and the gate restarts")
	}

	for _, name := range registry.Reserved() {
		w = append(w, "scope "+name+"'s file isn't valid: its last valid claims are held for it, and no other scope gets them")
	}

	return w
}

// report logs, once each, what the last reload refused on token listeners (socket-bound listeners
// log theirs as they close the sockets) and what isn't held across a restart.
func report(c *config.Config, registry *scope.Registry, reported map[string]string, log *slog.Logger) {
	now := map[string]string{}

	// A scope that has expired, told once per expiry
	for _, l := range c.Listeners {
		if l.Mode != config.Scoped {
			continue
		}

		store := registry.Store(l.Name)
		names, _, _ := store.Scopes()

		for _, name := range names {
			if s, err := store.Get(name); err == nil && s.Expired(time.Now()) {
				now["expired/"+l.Name+"/"+name] = s.ExpiresAt
			}
		}
	}

	for _, l := range c.Listeners {
		if l.Mode != config.Scoped || l.SocketBound() {
			continue
		}

		_, invalid, err := registry.Store(l.Name).Scopes()
		if err != nil {
			continue
		}

		for name, why := range invalid {
			now[l.Name+"/"+name] = why.Error()
		}
	}

	for _, l := range c.Listeners {
		if l.Mode == config.Scoped {
			if names, _, err := registry.Store(l.Name).Scopes(); err == nil {
				if w := tokenWarnings(l, registry.Store(l.Name), names); len(w) > 0 {
					now["tokens/"+l.Name] = strings.Join(w, "; ")
				}
			}
		}
	}

	// A state file an earlier release wrote is replaced at an upgrade, as its notes say: a warning.
	// Any other state file problem is an error.
	stateExpected := false
	if err := registry.StateProblem(); err != nil {
		now["state"] = err.Error()
		stateExpected = scope.OnlyOlderState(err)
	}

	// Fields of a later release, kept as they are: said once
	if kept := registry.StateKept(); len(kept) > 0 {
		now["state-kept"] = strings.Join(kept, ", ")
	}

	for key, why := range now {
		if reported[key] == why {
			continue
		}

		if key == "state-kept" {
			log.Info("state file", "kept", why)
		} else if key == "state" && stateExpected {
			log.Warn("state file", "reason", why)
		} else if key == "state" {
			log.Error("state file", "reason", why)
		} else if scoped, ok := strings.CutPrefix(key, "expired/"); ok {
			listener, name, _ := strings.Cut(scoped, "/")
			log.Info("scope expired", "listener", listener, "scope", name, "expires", why)
		} else if listener, ok := strings.CutPrefix(key, "tokens/"); ok {
			log.Warn("scope tokens", "listener", listener, "warning", why)
		} else {
			listener, name, _ := strings.Cut(key, "/")
			log.Warn("scope file isn't valid", "listener", listener, "scope", name, "reason", why)
		}
	}

	clear(reported)
	maps.Copy(reported, now)
}

// listen opens a listener's address; a unix socket is made readable and writable by its group only.
func listen(l config.Listener) (net.Listener, error) {
	network, err := l.Network()
	if err != nil {
		return nil, err
	}

	if network[0] != "unix" {
		return net.Listen(network[0], network[1])
	}

	gid, err := gate.Group(l)
	if err != nil {
		return nil, err
	}

	return gate.Listen(network[1], gid)
}

// versionInfo is `yorvogate version --json` (yorvogate-version.v1.schema.json): the build's version
// and the Docker API versions it serves, which CI's nightly job compares with Docker's newest.
type versionInfo struct {
	Version string `json:"version"`
	API     struct {
		Min string `json:"min"`
		Max string `json:"max"`
	} `json:"api"`
}

func printVersion(stdout, stderr io.Writer) int {
	var info versionInfo
	info.Version = version
	info.API.Min, info.API.Max = config.Lowest.String(), config.Highest.String()

	if err := json.NewEncoder(stdout).Encode(info); err != nil {
		fmt.Fprintln(stderr, "yorvogate:", err)

		return 1
	}

	return 0
}
