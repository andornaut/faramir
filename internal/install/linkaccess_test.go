package install

import (
	"encoding/json"
	"os"
	osuser "os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/andornaut/faramir/internal/agentcfg"
	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/hostlayout"
	"github.com/andornaut/faramir/internal/secretlink"
)

// linksFor is one text link per path, which is all the grant step reads.
func linksFor(paths []string) []config.Link {
	out := make([]config.Link, 0, len(paths))
	for i, path := range paths {
		out = append(out, config.Link{
			Ref: "test/" + strconv.Itoa(i), Path: path, Type: secretlink.KindText,
		})
	}
	return out
}

// secondGroup is a group this account is in other than its primary, so a test
// can move a file into one without root.
func secondGroup(t *testing.T) int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Skipf("cannot read this account's groups: %v", err)
	}
	for _, candidate := range groups {
		if candidate != os.Getgid() {
			return candidate
		}
	}
	t.Skip("this account has no second group to grant with")
	return -1
}

// linkRunner is an install run that checks the paths given, with the caller's
// own second group standing in for the broker's.
//
// The caller stands in for the broker account and owns the temporary ancestors,
// so these fixtures exercise file group grants without requiring a host service
// account. Directory traversal has separate tests.
func linkRunner(t *testing.T, gid int, paths ...string) *runner {
	t.Helper()
	current, err := osuser.Current()
	if err != nil {
		t.Skipf("cannot name this account: %v", err)
	}
	group, err := osuser.LookupGroupId(current.Gid)
	if err != nil {
		t.Skipf("cannot name this account's group: %v", err)
	}
	return &runner{
		opts:      Options{AgentUser: current.Username, links: linksFor(paths), linksSet: true},
		layout:    hostlayout.Layout{BrokerUser: current.Username, ClientGroup: group.Name},
		brokerGID: gid,
	}
}

// The arrangement a link needs is reported and not applied: faramir does not
// change the ownership or mode of a file it does not own.
func TestALinkedFileTheBrokerCannotReadIsReported(t *testing.T) {
	gid := secondGroup(t)
	path := filepath.Join(t.TempDir(), "hosts.yml")
	if err := os.WriteFile(path, []byte("token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := linkRunner(t, gid, path).stepLinkAccess()
	if err == nil {
		t.Fatal("a linked file the broker cannot read was accepted")
	}
	// The command that fixes it, so whoever reads this does not have to work out
	// which of the two is wrong.
	for _, want := range []string{"chgrp", "chmod g+r", path} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not name %q: %v", want, err)
		}
	}

	info, statErr := os.Stat(path)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("mode = %o, want 600: the check altered the file", got)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("cannot read ownership")
	}
	if int(stat.Gid) != os.Getgid() {
		t.Errorf("gid = %d, want %d: the check regrouped the file", stat.Gid, os.Getgid())
	}
}

// A file already arranged the way a link needs passes, and is left alone.
func TestALinkedFileAlreadyReadableIsAccepted(t *testing.T) {
	gid := secondGroup(t)
	path := filepath.Join(t.TempDir(), "hosts.yml")
	if err := os.WriteFile(path, []byte("token\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, -1, gid); err != nil {
		t.Skipf("cannot regroup a file into %d: %v", gid, err)
	}

	if err := linkRunner(t, gid, path).stepLinkAccess(); err != nil {
		t.Fatalf("a linked file the broker can read was refused: %v", err)
	}
}

// Group read for the broker is the whole grant. A file other can read is one
// every account on the host reads, the executor included, and no mode on the
// broker's group changes that.
func TestAWorldReadableLinkedFileIsReported(t *testing.T) {
	gid := secondGroup(t)
	path := filepath.Join(t.TempDir(), "hosts.yml")
	if err := os.WriteFile(path, []byte("token\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, -1, gid); err != nil {
		t.Skipf("cannot regroup a file into %d: %v", gid, err)
	}

	err := linkRunner(t, gid, path).stepLinkAccess()
	if err == nil {
		t.Fatal("a world-readable linked file was accepted")
	}
	if !strings.Contains(err.Error(), "chmod o-r") {
		t.Errorf("the refusal does not name what narrows it: %v", err)
	}
}

// `init` finishes over a link the broker cannot use: the fault disables one ref,
// and stopping would leave the units and the agent rules undone. The warning
// carries the fix, and the JSON report carries the warning.
func TestInitWarnsAndFinishesOverALinkTheBrokerCannotUse(t *testing.T) {
	gid := secondGroup(t)
	path := filepath.Join(t.TempDir(), "hosts.yml")
	if err := os.WriteFile(path, []byte("token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := linkRunner(t, gid, path)
	if err := run.stepLinkReport(); err != nil {
		t.Fatalf("a link the broker cannot use stopped the install: %v", err)
	}
	encoded, err := json.Marshal(run.report)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"chgrp", "chmod g+r", path} {
		if !strings.Contains(strings.Join(run.report.Warnings, "\n"), want) {
			t.Errorf("no warning names %q: %v", want, run.report.Warnings)
		}
		if !strings.Contains(string(encoded), want) {
			t.Errorf("the JSON report does not carry %q: %s", want, encoded)
		}
	}
}

// The exception: a file the executor's account can read is one a brokered
// command could print, so `init` stops however the account comes to read it.
func TestInitStopsOverALinkTheExecutorCanRead(t *testing.T) {
	gid := secondGroup(t)
	current, err := osuser.Current()
	if err != nil {
		t.Skipf("cannot name this account: %v", err)
	}
	for name, test := range map[string]struct {
		mode     os.FileMode
		execUser string
		want     string
	}{
		"world-readable":        {0o644, "", "chmod o-r"},
		"owned by the executor": {0o600, current.Username, "chown"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hosts.yml")
			if err := os.WriteFile(path, []byte("token\n"), test.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, test.mode); err != nil {
				t.Fatal(err)
			}
			run := linkRunner(t, gid, path)
			run.layout.ExecUser = test.execUser
			err := run.stepLinkReport()
			if err == nil {
				t.Fatal("a linked file the executor can read did not stop the install")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Errorf("the refusal does not name %q: %v", test.want, err)
			}
		})
	}
}

// A credential that has left the machine, or a home not mounted yet. The
// broker reports it per request; the install does not refuse to finish.
func TestAnAbsentLinkedFileDoesNotStopTheInstall(t *testing.T) {
	gid := secondGroup(t)
	run := linkRunner(t, gid, filepath.Join(t.TempDir(), "gone.yml"))
	if err := run.stepLinkAccess(); err != nil {
		t.Fatalf("an absent linked file stopped the install: %v", err)
	}
}

// A link names the file that holds the value, and what a symlink says about
// ownership and mode is the target's.
func TestALinkedSymlinkIsRefused(t *testing.T) {
	gid := secondGroup(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	if err := os.WriteFile(target, []byte("token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "link.yml")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}

	err := linkRunner(t, gid, path).stepLinkAccess()
	if err == nil {
		t.Fatal("a symlinked linked file was accepted")
	}
	if !strings.Contains(err.Error(), "symlink") {
		t.Errorf("the refusal does not say why: %v", err)
	}
	// The target is untouched, the refusal having come first.
	info, statErr := os.Stat(target)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("the target's mode became %o", got)
	}
}

// One run names every file that has to change, rather than one per re-run.
func TestEveryUnusableLinkedFileIsNamedInOneRun(t *testing.T) {
	gid := secondGroup(t)
	dir := t.TempDir()
	unreadable := filepath.Join(dir, "hosts.yml")
	if err := os.WriteFile(unreadable, []byte("token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.yml")
	if err := os.Symlink(unreadable, link); err != nil {
		t.Fatal(err)
	}

	err := linkRunner(t, gid, unreadable, link).stepLinkAccess()
	if err == nil {
		t.Fatal("two linked files the broker cannot use were accepted")
	}
	for _, want := range []string{"chmod g+r " + unreadable, link + " is a symlink"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
}

// The step list has to resolve the agents before it writes their files.
// stepAgentConfig reads what stepPreconditions puts in r.agentTargets, and a
// list without it writes no deny rule while reporting that it found no agent.
func TestLinkStepsResolveTheAgentsBeforeWritingThem(t *testing.T) {
	steps := (&runner{}).linkSteps()
	names := make([]string, 0, len(steps))
	for _, step := range steps {
		names = append(names, step.Name)
	}
	preconditions := slices.Index(names, "preconditions")
	agentConfig := slices.Index(names, "agent config")
	if preconditions < 0 {
		t.Fatalf("steps = %v, want preconditions among them", names)
	}
	if agentConfig < 0 || preconditions > agentConfig {
		t.Errorf("steps = %v, want preconditions before agent config", names)
	}
}

// A host with no grant keeps none: this preserves what is installed, it does
// not turn anything on.
func TestALinkOperationGrantsNoSudoOfItsOwn(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.toml"),
		[]byte("[command]\ntimeout_sec = 600\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := Options{}
	if err := keepInstalledGrant(&opts, installedEdit(t, dir)); err != nil {
		t.Fatal(err)
	}
	if opts.AllowSudo {
		t.Error("a host with no grant was given one")
	}
}

// An entry edit types no notifier, so one that has since been uninstalled is
// refused as the installed setting. `link` and `block` both build their runner
// here.
func TestAnEntryEditRefusesAMissingNotifierInItsOwnName(t *testing.T) {
	dir := installDir(t)
	gone := filepath.Join(dir, "notifier-that-was-uninstalled")
	body := "[sudo]\nexec_user = \"ex\"\nnotify_command = [\"" + gone + "\", \"{prompt}\"]\n"
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := Options{
		AgentUser: "operator", ClientGroup: "shared", SecretsGroup: "store",
		BrokerUser: "br", KeeperUser: "kp", ExecUser: "ex",
		ConfigFile: config.FileIn(dir),
	}

	_, err := entryRunner(opts, installedEdit(t, dir))

	if err == nil {
		t.Fatal("accepted a notifier that is not installed")
	}
	if want := "the installed [sudo] notify_command \"" + gone + "\" does not exist"; !strings.Contains(err.Error(), want) {
		t.Errorf("refusal = %v, want it to say %q", err, want)
	}
}

// A config.d beside the file is no longer read at all, so a link written there
// is not a link. The one file is the whole of it.
func TestADropInIsNotRead(t *testing.T) {
	dir := t.TempDir()
	base := "[command]\ntimeout_sec = 600\n\n[[secret.link]]\n" +
		"ref = \"gh/token\"\npath = \"/home/operator/.config/gh/hosts.yml\"\n" +
		"type = \"yaml\"\nkey = \"github.com/oauth_token\"\n"
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	dropIn := "[[secret.link]]\nref = \"npm/token\"\npath = \"/home/operator/.npmrc\"\n" +
		"type = \"ini\"\nkey = \"//registry.npmjs.org/:_authToken\"\n"
	if err := os.WriteFile(filepath.Join(dir, "config.d", "10-npm.toml"),
		[]byte(dropIn), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := Options{ConfigFile: config.FileIn(dir)}
	if _, err := opts.adoptInstalled(); err != nil {
		t.Fatal(err)
	}
	if len(opts.links) != 1 || opts.links[0].Ref != "gh/token" {
		t.Errorf("links = %+v, want the one the config file declares", opts.links)
	}
}

// `link add` rewrites the whole of config.toml from the layout it builds, so
// every value that file carries has to survive the round trip through the
// install and back. A value that does not is not a visible diff: it is a
// section dropped from a running host.
//
// Render the file as an install would, rebuild the options the way a link
// operation does, render again, and hold the two to being identical.
func TestALinkOperationRendersTheSameConfigTheInstallDid(t *testing.T) {
	dir := installDir(t)
	installed := Options{
		ConfigFile: config.FileIn(dir),
		AgentUser:  "operator",
		// Deliberately not the defaults: a value that matches the compiled-in one
		// would round-trip whether it was recovered or not.
		ClientGroup:   "devs",
		SSHKey:        filepath.Join(dir, "custom_ed25519"),
		AllowSudo:     true,
		NotifyCommand: []string{"/usr/bin/wall", "{prompt}"},
	}
	installed.applyDefaults()
	installed.links, installed.linksSet = []config.Link{{
		Ref: "gh/token", Path: "/home/operator/.config/gh/hosts.yml",
		Type: "yaml", Key: "github.com/oauth_token",
	}}, true
	layout, err := installed.layout()
	if err != nil {
		t.Fatal(err)
	}
	first, err := agentcfg.Render("etc/config.toml.tmpl", layout)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), first, 0o600); err != nil {
		t.Fatal(err)
	}

	// What AddLink and RemoveLink build, against nothing but the installed file.
	next := Options{ConfigFile: config.FileIn(dir), AgentUser: "operator"}
	if err := keepInstalledGrant(&next, installedEdit(t, dir)); err != nil {
		t.Fatal(err)
	}
	if _, err := next.adoptInstalled(); err != nil {
		t.Fatal(err)
	}
	next.applyDefaults()
	nextLayout, err := next.layout()
	if err != nil {
		t.Fatal(err)
	}
	second, err := agentcfg.Render("etc/config.toml.tmpl", nextLayout)
	if err != nil {
		t.Fatal(err)
	}

	if string(first) != string(second) {
		t.Errorf("a link operation would rewrite config.toml differently from the "+
			"install that wrote it, so something in this file is derived and not "+
			"recovered:\n--- installed\n%s\n--- after a link operation\n%s", first, second)
	}
}

// installedEdit is the installed config in dir as an entry edit reads it.
func installedEdit(t *testing.T, dir string) *configEdit {
	t.Helper()
	opts := Options{ConfigFile: config.FileIn(dir)}
	edit, err := openConfigEdit(&opts)
	if err != nil {
		t.Fatal(err)
	}
	return edit
}

// installedBlocked is the blocked entries the installed config in dir declares.
func installedBlocked(t *testing.T, dir string) []config.BlockedPath {
	t.Helper()
	return installedEdit(t, dir).blocked()
}
