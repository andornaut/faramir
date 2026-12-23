package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/andornaut/faramir/internal/asaccount"
	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/fserr"
	"github.com/andornaut/faramir/internal/hostfs"
	"github.com/andornaut/faramir/internal/secretlink"
	"github.com/andornaut/faramir/internal/sharetree"
	"github.com/andornaut/faramir/internal/steps"
)

// linkFault is why one linked file is not usable as it stands, phrased as what
// has to change. Empty when it is.
//
// Read off the file's own ownership and mode rather than by asking the account:
// this states the arrangement a link needs (the broker's group, group read, and
// nothing for anybody else) in the terms whoever manages the host's permissions
// sets it in. `faramir doctor` asks the accounts themselves, which is the check
// that catches what a mode does not show.
func (r *runner) linkFault(link config.Link) (string, error) {
	info, err := os.Lstat(link.Path)
	if err != nil {
		return "", err
	}
	// A symlink reaching here is one nothing resolved: an add resolves the path
	// it is given, so an entry naming a link was written by hand, or the link was
	// made after the entry. Refused either way, the chgrp and chmod reported below
	// landing on the target while the mode read here is the link's.
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Sprintf("%s is a symlink to %s\n"+
			"  run `faramir link rm %s`, then `faramir link add` again, which resolves it",
			link.Path, linkTarget(link.Path), link.Ref), nil
	}
	// A directory above it answers for the file whatever the file's own bits say,
	// so it is asked first.
	//
	// Asked about the broker rather than about the client group, this being the
	// one account that has to get there: it is in more than one group, and a
	// directory the operator opened to another of them is one it can already
	// enter. The client group is still what a remedy names.
	blocked, err := sharetree.Traversable(sharetree.Options{
		Dir: link.Path, Operator: r.opts.AgentUser, Group: r.layout.ClientGroup,
		Account: r.layout.BrokerUser,
	})
	if err != nil {
		return "", err
	}
	if len(blocked) > 0 {
		return fmt.Sprintf("%s cannot reach %s (%s): cannot enter %s\n%s",
			r.layout.BrokerUser, config.Shown(link.Path), config.Shown(link.Ref),
			sharetree.Describe(blocked),
			sharetree.Fix(blocked, r.layout.ClientGroup)), nil
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("%s: cannot read ownership", link.Path)
	}
	mode := info.Mode().Perm()
	var fix []string
	if int(stat.Gid) != r.brokerGID {
		fix = append(fix, fmt.Sprintf("sudo chgrp %s %s", r.brokerGroupName(), link.Path))
	}
	if mode&0o040 == 0 {
		fix = append(fix, "sudo chmod g+r "+link.Path)
	}
	// Not only the executor: group read for the broker is the whole grant, and
	// anything other can read every account on the host can read.
	if mode&0o004 != 0 {
		fix = append(fix, "sudo chmod o-r "+link.Path)
	}
	if len(fix) == 0 {
		return "", nil
	}
	return fmt.Sprintf("%s (%s) is %s %04o, not group %s, group-readable and not world-readable\n  %s",
		config.Shown(link.Path), config.Shown(link.Ref), asaccount.GroupName(info), mode, r.brokerGroupName(),
		strings.Join(fix, " && ")), nil
}

// stepLinkAccess checks that every [[secret.link]] file is readable by the
// account that reads it, and by nothing else, for `faramir link`: any fault
// refuses the edit. It alters nothing: the file is the operator's, and so is
// every directory above it, and faramir does not change the ownership or mode
// of a path it does not own. What the checks find is reported with the command
// that fixes it, for whoever manages the host's permissions to apply.
func (r *runner) stepLinkAccess() error { return r.linkAccess(true) }

// stepLinkReport is the same check for `init`, which finishes over a link the
// broker cannot use: that fault disables one ref, the config is already
// written, and stopping would leave the units, the restart and the agent rules
// undone without repairing the file. A file the executor's account can read
// still stops the run, because a brokered command could print it.
func (r *runner) stepLinkReport() error { return r.linkAccess(false) }

// linkAccess asks about every link before any is reported, so one run names
// everything that has to change rather than one thing per re-run.
//
// An absent file is not a fault here: a link naming nothing is a credential
// that has left the machine, or a home not mounted yet, and the broker reports
// it per request.
func (r *runner) linkAccess(strict bool) error {
	links := r.opts.links
	if len(links) == 0 {
		r.skip(steps.LabelLinkedFiles, "no [[secret.link]] entries are configured")
		return nil
	}
	// A dry run asks these too where it can: they alter nothing, and one that
	// skipped them would pass an edit the real run refuses. It cannot without
	// root, which the files and the directories above them may need, or without
	// the broker's group, which a dry run of a first install has not created.
	if r.opts.DryRun && (os.Geteuid() != 0 || r.brokerGID == hostfs.Keep) {
		r.skip(steps.LabelLinkedFiles, "dry run")
		return nil
	}

	var faults, exposed, absent []string
	for _, link := range links {
		if !hostfs.Exists(link.Path) {
			absent = append(absent, link.Path)
			continue
		}
		fault, err := r.linkFault(link)
		if err != nil {
			return fmt.Errorf("%s: %w", link.Path, err)
		}
		if said := r.executorReads(link); said != "" {
			exposed = append(exposed, said)
			continue
		}
		if fault != "" {
			faults = append(faults, fault)
		}
	}
	if len(exposed) > 0 {
		return fmt.Errorf("%d linked file(s) readable by %s, so a brokered command could print them; "+
			"fix them by hand:\n%s", len(exposed), r.layout.ExecUser,
			indent(strings.Join(exposed, "\n")))
	}
	if len(faults) > 0 && strict {
		return fmt.Errorf("%d linked file(s) not usable; fix them by hand:\n%s",
			len(faults), indent(strings.Join(faults, "\n")))
	}
	for _, fault := range faults {
		r.warnf("a linked file is not usable, so its ref serves nothing; fix it, then run "+
			"`sudo faramir reload`:\n%s", indent(fault))
	}

	detail := fmt.Sprintf("%d linked file(s) readable by %s",
		len(links)-len(absent)-len(faults), r.layout.BrokerUser)
	if len(faults) > 0 {
		detail += fmt.Sprintf("; %d not usable", len(faults))
	}
	if len(absent) > 0 {
		// Named rather than counted: which file is missing says whether this is a
		// credential that has gone or a home that is not mounted.
		detail += fmt.Sprintf("; %d missing: %s",
			len(absent), strings.Join(absent, ", "))
		r.warnf("%d linked file(s) missing; their refs serve nothing: %s",
			len(absent), strings.Join(absent, ", "))
	}
	// Never changed: this step asks questions and alters nothing.
	r.step(steps.LabelLinkedFiles, false, detail)
	return nil
}

// executorReads says how the executor's account can read a linked file, with
// the command that stops it, or "" when it cannot. Read off the mode and
// ownership the way linkFault is, one class only, as the kernel decides it. An
// account that does not resolve is judged by the bits every account gets.
// `faramir doctor` asks the account itself, which also sees an ACL.
func (r *runner) executorReads(link config.Link) string {
	info, err := os.Stat(link.Path)
	if err != nil {
		return ""
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	uid, groups := accountIDs(r.layout.ExecUser)
	mode := info.Mode().Perm()
	shown := fmt.Sprintf("%s (%s)", config.Shown(link.Path), config.Shown(link.Ref))
	switch {
	case uid >= 0 && int(stat.Uid) == uid:
		if mode&0o400 == 0 {
			return ""
		}
		return fmt.Sprintf("%s is owned by %s\n  sudo chown %s %s",
			shown, r.layout.ExecUser, r.opts.AgentUser, link.Path)
	case groups[int(stat.Gid)]:
		if mode&0o040 == 0 {
			return ""
		}
		return fmt.Sprintf("%s is readable by group %s, which holds %s\n  sudo chgrp %s %s",
			shown, asaccount.GroupName(info), r.layout.ExecUser, r.brokerGroupName(), link.Path)
	case mode&0o004 != 0:
		return fmt.Sprintf("%s is world-readable\n  sudo chmod o-r %s", shown, link.Path)
	}
	return ""
}

// accountIDs is an account's uid and every group it is in, or -1 and no groups
// where it does not resolve.
func accountIDs(account string) (int, map[int]bool) {
	groups := map[int]bool{}
	who, err := user.Lookup(account)
	if err != nil {
		return -1, groups
	}
	uid, err := strconv.Atoi(who.Uid)
	if err != nil {
		return -1, groups
	}
	if ids, err := who.GroupIds(); err == nil {
		for _, id := range ids {
			if gid, err := strconv.Atoi(id); err == nil {
				groups[gid] = true
			}
		}
	}
	return uid, groups
}

// linkSteps is what an install run does about a link and nothing else: write
// the config that names it, check the access its file has (refusing with the
// commands that fix it), and re-render the deny rules that refuse its file.
// `faramir link` applies these rather than a whole install. stepPreconditions
// is not optional here: it resolves the agents whose files stepAgentConfig
// writes, so a list without it writes no deny rule.
func (r *runner) linkSteps() []steps.Named {
	return r.entrySteps(steps.Named{Name: steps.LabelLinkedFiles, Run: r.stepLinkAccess})
}

// keepInstalledGrant takes the sudo arrangement off the installed config so
// that rewriting config.toml does not remove it. `init` does the opposite with
// the grant, --allow-sudo being a switch a re-run without takes away; adding a
// link is not a request to change that, and stepConfig renders the whole file
// from the layout, so without this a `link add` would drop [sudo] and leave the
// sudoers entry pointing at a broker that no longer names it. The notifier is
// read back by `init` as well, under a grant it was given; this names it here
// rather than leaving it to adoption because the grant it hangs off is the one
// being read on this line.
func keepInstalledGrant(opts *Options, edit *configEdit) error {
	if edit.cfg == nil {
		return fmt.Errorf("config not found: %s", edit.file)
	}
	opts.AllowSudo = edit.cfg.Sudo.ExecUser != ""
	opts.NotifyCommand = edit.cfg.Sudo.NotifyCommand
	return nil
}

// AddLink adds one entry and applies everything that follows from it.
//
// The order is the point. Every question is asked before the entry is written,
// and nothing about the file is altered to make an answer come out right: an
// entry naming a file the broker cannot read is a ref that answers nothing, and
// one naming a file the executor can read hands the plaintext to whatever an
// agent asks to run.
//
// An entry this install already carries, spelled the same way, is not an error:
// it is re-applied by reassertLink and the bool comes back false. A ref it
// carries against a different file, type or key is, a ref having one
// definition. The two are not the same request, and answering the second one by
// replacing the entry would change which credential every caller of that name
// receives, silently.
func AddLink(opts Options, link config.Link) (Report, bool, error) {
	if err := config.ValidateLink(link); err != nil {
		return Report{}, false, err
	}
	configDir := filepath.Dir(config.FileOrDefault(opts.ConfigFile))
	// The spelling the operator typed, kept before it is resolved. The entry has
	// to name the file that holds the value, the group and mode check landing
	// there whatever name reached it, so a symlink is resolved rather than
	// refused. What was typed is still blocked: the rules match the path a
	// command names, and the name the agent has is the one that was typed.
	typed := link.Path
	if target, ok := hostfs.SymlinkTarget(link.Path); ok {
		link.Path = target
	}
	if link.Path != typed {
		if err := config.ValidateLink(link); err != nil {
			return Report{}, false, fmt.Errorf("%s resolves to %s: %w", typed, link.Path, err)
		}
	}
	// A linked path renders the same subject a blocked one does, covering the
	// path and everything under it, so the tree rule is the same rule: an entry
	// naming an enrolled tree refuses the agent every file in the directory it
	// works in.
	if err := refuseEnrolledTrees(configDir, []string{link.Path}); err != nil {
		return Report{}, false, err
	}
	edit, err := openConfigEdit(&opts)
	if err != nil {
		return Report{}, false, err
	}
	opts, derived := withLinkDerivation(opts, configDir, edit.blocked(), typed, link)
	existing := edit.links()
	if other, claimed := linkNamed(existing, link.Ref); claimed {
		return readdLink(opts, edit, existing, other, link, typed, derived)
	}
	// Blocked rather than recorded: a link nothing could verify may refuse every
	// brokered command later, at a moment nobody chose.
	if _, err := os.Stat(link.Path); err != nil {
		return Report{}, false, fmt.Errorf("%w\n  mount the home first if it is encrypted",
			fserr.At(link.Path, err))
	}
	// What the file itself answers, asked before anything is altered: the wrong
	// --type, or a --key naming nothing, is a link that was never going to work,
	// and finding that out after the check has the operator regroup a credential
	// file and open the directories above it for nothing. Root reads what the broker
	// cannot, so this is not the probe below: this says the content yields a
	// value, and probeLink says the broker can reach it.
	if _, err := secretlink.Read(link.Path, link.Type, link.Key); err != nil {
		return Report{}, false, fmt.Errorf("%s: %w", link.Path,
			secretlink.Refusal(link.Path, link.Type, err))
	}

	opts.links, opts.linksSet = append(append([]config.Link{}, existing...), link), true
	run, err := entryRunner(opts, edit)
	if err != nil {
		return Report{}, false, err
	}
	if err := run.resolveIDs(); err != nil {
		return Report{}, false, err
	}

	if err := run.refuseShadowedRef(edit, link.Ref); err != nil {
		return Report{}, false, err
	}
	fault, err := run.linkFault(link)
	if err != nil {
		return Report{}, false, fmt.Errorf("%s: %w", link.Path, err)
	}
	if fault != "" {
		return Report{}, false, errors.New(fault)
	}
	// What the broker itself gets out of the file, which asaccount.CanRead does not ask:
	// the account can open it and the selector yields a value.
	if err := run.probeLink(link); err != nil {
		return Report{}, false, err
	}
	report, err := run.apply(run.linkSteps())
	if err != nil {
		return report, false, err
	}
	derived.say(&report, typed, link)
	return report, true, nil
}

// linkDerivation is the blocked entry a symlinked link path yields: the
// spelling the operator typed, kept as a rule of its own because the entry
// itself had to be moved to the target.
//
// Three states, which the report says differently. Nothing was derived, the
// path having been the file itself. One was written, so both names are refused.
// Or one was declined, and the file is still reachable under the name that was
// typed, which is the case an operator must not be left assuming was closed.
type linkDerivation struct {
	entry config.BlockedPath
	// written is whether the entry is in the config, and declared whether it was
	// there before this add as one the operator typed, which a link's removal
	// leaves standing.
	written, declared bool
}

// readdLink is AddLink for a ref the install already carries: the same entry is
// re-asserted, a changed strictness edits it, and any other difference is a
// second definition of the ref.
func readdLink(opts Options, edit *configEdit, existing []config.Link, other, link config.Link,
	typed string, derived linkDerivation) (Report, bool, error) {
	// The strictness is how the entry is matched rather than what it names, so
	// a re-add that changes it edits the entry instead of colliding with it.
	// In both directions: what a converge names every run is the state it
	// wants, and a --strict left off the list means it was withdrawn.
	tightened := other
	tightened.Strict = link.Strict
	if tightened != link {
		return Report{}, false, redefinedRef(edit.file, other, link)
	}
	if other.Strict != link.Strict {
		updated := slices.Clone(existing)
		for i := range updated {
			if updated[i].Ref == link.Ref {
				updated[i].Strict = link.Strict
			}
		}
		report, err := reassertLink(opts, edit, updated, link)
		derived.say(&report, typed, link)
		// Changed: the rules this renders are not the ones the host had.
		return report, err == nil, err
	}
	report, err := reassertLink(opts, edit, existing, link)
	derived.say(&report, typed, link)
	return report, false, err
}

// withLinkDerivation folds the derived entry into the options an add is about
// to render, leaving them alone where a link's path named the file directly.
//
// Set on the options rather than written separately: the entries and the rules
// are rendered from one layout, so this lands in the same config write as the
// link and there is no half-applied state to put back.
//
// existing is the blocked entries the install declares.
func withLinkDerivation(opts Options, configDir string, existing []config.BlockedPath,
	typed string, link config.Link) (Options, linkDerivation) {
	if typed == link.Path {
		return opts, linkDerivation{}
	}
	// The strictness of the entry it stands in for: one flag, one meaning, on
	// whichever entry names the file.
	entry := config.BlockedPath{Path: typed, Strict: link.Strict, DerivedFrom: link.Path}
	if !derivable(configDir, entry) {
		return opts, linkDerivation{entry: entry}
	}
	entries, _ := foldBlocked(existing, []config.BlockedPath{entry})
	// An entry the operator declared for the typed spelling is left as it is,
	// and is theirs to remove.
	_, declared := splitDeclared(entries, []config.BlockedPath{entry})
	opts.blocked, opts.blockedSet = entries, true
	return opts, linkDerivation{entry: entry, written: true, declared: len(declared) > 0}
}

// say is what the report tells an operator who typed a symlink. Both outcomes
// are worth a line, and so is the resolution itself: the entry names a file
// they did not type, and that file is the one whose group and mode were checked.
func (d linkDerivation) say(report *Report, typed string, link config.Link) {
	if d.entry.Path == "" {
		return
	}
	said := fmt.Sprintf("%s is a symlink; %s reads %s",
		config.Shown(typed), config.Shown(link.Ref), config.Shown(link.Path))
	switch {
	case d.declared:
		said += fmt.Sprintf("; %s has its own block entry", config.Shown(typed))
	case d.written:
		said += fmt.Sprintf("; %s is blocked too (derived entry)", config.Shown(typed))
	default:
		said += fmt.Sprintf("; %s is not blocked: an enrolled tree or a reserved path",
			config.Shown(typed))
	}
	report.Warnings = append(report.Warnings, said)
}

// linkTarget is what a path resolves to, or the path itself where nothing
// resolves it. For a message about a link that was not resolved: an entry
// written by hand, or a file that became a symlink after it was added.
func linkTarget(path string) string {
	if target, ok := hostfs.SymlinkTarget(path); ok {
		return target
	}
	return path
}

// refuseShadowedRef refuses an entry naming a ref the managed store already
// defines. Asked before the entry is written, because the broker refuses every
// brokered command while one stands: the managed value is what callers get, and
// the linked file then holds a second value for that name which nothing reads
// and nothing redacts.
//
// Asked of the running broker, which is the only thing that can answer it. The
// managed values are encrypted and the keeper alone decrypts them, so the refs
// they define cannot be read out of the config this command is editing.
//
// Asked as the agent account, that being the one the broker's socket admits.
//
// A broker that does not answer refuses the add rather than letting it through
// unasked. The question is not optional: an entry claiming a name the store
// already answers refuses every brokered command on the host from the moment
// the broker next loads, and writing one while nothing could check is how that
// arrives at a moment nobody chose. `refs` answers on a host that has no
// secrets yet and on one whose store will not serve, so there is no first
// install this locks out; what it stops is an add made against a broker that is
// down. Asked on a dry run as well: the question writes nothing, and a dry run
// that skipped it would pass an add the real run refuses.
func (r *runner) refuseShadowedRef(edit *configEdit, ref string) error {
	cfg, configFile := edit.cfg, edit.file
	if cfg == nil {
		return fmt.Errorf("config not found: %s", configFile)
	}
	if cfg.Server.SocketPath == "" {
		return fmt.Errorf("%s names no [server] socket_path\n  run `sudo faramir init` first", configFile)
	}
	// The response rather than the exit status: refs exits 1 on a degraded store
	// with the list still in it, and that is an answer. An error in the response,
	// or none at all, is not.
	out, err := asaccount.Output(r.opts.AgentUser, "env",
		"FARAMIR_SOCKET="+cfg.Server.SocketPath, asaccount.SelfPath(), "refs", "--json")
	var answer struct {
		Refs  []string        `json:"refs"`
		Error json.RawMessage `json:"error"`
	}
	if jsonErr := json.Unmarshal([]byte(out), &answer); jsonErr != nil || len(answer.Error) > 0 &&
		string(answer.Error) != "null" {
		if err == nil {
			err = fmt.Errorf("an answer that is not a ref list: %s", strings.TrimSpace(out))
		}
		return fmt.Errorf("the broker did not answer whether it serves %s: %w\n"+
			"  run `systemctl start faramir-broker.socket`, then this again", ref, err)
	}
	for _, served := range answer.Refs {
		if served != ref {
			continue
		}
		return fmt.Errorf("the broker already serves %s from the managed store\n"+
			"  choose another name, or remove it with `sudo faramir vault edit` first", ref)
	}
	return nil
}

// linkNamed is the entry claiming a ref, and whether one does.
func linkNamed(existing []config.Link, ref string) (config.Link, bool) {
	for _, link := range existing {
		if link.Ref == ref {
			return link, true
		}
	}
	return config.Link{}, false
}

// redefinedRef is one ref asked to name two different files, types or keys. It
// names both sides: which credential a caller of that name receives is the
// whole of what differs between them, and neither side is visible from the ref.
func redefinedRef(configFile string, other, link config.Link) error {
	return fmt.Errorf("%s already defines %s as %s (%s%s), not %s (%s%s)\n"+
		"  run `faramir link rm %s` first, or choose another name",
		configFile, link.Ref, other.Path, other.Type, keySuffix(other.Key),
		link.Path, link.Type, keySuffix(link.Key), link.Ref)
}

// keySuffix is a link's selector for a message that has already named its type,
// and nothing at all for the two types that select nothing.
func keySuffix(key string) string {
	if key == "" {
		return ""
	}
	return " " + key
}

// reassertLink re-applies an entry the config already carries: the deny rules
// and the config are rendered again, so a rule an agent's settings dropped
// comes back. Nothing is written that was not there, so an untouched host
// reports no change and the caller skips the reload.
//
// The access the file needs is checked by the steps and not repaired by them.
// A tool that replaced its own file and took the group with it is reported
// here, with the command that puts it back.
func reassertLink(opts Options, edit *configEdit, existing []config.Link, link config.Link) (Report, error) {
	opts.links, opts.linksSet = existing, true
	run, err := entryRunner(opts, edit)
	if err != nil {
		return Report{}, err
	}
	report, err := run.apply(run.linkSteps())
	if err != nil {
		return report, err
	}
	if _, statErr := os.Stat(link.Path); statErr == nil {
		return report, run.probeLink(link)
	}
	// A file that is gone is the case the broker treats as an entry naming
	// nothing rather than as an error, the credential having left the machine.
	// Refusing here would fail a converge run over a home that is not mounted,
	// so it is said and the probe is skipped: there is nothing to read.
	report.Warnings = append(report.Warnings, fmt.Sprintf(
		"%s: %s does not exist; the ref serves nothing until it does", link.Ref, link.Path))
	return report, nil
}

// RemoveLink drops one entry and re-renders what named it. The file's own group
// and mode are left alone, faramir having not set them: the caller is told what
// the file is now and what would narrow it. Removing the entry is what takes
// the value out of the redactor.
//
// A ref this install does not carry is not an error, for the reason a second
// add is not: what is asked for is the state the host is already in. The
// returned entry is the zero value there, which is how the caller tells the two
// apart.
func RemoveLink(opts Options, ref string) (Report, config.Link, error) {
	edit, err := openConfigEdit(&opts)
	if err != nil {
		return Report{}, config.Link{}, err
	}
	existing := edit.links()
	kept := make([]config.Link, 0, len(existing))
	var removed config.Link
	for _, link := range existing {
		if link.Ref == ref {
			removed = link
			continue
		}
		kept = append(kept, link)
	}
	// kept is existing where nothing matched, so the steps below re-render what
	// is already there and report no change.
	opts.links, opts.linksSet = kept, true
	opts, cascaded, retained := withoutLinkDerivation(opts, edit.blocked(), removed)
	run, err := entryRunner(opts, edit)
	if err != nil {
		return Report{}, config.Link{}, err
	}
	report, err := run.apply(run.linkSteps())
	if err == nil {
		for _, entry := range cascaded {
			report.Warnings = append(report.Warnings, fmt.Sprintf(
				"%s (the spelling %s was added under) is no longer blocked either",
				config.Shown(entry.Path), config.Shown(removed.Ref)))
		}
		for _, entry := range retained {
			report.Warnings = append(report.Warnings, fmt.Sprintf(
				"%s is still blocked: another entry still names %s",
				config.Shown(entry.Path), config.Shown(entry.DerivedFrom)))
		}
		// The link was what refused the file to the agent. Said, unless a block
		// entry still covers it, because nothing else would: the file is where
		// it was and reads as it did.
		if removed.Ref != "" && !stillBlocked(opts.ConfigFile, removed.Path) {
			report.Warnings = append(report.Warnings, fmt.Sprintf(
				"%s is no longer refused to the agent\n"+
					"  run `sudo faramir block add --path %s` to refuse it again",
				config.Shown(removed.Path), config.Shown(removed.Path)))
		}
	}
	return report, removed, err
}

// stillBlocked is whether a block entry names path or a directory above it. A
// config that cannot be read answers false, so the caller warns rather than
// staying quiet.
func stillBlocked(configFile, path string) bool {
	entries, err := BlockedPaths(configFile)
	if err != nil {
		return false
	}
	for _, blocked := range blockedPathsOf(entries) {
		if path == blocked || strings.HasPrefix(path, strings.TrimSuffix(blocked, "/")+"/") {
			return true
		}
	}
	return false
}

// withoutLinkDerivation drops the blocked entries an add derived from this
// link, the counterpart of withLinkDerivation. An entry was written because the
// link reached the file under that name, so it goes when the link does, unless
// another entry still names the file: left behind otherwise, it would be a rule
// no entry explains, and a converge would report it as one nobody declared.
//
// A ref this install does not carry removes nothing, which is the zero Link
// this is given and the empty lists it answers with.
//
// existing is the blocked entries the install declares.
func withoutLinkDerivation(opts Options, existing []config.BlockedPath,
	removed config.Link) (Options, []config.BlockedPath, []config.BlockedPath) {
	if removed.Path == "" {
		return opts, nil, nil
	}
	kept, cascaded, retained := reclaimDerived(existing, opts.links, []string{removed.Path})
	if len(cascaded) == 0 && len(retained) == 0 {
		return opts, nil, nil
	}
	opts.blocked, opts.blockedSet = kept, true
	return opts, cascaded, retained
}

// Links is what the install declares, for `faramir link ls`.
func Links(configFile string) ([]config.Link, error) {
	return config.BaseLinks(config.FileOrDefault(configFile))
}

// probeLink asks whether the broker's own account can read the file and get a
// value out of it, by being that account: root can read anything and would
// answer yes to a file the broker cannot open.
func (r *runner) probeLink(link config.Link) error {
	args := []string{asaccount.SelfPath(), "read-link", "--path", link.Path, "--type", link.Type}
	if link.Key != "" {
		args = append(args, "--key", link.Key)
	}
	out, err := asaccount.Output(r.layout.BrokerUser, args...)
	if err == nil {
		return nil
	}
	// The child's own message, which names the file and never quotes it.
	detail := strings.TrimSpace(out)
	if detail == "" {
		detail = err.Error()
	}
	if dir := asaccount.BlockingDir(r.layout.BrokerUser, link.Path); dir != "" {
		return fmt.Errorf("%s cannot reach %s at %s: cannot enter %s\n"+
			"  sudo chgrp %s %s && sudo chmod g+x %s",
			r.layout.BrokerUser, link.Ref, link.Path, dir,
			asaccount.GroupNameOf(r.layout.BrokerUser), dir, dir)
	}
	return fmt.Errorf("%s cannot read %s (%s): %s",
		r.layout.BrokerUser, link.Ref, link.Path, detail)
}
