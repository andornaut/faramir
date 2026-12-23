package doctor

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/andornaut/faramir/internal/asaccount"
	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/escalation"
	"github.com/andornaut/faramir/internal/hostlayout"
	"github.com/andornaut/faramir/internal/hostsudo"
	"github.com/andornaut/faramir/internal/runcmd"
)

// diagnoseSudoGrant checks the one grant that widens what a brokered command
// can do. Two claims under two names: the credential is checked on every host,
// and the arrangement that authenticates an escalation exists only where one
// was asked for and reports n/a where it was not.
func diagnoseSudoGrant(report *Report, opts Options, cfg *config.Config) {
	diagnoseSudoCredential(report, opts)
	diagnoseSudoArrangement(report, opts, cfg)
}

// granted is whether this host was installed with --allow-sudo, which is
// whether the config carries a [sudo] section. Without one there is no
// arrangement for the checks below to read.
func granted(cfg *config.Config) bool {
	return cfg != nil && cfg.Sudo.ExecUser != ""
}

// noGrant reports the host that was never granted an escalation, and says
// whether it is one.
//
// Called before the checks that need root, because it needs none itself: it
// reads a config key, while the rest of the arrangement is read by being other
// accounts. Bundled with those, the commonest reason a brokered `sudo` fails --
// the host was never granted one -- was reachable only by an operator who
// already had root, and an unprivileged run reported the whole subject as
// unasked. `faramir doctor` is what a reader runs first, and the one write-free
// check the agent may run at all.
//
// Reporting lives here and the predicate in granted, so the root-gated path can
// ask the same question without answering it twice.
func noGrant(report *Report, cfg *config.Config) bool {
	if granted(cfg) {
		return false
	}
	report.addf("sudo grant", StatusNA, "no [sudo] section; brokered commands cannot "+
		"sudo. Enable with `sudo faramir init --allow-sudo`")
	return true
}

// sudoNoPasswd is passwordlessSudo, a variable so a test can answer for it
// without a sudoers file.
var sudoNoPasswd = passwordlessSudo

// diagnoseSudoCredential checks the two ways the executor could sudo with the
// broker out of the way: a NOPASSWD entry, which skips PAM entirely, and a
// password of its own. Neither may exist on any host, a grant or not.
//
// A claim that could not be put is a warning rather than a pass: silence would
// report an unread file as an absent credential.
func diagnoseSudoCredential(report *Report, opts Options) {
	nopasswd, known := sudoNoPasswd(opts.ExecUser)
	switch {
	case !known:
		report.unaskedf("sudo credential", 1, "`sudo -l` could not list %s's "+
			"entries; NOPASSWD not checked", opts.ExecUser)
		return
	case nopasswd != "":
		report.addf("sudo credential", StatusFailed, "%s can sudo without the "+
			"broker; remove this sudoers entry\n%s", opts.ExecUser, nopasswd)
		return
	}
	shadow, err := os.ReadFile(shadowFile)
	if err != nil {
		report.unaskedf("sudo credential", 1, "%s unreadable; run doctor as root\n%v",
			shadowFile, err)
		return
	}
	if shadowUsable(string(shadow), opts.ExecUser) {
		report.addf("sudo credential", StatusFailed, "%s has a usable password; "+
			"run `usermod -L %s`", opts.ExecUser, opts.ExecUser)
		return
	}
	report.addf("sudo credential", StatusOK, "%s has no NOPASSWD entry or password",
		opts.ExecUser)
}

// diagnoseSudoArrangement checks what authenticates an escalation and what it
// hands root: the PAM service the executor's sudo reads says what it should,
// nothing the executor can write decides it, the environment file the grant names
// is there and is not that account's to rewrite, and the fallback is not a free
// pass. All of it exists only on a host installed with --allow-sudo, so any other
// host reports n/a.
func diagnoseSudoArrangement(report *Report, opts Options, cfg *config.Config) {
	if noGrant(report, cfg) {
		return
	}

	body, pamFile, sudoRs, crossed, problem := sudoStack(cfg)
	if problem != "" {
		report.addf("sudo grant", StatusFailed, "%s", problem)
		return
	}
	if problem := hostsudo.StackProblem(string(body), cfg.Sudo.Helper); problem != "" {
		report.addf("sudo grant", StatusFailed, "%s: %s", pamFile, problem)
		return
	}
	// A block in the shared stack beside a service file of faramir's own: both
	// arrangements are on disk, this sudo reads the service one, and the block is
	// left over. A failure rather than the crossed case above, because the grant
	// beside it names settings written for the other sudo.
	if present, err := hostsudo.BlockPresent(); !sudoRs && !crossed && err == nil && present {
		report.addf("sudo grant", StatusFailed, "stale faramir block in %s; this "+
			"host's original sudo reads %s. "+reRunAllowSudo, strings.Join(hostlayout.SudoPamStacks(), " or "), pamFile)
		return
	}
	// The helper the stack execs, as root. It is named on a requisite line, so a
	// helper that is not there fails every escalation: nothing can be approved on
	// this host. Checked here as well as by the installed-files diagnosis, so that
	// this verdict is true on its own terms -- an operator reading the grant line
	// alone is told the grant works only where it does.
	if _, err := os.Stat(cfg.Sudo.Helper); err != nil {
		report.addf("sudo grant", StatusFailed, "%s execs %s, which is unreadable; "+
			"no escalation can be approved. "+reRunAllowSudo+"\n%v",
			pamFile, cfg.Sudo.Helper, err)
		return
	}
	// An account that can write the helper chooses what decides every escalation.
	accounts, skipped := opts.askable(opts.ExecUser, opts.AgentUser)
	for _, account := range accounts {
		if asaccount.CanWrite(account, cfg.Sudo.Helper) {
			report.addf("sudo grant", StatusFailed, "%s can write %s, which "+
				"decides every escalation", account, cfg.Sudo.Helper)
			return
		}
	}
	// The environment file a brokered command's sudo hands root. An account that
	// can write it chooses that environment, and a missing one means what a
	// command was given does not survive its sudo. Beside the helper, which is the
	// one path this diagnosis is given.
	//
	// Read by a pam_env line in faramir's own service, on every host: sudoers has
	// an env_file that does the same job and sudo-rs has no such setting, so the
	// one mechanism that works on both is the one this asks about.
	sudoEnv := hostlayout.Layout{LibexecDir: filepath.Dir(cfg.Sudo.Helper)}.SudoEnvFile()
	names := pamFile + " reads it with pam_env"
	if !strings.Contains(string(body), "pam_env.so") {
		report.addf("sudo grant", StatusFailed, "%s has no pam_env line for %s; "+
			reRunAllowSudo, pamFile, sudoEnv)
		return
	}
	if _, err := os.Stat(sudoEnv); err != nil {
		report.addf("sudo grant", StatusFailed, "%s, which is unreadable; "+
			reRunAllowSudo+"\n%v", names, err)
		return
	}
	for _, account := range accounts {
		if asaccount.CanWrite(account, sudoEnv) {
			report.addf("sudo grant", StatusFailed, "%s can write %s (%s)",
				account, sudoEnv, names)
			return
		}
	}
	// The fallback, for the case where the service file is ever removed: a
	// permissive `other` would authenticate anything reaching it.
	if other, err := os.ReadFile(filepath.Join(hostlayout.PamDir, "other")); err == nil {
		if hostsudo.PermissiveAuth(string(other)) {
			report.addf("sudo grant", StatusFailed, "%s/other authenticates without "+
				"asking; make it pam_deny", hostlayout.PamDir)
			return
		}
	}
	if skipped {
		report.unaskedf("sudo grant", 1, "%s asks the broker, %s cannot write %s; "+
			"agent account unknown, so not checked for it",
			pamFile, strings.Join(accounts, " or "), cfg.Sudo.Helper)
		return
	}
	if crossed {
		report.addf("sudo grant", StatusWarn, "escalation works, but %s was "+
			"written for sudo-rs and this host runs the original sudo; "+reRunAllowSudo,
			pamFile)
		return
	}
	report.addf("sudo grant", StatusOK, "%s may ask to sudo; %s asks the broker",
		opts.ExecUser, pamFile)
}

// sudoStack reads the stack that decides an escalation on this host, and says
// which sudo reads it and whether it was written for the other one.
func sudoStack(cfg *config.Config) (body []byte, pamFile string, sudoRs, crossed bool, problem string) {
	// Where the stack that decides an escalation actually is, which is the one
	// thing the two implementations do not share. On a host whose sudo is the
	// original it is a service file of faramir's own, named by the grant. Under
	// sudo-rs there is no way to name one, so the same stack is the block in the
	// shared files and there is no service file at all.
	//
	// The block is also the tell for which implementation the install was made
	// for: one that found sudo-rs always writes it and one that found the original
	// never does. So the checks below catch a host whose `sudo` alternatives group
	// was switched after an install, in either direction, without reading the
	// grant -- which is 0440 and root's, and so out of reach of a doctor run that
	// is not.
	//
	// The executor is taken from the config rather than from opts, which is
	// derived from the exec unit and may not have been resolved: an empty name
	// would make the branch's own account test match anything.
	sudoRs = hostsudo.RsProbe()
	// Whether the arrangement on disk was written for the other sudo. Set where
	// that is found and reported at the end, so the verdict is reached after the
	// stack it actually uses has been examined rather than instead of it.
	execUser := cfg.Sudo.ExecUser
	pamFile = filepath.Join(hostlayout.PamDir, cfg.Sudo.PamService)
	if sudoRs {
		if problem = hostsudo.BranchProblem(execUser, cfg.Sudo.Helper); problem != "" {
			return nil, pamFile, sudoRs, false, problem
		}
		// The block is the stack, so it is what the stack checks below are put to.
		// The first shared file that is actually there: a distribution that does not
		// split the login case out has no sudo-i, and one that names sudo-i only is
		// not a host to report a missing sudo about.
		body, pamFile, problem = readSudoStack(cfg)
		return body, pamFile, sudoRs, false, problem
	}
	body, err := os.ReadFile(pamFile)
	if err != nil {
		body, pamFile, crossed, problem = originalSudoOnRsStack(execUser, pamFile, err, cfg)
	}
	return body, pamFile, sudoRs, crossed, problem
}

// originalSudoOnRsStack answers the case where this host's sudo is the original
// and the service file the grant names is not there.
//
// A faramir block in the shared stack says the install was made under sudo-rs,
// whose arrangement writes no pam_service line at all. Without one the original
// sudo reaches its own default service, which is the file that block is in, so
// the grant is intact and what is crossed is which sudo the two halves were
// written for. Reporting it as a failure said every escalation fails on a host
// where each one succeeds, and this is the line an operator reads to decide
// whether escalation works.
//
// Returns the stack to examine, whether the arrangement is crossed, and a
// problem to fail on. A problem and a usable stack are exclusive.
func originalSudoOnRsStack(execUser, pamFile string, readErr error, cfg *config.Config) (
	body []byte, stack string, crossed bool, problem string) {
	present, blockErr := hostsudo.BlockPresent()
	if blockErr != nil || !present {
		return nil, pamFile, false, fmt.Sprintf("%s authenticates through %s, "+
			"which is unreadable, so sudo falls back to %s/other. "+reRunAllowSudo+"\n%v",
			execUser, pamFile, hostlayout.PamDir, readErr)
	}
	if branch := hostsudo.BranchProblem(execUser, cfg.Sudo.Helper); branch != "" {
		return nil, pamFile, false, branch
	}
	body, stack, problem = readSudoStack(cfg)
	if problem != "" {
		return nil, stack, false, problem
	}
	return body, stack, true, ""
}

// readSudoStack resolves which file carries sudo's stack, the way the broker
// resolves it, and reads faramir's block out of it. problem is "" where the
// block was read, else the failure with its remedy.
func readSudoStack(cfg *config.Config) (body []byte, stack, problem string) {
	stack, err := escalation.Stack(hostlayout.PamDir, cfg.Sudo.PamStack, cfg.Sudo.PamService)
	if err != nil {
		return nil, stack, fmt.Sprintf("%v; "+reRunAllowSudo, err)
	}
	body, err = hostsudo.Block(stack)
	if err != nil {
		return nil, stack, fmt.Sprintf("%s: %v; "+reRunAllowSudo, stack, err)
	}
	return body, stack, ""
}

// shadowFile is where the hashes are. A variable so a test can point at one it
// wrote.
// reRunAllowSudo is the fix for every arrangement fault: init rewrites the
// whole of it.
const reRunAllowSudo = "run `sudo faramir init --allow-sudo`"

var shadowFile = "/etc/shadow"

// shadowUsable reports whether an account has a password it could authenticate
// with. The second field is the hash: "!" locks it, "*" means none was ever
// set, and empty counts as none, pam_unix refusing an empty one unless the
// stack says nullok. The executor must have none: a password there is a second
// way in that nothing asks the broker about.
func shadowUsable(shadow, account string) bool {
	for line := range strings.Lines(shadow) {
		name, rest, found := strings.Cut(strings.TrimRight(line, "\n"), ":")
		if !found || name != account {
			continue
		}
		hash, _, _ := strings.Cut(rest, ":")
		return hash != "" && !strings.HasPrefix(hash, "!") && !strings.HasPrefix(hash, "*")
	}
	return false
}

// passwordlessSudo reports the executor's NOPASSWD entries, and whether the
// question could be put at all. `sudo -l -U` needs root and asks sudo's own
// parser, which is the only thing that reads sudoers the way sudo does: an
// entry can come from any file in sudoers.d, from a group, or from LDAP.
// NOPASSWD is what this looks for because it skips PAM, which is where the
// escalation is asked for.
func passwordlessSudo(account string) (string, bool) {
	if account == "" {
		return "", false
	}
	if _, err := exec.LookPath("sudo"); err != nil {
		// No sudo on the host at all: nothing to grant and nothing to check.
		return "", true
	}
	// The exit status is not read: sudo exits non-zero for an account with no
	// entries, which is the healthy default and prints the same output as an
	// account whose entries all authenticate. What is read is the listing
	// itself, which names the account whenever it ran.
	out, _ := runcmd.OutputWithin(30*time.Second, "sudo", "-l", "-U", account)
	return noPasswdEntry(out, account)
}

// noPasswdEntry reads a `sudo -l -U` listing for a grant that skips PAM. A
// listing that ran names the account whatever it grants; output that does not
// is sudo itself failing (a sudoers syntax error, an -l this sudo does not
// take), which must not read as no entry. `!authenticate` is the other
// spelling of the same grant, and never prints the string NOPASSWD.
func noPasswdEntry(out, account string) (string, bool) {
	if !strings.Contains(out, account) {
		return "", false
	}
	for line := range strings.Lines(out) {
		if strings.Contains(line, "NOPASSWD") || strings.Contains(line, "!authenticate") {
			return strings.TrimSpace(line), true
		}
	}
	return "", true
}
