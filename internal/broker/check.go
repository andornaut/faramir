package broker

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	osexec "os/exec"
	"os/user"
	"strconv"

	"golang.org/x/crypto/ssh"

	"github.com/andornaut/faramir/internal/brokercheck"
	"github.com/andornaut/faramir/internal/escalation"
	"github.com/andornaut/faramir/internal/fserr"
)

// checkOutput is the --check report: what init and doctor read back, and what
// the broker found at each setting it examined.
type checkOutput struct {
	brokercheck.CheckReport

	Config string         `json:"config"`
	SSH    map[string]any `json:"ssh"`
	Sudo   map[string]any `json:"sudo"`
}

// CheckOutput is the operator-facing --check report: the refs refused at load,
// which the agent-facing status op never names, and the state of everything
// else the broker needs. The exit code is read off the report, so that a cause
// cannot fail the check without being in it.
func (s *Server) CheckOutput() ([]byte, int) {
	sshInfo, sshProblems := s.describeSSH()
	sudoInfo, sudoProblems := s.describeEscalation()
	report := checkOutput{
		Secrets:  s.Store.DescribeForOperator(),
		Policy:   s.policyProblems(),
		Problems: append(append([]brokercheck.Problem{}, sshProblems...), sudoProblems...),
		Config:   s.Config.Path, SSH: sshInfo, Sudo: sudoInfo,
	}
	// A host whose audit log cannot be written runs no brokered command at all.
	if reason := s.Audit.Unwritable(); reason != "" {
		log.Printf("the audit log cannot be written, so every brokered command is refused: %s",
			reason)
		report.Problems = append(report.Problems,
			brokercheck.Problem{Setting: brokercheck.SettingAuditLog, Reason: reason})
	}
	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		// Non-zero: a report that cannot be rendered is a broker nobody can
		// check.
		return []byte("the --check report could not be rendered: " + err.Error() + "\n"), 1
	}

	// The refs refused and the links that did not load are not logged here:
	// loading already named each, and the report carries them.
	for _, problem := range report.Policy {
		log.Printf("socket policy: %s", problem)
	}
	// Reported and not counted. The daemon serves an empty value set, there
	// being no value for output to carry that the redactor lacks, so an operator
	// asking whether the host serves anything is told and a converge run is not
	// failed over a host that manages no credentials. What does fail is a
	// managed file that was found and did not load, below.
	// A store on an unmounted filesystem looks the same as one never written.
	if s.Store.Count() == 0 {
		log.Printf("the broker holds no managed values, so nothing is injected or redacted")
	}
	if absent := s.Store.UnresolvedPatterns(); len(absent) > 0 {
		log.Printf("%d configured entry(ies) named no file: %v", len(absent), absent)
	}
	// A ref two managed files define differently. One of the values is in no
	// redactor, so the broker refuses run and redact.
	if shadowed := s.Store.ShadowedRefs(); len(shadowed) > 0 {
		log.Printf("%d ref(s) defined differently in more than one managed file, so run "+
			"and redact are refused: %v", len(shadowed), shadowed)
	}
	// Every value the broker failed to load is one it cannot redact.
	if fatal := s.Store.LoadErrors(); len(fatal) > 0 {
		log.Printf("%d secret load failure(s), and those values are not redacted: %v",
			len(fatal), fatal)
	}
	if len(sshProblems) > 0 {
		log.Printf("SSH key unusable: %v\n  place the key, or unset [ssh] key", sshProblems)
	}
	// Same weighting as the SSH key: an escalation that cannot be asked for
	// breaks only the commands that sudo, and those fail at the point of use with
	// sudo's own error.
	if len(sudoProblems) > 0 {
		log.Printf("sudo escalation unavailable: %v\n"+
			"  re-run `sudo faramir init --allow-sudo`, or without it to remove the grant",
			sudoProblems)
	}
	if report.Failing() {
		return body, 1
	}
	return body, 0
}

// describeEscalation reports whether this host could answer an escalation, and
// why not when it could not. Files rather than a live probe: putting the
// question would mean waiting on a human, and `--check` runs from `init`.
func (s *Server) describeEscalation() (map[string]any, []brokercheck.Problem) {
	info := map[string]any{"enabled": s.Escalation.Enabled()}
	if !s.Escalation.Enabled() {
		// The install that granted no sudoers entry, which is the default one.
		return info, nil
	}
	cfg := s.Config.Sudo
	info["exec_user"] = cfg.ExecUser
	info["pam_service"] = cfg.PamService
	info["helper"] = cfg.Helper
	info["notify_command"] = cfg.NotifyCommand

	var problems []brokercheck.Problem
	unusable := func(setting string, err error) {
		problems = append(problems, brokercheck.Problem{Setting: setting, Reason: err.Error()})
	}
	// The helper is what sudo's PAM service execs, as root. Absent, every
	// escalation fails closed.
	if _, err := os.Stat(cfg.Helper); err != nil {
		unusable(brokercheck.SettingSudoHelper, fserr.At(cfg.Helper, err))
	}
	// The stack that execs it, wherever it is on this host: a service file of
	// faramir's own where sudo can be sent to one by name, and a block in the
	// stacks every account reads where it cannot. Absent either way, PAM falls
	// back to /etc/pam.d/other, which asks for a password nothing supplies on a
	// normal host and authenticates anything on one whose `other` is permissive;
	// doctor checks that too.
	if stack, err := escalation.Stack(escalation.PamDir, cfg.PamStack, cfg.PamService); err != nil {
		unusable(brokercheck.SettingPamService, fmt.Errorf("no PAM stack for %s: %w", cfg.ExecUser, err))
	} else {
		info["pam_stack"] = stack
	}
	// The notifier is optional, `faramir sudo watch` being where a
	// question is seen, but one configured and absent announces nothing,
	// silently.
	if len(cfg.NotifyCommand) > 0 {
		if _, err := osexec.LookPath(cfg.NotifyCommand[0]); err != nil {
			unusable(brokercheck.SettingNotifier, fserr.At(cfg.NotifyCommand[0], err))
		}
	}
	return info, problems
}

// policyProblems names the settings that widen what a socket admits. The
// keeper's socket is the age key by another route, and the executor's runs a
// command with no policy, redaction or audit record; each has exactly one
// legitimate client, this process. Identity by uid rather than name, the
// accounts being renamable at install time.
func (s *Server) policyProblems() []string {
	problems := []string{}
	// The socket itself, not a config key describing it: under systemd the
	// .socket unit's SocketMode= is what the mode ends up as. Unbound means
	// unchecked rather than passing.
	path := s.Config.Server.SocketPath
	if info, err := os.Stat(path); err != nil {
		log.Printf("socket mode not checked: %v", fserr.At(path, err))
	} else if mode := info.Mode().Perm(); mode&0o007 != 0 {
		problems = append(problems, fmt.Sprintf(
			"%s is %04o: every account on this host can reach the broker", path, mode))
	}
	if os.Geteuid() == 0 {
		log.Printf("[keeper] and [executor] allowed_user not checked as root\n" +
			"  run --check as the broker's own account")
		return problems
	}
	for _, socket := range []struct {
		section string
		account string
		cost    string
	}{
		{"keeper", s.Config.Keeper.AllowedUser,
			"that account can read every decrypted value"},
		{"executor", s.Config.Executor.AllowedUser,
			"that account can run commands unredacted and unlogged"},
	} {
		// Unset is not checked: it fails loudly on its own, and what is looked for
		// here is a name admitting the wrong account.
		if socket.account != "" && !isSelf(socket.account) {
			problems = append(problems, fmt.Sprintf(
				"[%s] allowed_user names %s, which is not the broker: %s",
				socket.section, socket.account, socket.cost))
		}
	}
	return problems
}

// isSelf reports whether name resolves to the uid this process runs as.
func isSelf(name string) bool {
	entry, err := user.Lookup(name)
	if err != nil {
		return false
	}
	uid, err := strconv.Atoi(entry.Uid)
	return err == nil && uid == os.Geteuid()
}

// unusableReason names why ssh-add will refuse this key, or "" if it will take
// it: a passphrase-protected key, or [ssh] key pointing at the .pub. Either
// leaves the broker up with an agent holding nothing. The parse is what ssh-add
// would do, and its error carries no key material.
func unusableReason(data []byte) string {
	_, err := ssh.ParseRawPrivateKey(data)
	if err == nil {
		return ""
	}
	if _, ok := errors.AsType[*ssh.PassphraseMissingError](err); ok {
		return "passphrase-protected: remove the passphrase with `ssh-keygen -p`"
	}
	if _, _, _, _, pubErr := ssh.ParseAuthorizedKey(data); pubErr == nil {
		return "a public key: point [ssh] key at the private key"
	}
	return "not a usable private key"
}

// describeSSH reports whether the broker can read and use the configured key,
// and why not when it cannot. A file check rather than a loaded-key count:
// --check runs before Ssh.Start, and starting a second agent would replace a
// running broker's socket.
func (s *Server) describeSSH() (map[string]any, []brokercheck.Problem) {
	info := map[string]any{"agent_socket": s.Config.Ssh.AgentSocket}
	path := s.Config.Ssh.Key
	// Absent is deliberate: the key then lives where the executor can read it.
	if path == "" {
		return info, nil
	}

	key := map[string]any{"path": path}
	info["key"] = key
	data, err := os.ReadFile(path)
	if err != nil {
		key["readable"] = false
		return info, []brokercheck.Problem{{
			Setting: brokercheck.SettingSSHKey, Reason: fserr.At(path, err).Error()}}
	}
	key["readable"] = true
	if reason := unusableReason(data); reason != "" {
		key["usable"] = false
		key["reason"] = reason
		return info, []brokercheck.Problem{{
			Setting: brokercheck.SettingSSHKey, Reason: path + ": " + reason}}
	}
	key["usable"] = true
	return info, nil
}
