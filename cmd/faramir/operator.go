package main

// Which account is the operator, for every command that needs one.

import (
	"os"
	"os/user"

	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/hostunit"
	"github.com/andornaut/faramir/internal/protocol"
)

// operatorName resolves the account that works in the tree: --agent-user, then
// $FARAMIR_OPERATOR, then SUDO_USER so `sudo faramir init` needs no flag, then
// the caller. root is not an answer at any position: chowning a checkout to root
// would take it from its owner, so reaching root another way means passing
// --agent-user.
//
// $FARAMIR_OPERATOR outranks SUDO_USER because it is set only inside a brokered
// command, and there sudo's caller is the executor rather than a person: the
// broker writes it from the live config and the grant's env_file carries it
// through to root, which is what etc/sudo-env.tmpl exists to do. Ahead of
// SUDO_USER rather than behind it, unlike the config fallback in
// operatorFromConfig: a stale config should not outrank a person answering in
// the present tense, but a brokered run has no person in SUDO_USER to outrank.
//
// refused is the accounts that cannot be the answer whichever position they
// arrive in; notTheOperator builds this host's.
func operatorName(refused map[string]bool, flagValue string) string {
	candidates := []string{flagValue, os.Getenv(protocol.OperatorEnv), os.Getenv("SUDO_USER")}
	if current, err := user.Current(); err == nil {
		candidates = append(candidates, current.Username)
	}
	for _, candidate := range candidates {
		if candidate != "" && !refused[candidate] {
			return candidate
		}
	}
	return ""
}

// notTheOperator is the accounts that cannot be the operator on this host. root
// chowns a checkout away from its owner; faramir's own service accounts hold
// none of the operator's configuration, and one of them reaching the resolver
// means SUDO_USER was read from a brokered command whose $FARAMIR_OPERATOR was
// missing.
//
// The names this host actually uses, read off the installed units, rather than
// the compiled-in defaults. A default list is right about a default install and
// silently wrong about a renamed one, and there being wrong means recording a
// service account as the operator: the rules are then rendered against its home
// and every blocked path under the operator's own loses the spellings a shell
// expands to it.
//
// A parameter rather than read inside the resolver, so what a run refuses is
// visible at the call site and a test can name accounts this host does not have.
func notTheOperator(alsoRefused ...string) map[string]bool {
	accounts := hostunit.InstalledAccounts()
	refused := make(map[string]bool, len(accounts)+len(alsoRefused)+1)
	// Whatever the units say, and root at every install.
	refused["root"] = true
	for _, account := range append(accounts, alsoRefused...) {
		if account != "" {
			refused[account] = true
		}
	}
	return refused
}

// operatorFromConfig is operatorName with the install's own answer behind it.
//
// `init` records the account the agent runs as in [server] agent_user, so a
// host that has been provisioned has written down who it belongs to. Reached
// only where operatorName has nothing: root with no SUDO_USER, which is a
// container, `su -`, cron, or a configuration manager's become, and a brokered
// run whose SUDO_USER named one of faramir's own accounts. Without it those runs
// skipped every check that asks what the agent account can reach and told the
// operator to pass a flag naming what the config already said.
//
// Behind SUDO_USER rather than in front of it: a person running `sudo faramir
// doctor` is answering the same question in the present tense, and a config
// that has gone stale should not outrank them.
func operatorFromConfig(configFile string) string {
	// Once, and for both steps: the recorded answer is held to the same accounts
	// the resolved one is, or a config naming a service account would pass where
	// SUDO_USER naming it does not.
	refused := notTheOperator()
	if name := operatorName(refused, ""); name != "" {
		return name
	}
	cfg, err := config.Load(configFile)
	if err != nil {
		return ""
	}
	if refused[cfg.Server.AgentUser] {
		return ""
	}
	return cfg.Server.AgentUser
}

// recordedOperator is operatorFromConfig the other way round, for a command that
// rewrites the config without being `init`: what [server] agent_user records
// wins, and the environment does not get a say.
//
// `init` decides who the host belongs to; every other command that writes the
// config re-renders the whole of it, so one that resolved the operator afresh
// would rename the host's owner as a side effect of adding an entry. A brokered
// `sudo faramir block add` is where that lands: sudo sets SUDO_USER to the
// executor, the rewrite records that account as the operator, and every path
// rule is then rendered against its home. The rules keep the absolute spelling
// and lose the `~`, `$HOME` and `${HOME}` ones of every path under the
// operator's own home, which is silent, because dropping a spelling is not a
// step that failed.
//
// No flag reaches here, these commands having none: one that agreed with the
// record changed nothing and one that disagreed was refused, so the whole of
// what it could do was fail. `faramir init --agent-user` is the one place an
// operator is named.
//
// The fallback is for an install whose config records nothing, which is one
// `init` has not finished: there is no recorded answer to prefer, so this is the
// resolution every other command uses. A config that will not load records
// nothing either, and is not reported here: every caller writes that same file a
// moment later and fails with an error naming it, where this would name only the
// operator it could not read.
//
// A recorded service account is not an answer to keep. It is what this prevents
// being written, so a host that already carries one is repaired by the next run
// rather than held at it.
func recordedOperator(configFile string) string {
	refused := notTheOperator()
	if cfg, err := config.Load(configFile); err == nil {
		// Held to being an answer as well as loading: a config that records no
		// operator, or one this refuses, has nothing to prefer over the resolution
		// below. Checked for empty rather than left to the refusal set, which does
		// not carry "" and would take an unrecorded operator for a recorded one.
		if recorded := cfg.Server.AgentUser; recorded != "" && !refused[recorded] {
			return recorded
		}
	}
	return operatorName(refused, "")
}
