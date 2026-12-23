package main

// PR_SET_DUMPABLE=0 on the three daemons.
//
// The executor daemon runs as the uid every brokered command runs as, is in no
// run's cgroup, and receives each run's whole environment over its socket, so
// it is the one place every injected value can be read from at once.
// What stands between it and a brokered command is ptrace_scope, which is 1 on
// Debian and Ubuntu and 0 on RHEL, Fedora and Arch; on a host installed with
// --allow-sudo the executor unit carries no seccomp filter either, a filter
// forcing NoNewPrivileges= on and making sudo inert.
//
// The broker holds every decrypted value and the SSH agent, and the keeper
// reads the age key and every value it decrypts. Nothing runs as either uid
// but the daemon and, for the keeper, the sops it execs, so this is defence in
// depth there. An exec resets the flag, so sops runs as it did.
//
// Dumpable=0 refuses same-uid ptrace whatever ptrace_scope says, and reparents
// the files under /proc/self to root:root so the same uid cannot read the
// process's environ or memory. The cost is core dumps from any of them, which
// handle plaintext.
// Not a substitute for `faramir doctor` failing a host with ptrace_scope=0:
// that setting is about every other process.

import (
	"log"

	"golang.org/x/sys/unix"
)

func undumpable(who string) {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		// Reported rather than fatal: refusing to start would take the whole role
		// down over a hardening measure.
		log.Printf("%s not marked undumpable, so a process of its uid can read its memory: %v",
			who, err)
	}
}
