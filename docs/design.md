# Design decisions and their costs

The [Prevented](../README.md#prevented) and [Not prevented](../README.md#not-prevented) tables in the README describe what faramir protects. Its security boundary excludes access the agent already has through the operator's account.

## The decisions

| Decision                      | Choice                                                                         | Rationale                                                                                                                                                                                                                                                                                                    |
| ----------------------------- | ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Isolation                     | Separate uids and systemd hardening, without containers.                       | Containers simplify network isolation, which faramir does not need. A sandbox limits what a child can see, but the child still needs a uid that holds no secrets.                                                                                                                                            |
| How the roles are separated   | Three units run the same binary with different `User=` settings.               | The kernel checks file ownership and mode (`0400 faramir-keeper`) and socket group membership. Separate executables would add no check.                                                                                                                                                                      |
| Filesystem isolation          | None beyond file modes and `ProtectSystem=strict`, which `--allow-sudo` drops. | File modes already keep the executor out of homes it may not read. The agent can directly read any home the executor can. Faramir blocks its own directories by rule because an approved escalation runs as root and can ignore file modes.                                                                  |
| Where commands run            | Directly in the agent's working tree.                                          | A promotion gate would provide an immutable snapshot and a commit SHA. Both protect against deliberate misuse by the agent, which is out of scope.                                                                                                                                                           |
| Who executes                  | The executor runs `faramir run` commands under its own uid.                    | If the client ran the command, the agent would own a process containing the injected plaintext. The ordinary shell wrapper only redacts output.                                                                                                                                                              |
| Who holds the key             | A separate uid that runs only sops.                                            | If the broker could load the key, any brokered command could read it.                                                                                                                                                                                                                                        |
| Who forks the child           | A third uid receives the PTY slave via `SCM_RIGHTS`.                           | The child inherits the access of the uid that forks it.                                                                                                                                                                                                                                                      |
| Command allowlist             | None.                                                                          | A usable policy must permit `bash`. From `bash`, a caller can invoke any interpreter in one step.                                                                                                                                                                                                            |
| How a program gets values     | The program reads values requested through `env_refs` from its environment.    | Otherwise the program would need the master key.                                                                                                                                                                                                                                                             |
| Secrets at rest               | sops plus age.                                                                 | Encrypted YAML supports per-key diffs without a network round trip.                                                                                                                                                                                                                                          |
| Credentials another tool owns | Faramir links to the file by path.                                             | The [broker reads one value](#linked-secrets-are-read-by-the-broker) from the tool's own file, so the operator has only one copy to rotate.                                                                                                                                                                  |
| Redaction                     | A custom redactor checks all managed values.                                   | Standard injectors mask only the values they inject. A managed host can print a credential the broker never injected.                                                                                                                                                                                        |
| Agent interface               | A Unix socket, reached through the CLI.                                        | The account-wide CLI works in every directory without registration. A model could discover a registered tool more easily, but that would require separate configuration for each agent, a second way to contact the broker and a tool slot in every session. Both approaches need account-wide instructions. |
| Enforcement                   | A hook and filesystem permissions.                                             | Instructions help the agent use faramir but cannot enforce access controls.                                                                                                                                                                                                                                  |

## One mode

The agent runs as the operator because it needs the operator's checkouts, `gh` credential and commit identity to maintain their repositories. A separate uid would need access to the same files. For unattended runs, limit the `gh` token to the repositories the agent maintains and enable branch protection.

Faramir puts boundaries around the secrets, not around the agent:

- The operator cannot access the keeper's age key.
- The operator can access the broker's values, SSH keys and audit log only through the broker.
- Outside the enrolled tree, `faramir-exec` can read only what the file modes in the operator's home allow.

## The secrets live in a directory, not a tree

By default, faramir stores secrets in `/etc/faramir/secrets` with mode and ownership `2750 root:<secrets-group>`. It never uses a checkout for the store because cloning or switching branches could move it. Only the keeper belongs to the secrets group and opens managed files. To edit a value, use `sudo faramir vault edit`.

The broker socket admits a different group so callers can request a value by name without gaining read access to its file. The broker already holds every decrypted value, so it stays outside the secrets group. It asks the keeper about file changes through `get_state`, which works without the key or sops.

`.sops.yaml` goes in the config directory, one level above the secrets directory. Since sops searches upward from the working directory, it finds the file from either directory.

The config directory also holds the secrets and the age key. `init --config-dir` selects that directory and uses `config.toml`. Without the flag, `init` preserves [the installed config file](operating.md#finding-the-install), including its filename. Changing directories requires `--repoint-config`, which moves no files. The operator must preserve and retire the old directory separately. File permissions alone are insufficient: the directory must also be visible to the units.

| Placement          | Result                                                                                                                                                                                                             |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `/etc/faramir`     | The default directory is available at boot. All three uids can read it, and none owns it.                                                                                                                          |
| `/tmp`, `/var/tmp` | Installation fails because `PrivateTmp=true` gives each unit a private directory where the daemon cannot see the installed files.                                                                                  |
| inside a home      | `init` sets the keeper's `ProtectHome=` to `tmpfs` and bind-mounts the config directory there. It refuses an _unmounted encrypted_ home because mounting it would hide any files written to the backing directory. |

An encrypted home mounts only when its owner logs in, so secrets stored there are unavailable at boot or under cron before login. The broker cannot tell whether a missing file was never written or its filesystem is unmounted. Only the latter is dangerous, but in both cases the broker continues serving and reports a warning through `status` and `doctor`. See [the install and startup checks](configuration.md#the-install-gate-and-the-same-gate-at-startup) for the rule and its exceptions.

## Linked secrets are read by the broker

You can link to a tool's own credential file with a `[[secret.link]]` entry. For a token in `~/.npmrc` or a `gh` OAuth token, this avoids re-encrypting a copy in the store every time the token changes. See [configuration.md](configuration.md#linked-secrets) for the syntax.

**The broker reads linked files.** It already holds every plaintext value and reads key material from disk for `[ssh] key`. It runs without `ProtectHome=` because it must stat each request's working directory. File modes limit what it can read.

The keeper needs the tightest restrictions because its age key can decrypt every managed file, including past versions. Its unit hides home directories and allows at most one `BindReadOnlyPaths`. Linked files need no key. Giving the keeper access would broaden its permissions and require regenerating the unit whenever a link changed.

**You set ownership and permissions. Faramir checks them.** The file must belong to the broker's group and grant read access only to that group and, optionally, the owner. Modes or access ACLs must let the broker traverse every directory from the filesystem root to the file. Faramir never changes paths it does not own. `link add`, `init` and `doctor` report problems and suggest commands for whoever manages the host's permissions.

The file itself needs group permissions for these reasons:

| Rejected                      | Why                                                                                                                                                                                                                                                                        |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| An ACL                        | Stacked filesystems can lack ACL support. In an eCryptfs home, `setfacl` succeeds and the entry appears in cached results, but you cannot remove it and it has no effect on read access.                                                                                   |
| A default ACL, for durability | When a tool replaces the original by renaming a temporary file over it, the new file loses the original group and ACL. Creation mode `0600` masks any inherited ACL entry. An in-place rewrite preserves both the group and the ACL, so a default ACL offers no advantage. |
| The client group on the file  | The executor belongs to this group, so every brokered command could read the file directly without requesting the ref.                                                                                                                                                     |
| Automatic group changes       | If faramir changed the group on another tool's file, the host's permission policy would no longer reflect the change. A later reversal could go unnoticed until an unrelated operation failed.                                                                             |

`faramir doctor` checks that the broker can still read each file and the executor cannot. It tests access as each account, so the result reflects the filesystem's actual behaviour. `init` and `link add` inspect ownership and mode to recommend the exact `chgrp` and `chmod` commands to run.

**Link only values the agent can already access.** The agent runs as the operator, so it can read `~/.npmrc` with a single `Read` call. Linking protects against both direct reads and disclosure in output by adding the path to the deny rules and the value to the redactor.

Linking a file the agent _cannot_ read gives it new access without preventing any existing disclosure. Any brokered command can request any managed value through `env_refs`. Keep files such as a root-owned LUKS keyfile outside the store. Use a [blocked path](configuration.md#blocked-paths) to restrict access through both the agent's tools and the broker without making the value available.

**Each link defines one ref with an explicit selector.** Faramir does not flatten the whole file. Most configuration values are not secrets, and the redactor searches output for every value it loads. For example, `https://registry.npmjs.org/` exceeds `min_length` and would turn into a token in unrelated output. `min_length` limits which values are safe to search for. It cannot tell which ones are secret.

**Refs share a flat namespace.** You can move a credential between the store and a link without changing its ref in every `faramir.env` and playbook. A source prefix such as `faramir://sops/...` would make that impossible.

- If a link and a managed file define the same ref, the broker [refuses to run commands or redact output](configuration.md#when-a-link-breaks).
- If two managed files define the same ref with different values, the broker also refuses both, because only one of the values would be redacted. `faramir broker --check` and `sudo faramir doctor` report the conflict. The [`shadowed_refs` field](protocol.md#the-keeper-socket) identifies the files. Identical values do not trigger a conflict.

**If a linked file exists but is unreadable, only its ref is disabled.** The value remains on disk but the redactor lacks it. The broker knows which ref to refuse and can keep serving the rest. A managed file that fails to decrypt also leaves values missing from the redactor. In that case the broker must stop serving because it cannot identify the affected refs until the file decrypts.

**Every `init` run reapplies links** using the same procedure as `faramir link add`.

Both `link add` and `init` write linked paths into the rule files in the operator's home for agents that enforce their own rules. The plugin, extension and hook keep no separate copies. They call `faramir guard`, which reads the generated rules on each call, so new links take effect without changes to the files those agents load.

## Three layers

1. **Keep plaintext out of the agent's reach.** The store holds sops ciphertext. The age key has mode `0400` and belongs to a uid that runs only sops.
2. **Refuse commands that name a declared path.** [deny-patterns.txt](../agent/hooks/deny-patterns.txt) covers the age key, the SSH private key, paths declared with `faramir block`, the managed store and faramir's own files. The guard matches declared paths regardless of what the command would do. Each subject is an absolute path, so there is no list of verbs to maintain. For faramir's binary, units and plugin files, rules still check the verb so agents can read and run the files but cannot replace them.

   The second half of the file and the agents' deny rules come from one catalogue. A single declaration covers all three ways to read a file: a file tool, a shell command such as `cat` and a brokered command. For paths under a home directory, the rules cover every spelling a shell expands, including `~/` and `$HOME/`. They also match the relative portion alone if it is a path rather than a single word. A rule has no working directory and cannot track a `cd`.

   The guard and broker use the same subjects but generate their own rules and messages. The guard combines subjects into one pattern per kind of entry because the pattern file cannot store messages. Each pattern identifies its kind so the refusal can suggest a ref for a declared path or tell the operator how to remove a declared command. The broker keeps one rule per entry so it can name the entry and the command to remove it. Both check kinds in the same order and use the first match. A command that matches both an operator command and a path rule therefore gets the same response either way.

   A refusal gives the agent an alternative so it has less reason to bypass the rule. Decrypting data or dumping the environment alone does not trigger a refusal. Operators can block specific commands with `block add --command`. In an enrolled tree, the guard rewrites the command before it runs, so the output of `printenv` shows a token in place of each managed value.

   **The broker enforces `[[secret.block]]` and `[[secret.link]]` independently.** Brokered commands run under another uid, outside the scope of the agent's shell hooks. They may need to use a credential file, so by default the broker blocks commands that would print or copy its contents but allows changes and moves. A `--strict` entry has its own rule kind: the broker refuses every command that names the path, just as the guard does.

   The broker always refuses commands naming faramir's own directories or the SSH key it lends, wherever `--ssh-key` placed it. An approved escalation can run as root and ignore file modes. Commands that manage the installation, including `faramir vault edit` and `systemctl stop faramir-broker`, are reserved for the operator, so both the guard and the broker refuse them. A brokered command runs as the executor, which is not the operator's account. See [the brokered route](configuration.md#the-brokered-route).

3. **Redact what still gets through.** The `redact` op returns text with every known value replaced by its token. The caller never receives the value set.

## How the rewrite works

A pre-execution check cannot rewrite a tool's result, but it can rewrite its input:

```bash
source /usr/local/libexec/faramir/wrap.sh '<command>'
```

[wrap.sh](../agent/hooks/wrap.sh) creates two `0600` files on tmpfs, one for the captured output and one for the redacted result. It redirects both output streams to the first file, passes the contents through `faramir redact` and removes both files. It returns the command's exit status unless the command succeeded but redaction failed, in which case it returns 1.

**The agent's shell persists between tool calls.** The wrapper must preserve changes made by `cd` or `export` and wait for redaction to finish:

| Wrapper                               | State                                           | Output                               |
| ------------------------------------- | ----------------------------------------------- | ------------------------------------ |
| `faramir redact -- bash -lc '<cmd>'`  | Lost because the command runs in a grandchild   | complete                             |
| `{ <cmd>; } 2>&1 \| faramir redact`   | Lost because pipeline elements run in subshells | complete                             |
| `{ <cmd>; } > >(faramir redact) 2>&1` | kept                                            | May return before redaction finishes |
| inline `{ <cmd>; } >"$f" 2>&1`        | kept                                            | complete                             |
| `source wrap.sh '<cmd>'`              | kept                                            | complete                             |

Without `XDG_RUNTIME_DIR`, the buffered wrapper has nowhere private to capture output. It writes a diagnostic to stderr and returns a non-zero status without running the command. Once the command runs, the [redaction failure rule](design/output-handling/redaction-failures.md#rule-withhold-unredacted-output) governs what reaches the caller.

The guard skips the rewrite in these cases:

| Case                                                                     | Why                                                                                                                                                                                                                                              |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| A previously wrapped command                                             | The whole command must be a single wrapper invocation starting with `source` or `.` followed by a space. The guard wraps a chain such as `source wrap.sh 'x' && cat log` again because the second command would otherwise run without redaction. |
| A read of a running command's output, such as Claude Code's `BashOutput` | The tool starts no new command. The wrapper already redacts output as it enters the buffer.                                                                                                                                                      |
| An empty command                                                         | There is no output to redact.                                                                                                                                                                                                                    |
| A denied command                                                         | The guard refuses to run it.                                                                                                                                                                                                                     |

For **background commands**, the guard uses `source wrap.sh --stream '<cmd>'`. Streaming lets you see redacted output from a development server while it runs, and gives `BashOutput` redacted text. The wrapper runs `{ eval "$cmd"; } 2>&1 | faramir redact` and returns the command's exit status from `PIPESTATUS`, or 1 if only redaction failed. The guard moves a trailing `&` outside the wrapper. If the tool uses its own background flag, the host starts the background job and the guard adds no `&`.

Antigravity's `run_command` uses `--stream-state` to stream redacted output while evaluating the command in the caller's shell. Antigravity polls long commands and keeps the shell between calls. Buffering would hide output until exit, while `--stream` would lose changes from an `export` in its subshell.

The wrapper uses `exec` to set up process substitution so the shell can read the redactor's pid and exit status and report redaction failures. It temporarily ignores SIGPIPE and restores the caller's signal disposition afterwards. Otherwise a builtin writing to a redactor that had exited would terminate the persistent shell.

The guard also wraps incomplete commands. It treats commands ending in `\`, `&&`, `||` or `;` like any others. The wrapper's `eval` parses the command separately, so any syntax error occurs as it would without wrapping and leaves the wrapper's own syntax intact.

The guard checks the prefix of a single command. Three cases still need wrapping:

- **A command that mentions the script.** The path appears in this project's documentation and in the wrapper itself. Matching it anywhere would skip the rewrite for `echo /usr/local/libexec/faramir/wrap.sh; cat secrets`.
- **A chain starting with a wrapper invocation.** The prefix matches, but everything after the `&&` would run without redaction.
- **A command that pipes output to the redactor.** The pipe carries only stdout. The upstream command's stderr and any output from commands after `;`, `&&` or `||` could reach the transcript unredacted. Wrapping captures both streams. A second redaction pass leaves existing tokens unchanged because they are not secret values.

See [coding-agents.md](coding-agents.md) for how each agent receives the rules and handles rewrites, and what changes when you enrol it.

## What this gives up

| Cost                                                                          | Detail                                                                                                                                                                                                                                                                                                                            |
| ----------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| No kernel boundary around the agent process                                   | The agent needs the operator's access to do the same work. Hooks and the deny list limit what it does with that access.                                                                                                                                                                                                           |
| The default deny list does not prevent general destructive commands           | The rules cover credential disclosure and changes to faramir itself. Enrolment removes any Bash approval prompt for `rm -rf` without replacing it. Bash can write and delete files without triggering prompts for `Write` or `Edit`.                                                                                              |
| The buffered wrapper can lose captured output if interrupted before redaction | Redaction starts after `eval` returns. If the wrapper exits earlier, it withholds the captured output. With streaming, you keep any chunks already redacted and displayed.                                                                                                                                                        |
| The buffered wrapper needs a private `XDG_RUNTIME_DIR`                        | The capture file holds plaintext, so no other account may enter its directory. `/dev/shm` has mode 1777, which lets another account create the filename first. Without `XDG_RUNTIME_DIR`, as under `sudo` or `cron`, the wrapper refuses every buffered Bash command.                                                             |
| The wrapper temporarily replaces the caller's `EXIT` trap                     | If a command calls `exit` during `eval`, Bash runs the wrapper's `EXIT` trap to clean up before the shell exits. On normal return the wrapper restores the caller's saved trap. Two cases can leave a `0600` capture file accessible only to the operator: `SIGKILL` runs no trap, and a command can install its own `EXIT` trap. |

See [coding-agents.md](coding-agents.md#claude-code) for additional costs by agent and by Claude Code permission mode.

Faramir rewrites commands because a deny list covers only known cases. The command that leaks a credential is usually one nobody anticipated.

**The `redact` operation is an oracle.** A caller can test a guess by checking whether the result contains a token. Guesses shorter than `[secret] min_length` reveal nothing. Faramir records every call but imposes no rate limit. Deliberate guessing falls outside the scope of accidental disclosure, and the same caller can already request any managed value by name. `refs` and `run` use the same socket and `allowed_group` check. Add a rate limit if a caller ever gains access to `redact` without access to `run`.

## Allowing sudo on the controller

See [escalation.md](escalation.md) for installation and operating instructions.

**Escalation defaults to refusal.** At the interactive prompt, only `y` or `Y` approves. A blank answer repeats the prompt. The request fails if the deadline passes or the answer channel is unavailable.

The broker builds the question from the argument list (argv) of the command it started. It refuses requests it cannot match to a running command. The helper ignores the prompt string from `sudo` because the child requesting approval controls that string.

**The prompt must be safe to display in a terminal.** The broker redacts the caller's argv, but some control sequences can still reach the terminal. Three cases matter:

- A bare `\r` moves the cursor back so the rest of the line can overwrite earlier text.
- `ESC` followed by a byte outside `@-Z` and `\-_` can survive redaction. For example, `ESC c` resets the terminal and clears scrollback in many emulators.
- C1 controls (`U+0080` to `U+009F`) survive redaction. Some terminals treat `U+009B` as `ESC [`.

The broker quotes caller-supplied fields containing non-printable text and leaves ordinary arguments unquoted. It limits the displayed command length but keeps the full command in the audit record. [internal/termsafe](../internal/termsafe/termsafe.go) also protects `faramir logs`. There, the operator needs the full recorded output, so faramir escapes it without quoting or truncating it.

Five simpler approaches would weaken these protections or prevent approval:

| Rejected               | Why                                                                                                                                                                                                                                                                                                          |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| A time window          | An agent could start a different brokered command while a previous approval was still valid. `timestamp_timeout=0` disables sudo's credential cache.                                                                                                                                                         |
| The caller's terminal  | The agent owns that process tree and could read a password typed there.                                                                                                                                                                                                                                      |
| `systemd-ask-password` | The broker's uid cannot create a file in `/run/systemd/ask-password` (`0755 root:root`), so every request would fail. The benefit of this channel is a reply socket writable only by root. `SO_PEERCRED` lets the broker enforce that restriction directly.                                                  |
| A managed secret       | The executor and the agent can request the same injected values. Storing a sudo password would give root access to any brokered command that requested it.                                                                                                                                                   |
| A password at all      | A password is a bearer credential. Wherever it is stored, an approved command could leave a copy for a later, unapproved command to use with `sudo -S`. Commands share a uid, `PrivateTmp` and a working tree. A decision tied to one run satisfies `sudo` without giving another run a reusable credential. |

**PAM must enforce the broker's decision.** Two settings are essential:

- The helper must use `requisite`, never `sufficient`. With `sufficient`, PAM would continue after a refusal and `pam_permit` would grant every escalation even without approval.
- `seteuid` keeps the helper beyond the executor's control. Otherwise `pam_exec` runs it with the real uid, which under setuid `sudo` is the executor's. The broker accepts `escalate` only from root, so every brokered escalation would fail.

`faramir doctor` fails if either setting is wrong. An unreachable broker, an unowned request, a refusal or a timeout makes the helper exit with a non-zero status. Authentication succeeds only if the `requisite` step succeeds and PAM reaches `pam_permit`.

Only the executor uses faramir's PAM stack. Every other account keeps its usual `sudo` authentication. How the host selects the stack depends on [which sudo it runs](escalation.md#the-two-sudos):

- The original sudo uses `pam_service=` and `pam_login_service=` in the sudoers entry. No shared PAM files change, so a mistake in the service affects only the executor.
- sudo-rs requires a delimited block in shared distribution files including `/etc/pam.d/sudo`. The block checks the account and skips faramir's modules for everyone else. A mistake here could affect other accounts, so `doctor` verifies the installed block.

If the separate service file is removed, PAM falls back to `/etc/pam.d/other`. `doctor` fails if that fallback authenticates unconditionally.

### What the escalation does not reach

**Another command cannot reuse a `sudo` approval.** Every brokered command runs as `faramir-exec`. Processes with the same uid can read or share environment values, so the command holds no transferable proof of approval. Instead, the executor identifies a run by the process it forked. The kernel supplies the process ancestry that connects `sudo` to that run, so the caller cannot choose which run to claim.

A process with the same uid could still act as part of an approved run if it could use `ptrace` to control a process in that run's tree. The protections below include `ptrace_scope` and `PR_SET_DUMPABLE=0`.

**The broker allows escalation only when one brokered command is running.** A single lock protects both checks: registering another run prevents escalation, and an active escalation prevents new registrations. Other commands fail with `escalation_in_progress`. This refusal is final. Treating it like a retryable `busy` response would cause callers to poll throughout the protected interval.

The broker refuses new commands even while a question is pending. Otherwise a caller could keep starting commands and prevent the host from ever becoming quiet enough for approval. One unanswered question can therefore delay unrelated work for up to `[sudo] timeout_sec`.

Four rules enforce these limits:

- **A pid identifies a run only while the process lives.** The executor matches the pids in the helper's ancestry against the process it forked. The kernel can reuse a pid after reaping a process, so the executor obtains a pidfd before exec to identify the original process ([owner](protocol.md#the-executor-socket)). A reused pid fails the check. Without kernel support for `CLONE_PIDFD`, the run has no owner and nothing in it can use sudo.
- **Only one question can be pending.** If another run is registered, the broker refuses `sudo` immediately. It never queues questions. Requests from the _same_ run share one question, so one approval can cover twenty playbook tasks that use privilege escalation.
- **The executor checks the kernel's process table.** The broker's records can be out of date after an incomplete drain, a run the broker aborted or a broker restart while the executor was still terminating a run. Before granting an escalation, the broker asks the executor whether the host is [quiescent](protocol.md#the-executor-socket). Any failure prevents approval.
- **Every run requires its own cgroup.** The executor starts the command in a cgroup using clone3's `CLONE_INTO_CGROUP` and the unit's `Delegate=` setting. When the run ends, the executor kills and drains the cgroup, including children that left the process group with `setsid`. The executor cannot fall back to process groups because a child can leave one with `setsid`. Every host refuses unconfined runs, with or without a sudo grant. This requires cgroup v2 and `cgroup.kill` on kernel 5.14 or newer.

**The executor daemon needs separate protection.** It shares the commands' uid but runs outside their cgroups. It receives every run's entire environment over its socket, making it the one process under that uid from which a command could read every run's injected values. All three daemons set `PR_SET_DUMPABLE=0` at startup to block same-uid `ptrace` regardless of `ptrace_scope` (`0` on RHEL, Fedora and Arch). On hosts installed with `--allow-sudo`, a seccomp filter would force `NoNewPrivileges=` on and disable `sudo`.

**You must trust the approved command with permanent root access on this host.** A single approval lets it install a setuid-root binary, a `systemd` unit, a `cron` entry or a line in `sudoers`. Any of these can preserve root access after the run ends without involving faramir again. A different credential would make no difference. Legitimate configuration and a backdoor can use the same operations. A sandbox would need an exact allowlist of files to distinguish them, which would preclude running arbitrary playbooks.

Serialisation excludes other commands from the approval but does nothing to confine the approved command itself. Use `--allow-sudo` only when the operator owns that command and brokered commands have read-only access to it.

The uid boundary still applies. `faramir-exec` can only request approval. The answer must come from an account the agent cannot assume. If the operator has `NOPASSWD` sudo or a valid sudo timestamp, the agent already has that access. It can also answer a watcher prompt if it can type into the watcher's terminal.

A passwordless sudoers grant for the executor would bypass all these checks. `faramir doctor` checks the executor account for both `NOPASSWD` and `Defaults !authenticate` on every host, even those installed without `--allow-sudo`.
