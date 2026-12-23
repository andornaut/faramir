# Operating an install

How to check an install, run it, and change who can decrypt the store.

## Checking an install

```bash
sudo faramir doctor
```

`doctor` checks what only a real host can report: whether the accounts exist, what each can reach, and whether the daemons serve what the config says. A broker serving zero refs, or a client group with unknown members, passes every other check. The checks, by the name each reports under:

Group | Checks | What they answer
--- | --- | ---
Install identity | `config`, `identities`, `client group`, `secrets group`, `secrets` | Is there an install; do the accounts and groups exist; does any account hold a group grant this install does not use; is the secrets directory the keeper's alone. The first two are hard failures that stop the run. `secrets group` is reported only when that group differs from the client group
Daemons | `sockets`, `unit drop-ins`, `broker`, `version`, `protectproc`, `managed store` | Are the socket units listening and enabled; does a drop-in override a unit; does `--check` pass; do the CLI and the running broker report the same build; do the units keep `ProtectProc=invisible`; what the store the broker read holds. A store with no managed file is a warning, not a failure: a `[[secret.link]]` entry can fill the value set by itself. A file that is present and did not load is a failure
Store health | `refused refs`, `shadowed refs`, `linked refs` | Refs the redactor refused (never injected, never redacted); a ref two managed files define differently (one of the values is in no redactor); linked files that did not load (their refs answer nothing)
Memory | `memory bounds`, `broker memory` | Whether the executor's per-process bound fits inside its cgroup total, and what the broker holds against its limit. Both are read from systemd, because the limits resolve against the cgroup's own numbers
Key material | `age key`, `agent keys`, `audit log`, `ssh key` | The age key is readable only by the keeper; the executor can traverse the agent account's home and no more, and cannot read or list its `~/.ssh`, `~/.config/sops` and `~/.gnupg`; the log and the SSH keys are also unreadable to it, while it can still authenticate
Files | `config ownership`, `config reach`, `installed files`, `deny patterns` | The config, `.sops.yaml`, the binary, `wrap.sh` and the PAM helper are not writable by the operator; the broker's account can read the config (a reload needs this); the guard's pattern file matches what this install renders. `deny patterns` re-renders the file and compares: a rule missing from the host refuses less than the config asks and fails; a spare rule warns. Every rule is compiled first, because the hook skips a rule it cannot compile and a re-render would not notice. Comments are not compared
Sockets | `keeper socket`, `executor socket`, `broker socket`, and a `policy` check for each of the first two | The internal sockets are closed to the accounts that must not open them; the broker's is open to the operator; each `allowed_user` names the broker
Linked secrets | `linked file access`, `linked files` | Each linked file is readable by the broker's account and not by the executor, asked as those accounts rather than read off the mode; every linked path is refused by the agent's deny rules
Blocked paths | `blocked paths`, `derived paths` | Every `[[secret.block]]` path is refused by the agent's deny rules. The broker's own refusal of such a path is daemon behaviour and is not checked here. Whether the path exists is not asked: an entry for a key on an unmounted volume is still correct. Every entry carrying `derived_from` still names what its symlink resolves to; one whose symlink was repointed since it was declared fails, and `block add` naming the symlink again replaces it. A path that is not there is not judged
Behaviour | `brokered command`, `ssh agent`, `redaction`, `known hosts` | A managed value injected into a real command comes back as its token; the SSH relay answers; how many host keys a brokered `ssh` can verify against
sops | `sops config`, `rule coverage`, `recipient drift` | `.sops.yaml` names the keeper's current recipient and contains nothing sops would refuse; its rule covers every file in the managed store; every encrypted file is sealed to the recipients the rule names now
Agents | `agent rules`, `hook reach`, `agent code`, `agent rule drift`, `install rules`, `tree config`, `tree modes`, `agent file ownership`, `codex hook trust` | Each agent's deny rules are present, absent, or carried in an extension; each registration of the guard answers for every tool (one that matches fewer leaves the agent's file tools unguarded); the plugin and hook files still hold what `init` writes; rules an earlier version wrote and this one does not; the account-wide rules still name the paths this install writes (re-run `init` to restore them); enrolled trees still hold their agent files, credentials sections and rules frontmatter, at the right modes, in sticky directories; files an install would now refuse to write; whether Codex trusts the hooks written for it
Sudo and kernel | `sudo credential`, `sudo grant`, `cgroup delegation`, `ptrace scope`, `user namespaces` | [What escalation costs](escalation.md#what-escalation-costs-beyond-the-grant)
Rotation | `log rotation` | logrotate is installed, its rule names the log the broker writes, and the rule has been applied

Statuses are `ok`, `warn`, `failed` and `n/a`. `n/a` is a check whose subject this install does not have, counted in its own total so that it never reads as a pass. A run that stops early (no config, or an account that does not resolve) counts the remaining checks under `examination` as unasked, so one failure never reads as a host where everything else passed. Every probe runs on a deadline: a hung `systemctl` or broker is reported as unasked instead of hanging the run.

- **Version skew fails.** If a new binary is installed and the daemons were never restarted, every other finding describes a build that is not running. Run `sudo faramir reload`, or re-run `init`: it restarts the daemons when a running one started before the binary, the config file, its unit file or the broker's SSH key last changed, so it also catches a binary replaced by hand and a run that failed after writing. It compares each file's inode change time, so a file copied with its old timestamp and a repaired owner or mode are seen as well. A service that is not running is left for its socket to start, and `init --dry-run` reports the restart it would make. The daemons also refuse a request from another version ([version](protocol.md#version)). A broker that does not answer at all is a warning: `doctor` is for a stopped install too. Two builds with the same version string are told apart by `build`, which is what makes the check work between two `dev` builds.
- **`agent rules` reads `<config-dir>/enrolled.json`.** A tree depends on rules kept elsewhere, and the agent it was enrolled for may have written nothing under the home. An entry keeps every agent the tree carries, so enrolling one agent by name does not drop the others. An entry naming a tree that is not there is a warning, not a deletion: the tree may be unmounted.
- **`codex hook trust` fails on a hook Codex will not run.** Codex skips new or changed untrusted hooks and prints a startup warning directing you to `/hooks`. The check reads `~/.codex/config.toml` and compares what Codex recorded against the identity Codex computes for each hook on disk, so a hook trusted before a release rewrote it reads as untrusted. Open Codex in each affected project, open `/hooks`, then review and trust the hooks. Re-review changed definitions; account-wide and project hooks are trusted separately.
- **`agent rule drift` names rather than deletes.** An entry in those files is a bare string or a key, so a rule faramir left behind and a rule you wrote for the same path look identical. Extra refusals are untidy, not unsafe.
- **Three checks run a brokered command** instead of reading a mode: `ssh agent`, `brokered command` and `redaction`. The last seals a synthetic value into the store, expects exactly its token back, and removes it. The first two skip against a broker known to hold no values. `brokered command` and `redaction` need root. `ssh agent` runs as the agent's account: through `runuser` as root, or directly when that account runs `doctor`; any other caller gets it reported as unasked. A refusal from a broker whose `--check` read every managed file is a failure, not a skip: the daemon started before those files were written.

**Without sudo**, checks that need another uid report as unchecked, grouped at the end, with a line under the totals counting them. The checks that ask what an account can reach report under `boundaries` as one line with a count, because no account can answer that question for another.

**Without the agent's account**, most boundary checks cannot run: `access(2)` answers "no" for an account that cannot be named, which is the same answer a holding boundary gives. From a root shell or cron, `doctor` takes the account from `$FARAMIR_OPERATOR`, then `SUDO_USER`, then the calling account, then `[server] agent_user`, refusing root and faramir's own accounts at each step. Those checks report as unasked only when none of the four names an account, which means `init` has not finished: `faramir init --agent-user` records it, and `doctor` has no such flag.

### Finding the install

`doctor`, `enrol`, `unenrol`, `share`, `uninstall`, `link`, `block`, `vault`, `reader` and `logs` select a configuration file in this order. A missing file at the selected path does not trigger a search for another one.

Order | Source
--- | ---
1 | `$FARAMIR_CONFIG`. Set it to a file. A directory is refused.
2 | The file the running broker reports over `$FARAMIR_SOCKET` (default `/run/faramir/broker.sock`).
3 | The broker unit's `[Service]` section and sorted drop-ins, using `Environment=FARAMIR_CONFIG=…`.

Listings, edits and rule generation use the exact filename. For example, selecting `/srv/faramir/production.toml` leaves a sibling `config.toml` alone. The enrolment record and managed store stay in the selected file's directory. If discovery finds no install, the command normally fails. If the selected file is missing, `doctor` fails its `config` check and `link ls` and `block ls` report the missing file.

The override selects the file. A command can still contact the broker. For example, `doctor` records socket states before asking the broker for its version because that request can activate a stopped service.

**Unit discovery** supports quoted assignments, continuations and C-style escapes. Later assignments win. An empty `Environment=` resets earlier assignments. The path must be absolute. Use `%%` for a literal percent. Dynamic systemd specifiers, malformed declarations and unreadable files stop discovery. If the unit gets its path from `EnvironmentFile=`, set `$FARAMIR_CONFIG` explicitly because discovery does not read those files.

Command | Special behavior
--- | ---
`init` | Ignores the shell's `$FARAMIR_CONFIG` so a variable inherited through `sudo -E` cannot redirect provisioning. An explicit `--config-dir DIR` selects `DIR/config.toml`. Otherwise it uses the broker or unit, falling back to `/etc/faramir/config.toml` only when no install was found. It reports the path before writing unless you request JSON.
`uninstall` | Can resume after an interrupted removal deleted the units. It uses default paths only when no install was found. Other discovery errors stop removal.
`enrol --dry-run` | Can report on a tree without an install. Writes nothing.
Daemons | Skip the broker query to avoid activating a competing daemon. Under systemd the units supply `FARAMIR_CONFIG`. This also applies when you run `faramir broker --check` from a shell.

## The files an install writes into your agent's config

There are two kinds, and the kind decides what a run may do to the file.

**Faramir's own** are replaced whole and owned by faramir: the plugins, Pi's extension and Pi Roam's plugin folder. Nothing else is.

**Yours** are edited and left yours. An agent's settings file gets only faramir's keys merged in.

- In an enrolled tree, Claude Code's file is `.claude/settings.local.json`, not `.claude/settings.json`. Everything written there names a path on this machine, and `settings.json` is the file Claude Code shares with your team. The account-wide rules go to `~/.claude/settings.json`.
- Codex's tree hook is `.codex/hooks.json`. Its account-wide hook has the same name under the home.
- Neither tree file is git-ignored by default. The enrolment says so when nothing ignores it.
- The shared project instructions get one block between `<!-- BEGIN faramir: credentials -->` and `<!-- END faramir: credentials -->`, combining all enabled harnesses. Other project instruction files are left as they are.
- An existing file keeps its owner. A rule file, hook or plugin is set to `0640` in a tree, and in a home an existing one's mode is only narrowed to it; an instructions file keeps its mode. An existing file keeps its group too, except in a tree, where the client group must be able to read the file the hook is written into. Only a file a run creates takes an owner from the run, and only one created in a rules directory gets the frontmatter that agent needs to load it.

A run stops rather than write a file it should not, and leaves it as it was:

- **Not yours.** These commands run as root on paths in directories your agent's account can write. Root must not edit somebody else's file, and must not chown it to make it yours.
- **A symlink it will not follow.** A symlink is followed and its target is written, so a dotfiles-managed `CLAUDE.md` or `settings.json` is updated in place. The target must be a regular file you own, and in a tree it must be inside the tree; otherwise the tree's group and mode would be applied to a dotfiles copy outside it.
- **Markers it cannot delimit.** One marker without the other, or a credentials section that is outside markers and differs from what would be written now. Either would leave two contradicting sets of instructions. Restore the markers or delete the section, then run again.
- **One file twice.** Two paths in one run that a symlink makes the same file, such as `~/.gemini/GEMINI.md` pointing at `~/.claude/CLAUDE.md`. Each path is written for the agent that reads it, so one file standing in for two would keep only the last write. Point one at a file of its own. Two cases are fine: two agents that read the same file *by name* get one file, since the account-wide section is the same for every agent; and project harnesses share one managed section per physical project instruction file.

Every check runs before anything is written, so a refusal changes nothing: `init` stops before it hands a file to any account, and `enrol` before it shares the tree. `init` names every file it refused, not only the first. `doctor` asks the same questions under `agent file ownership`.

The section tells the agent to wait for an escalation only where one can be raised. `enrol` reads `[sudo] exec_user` from the config to decide.

A brokered command cannot delete these files: each agent's directory in a tree is sticky ([modes](layout.md#what-the-modes-decide)). The tree root is not sticky on purpose, so a tool can rewrite a lock file by rename, and a brokered command can rename an agent's directory: that is a write to the tree root, not to the directory.

## Operator commands

**Every command that changes the install or needs root is refused to the coding agent's shell**, with sudo and without. The agent may run:

- `run`, `redact`, `status` and `refs`
- `version`, `help` and `completion`, which do not reach the broker
- `doctor`, `block ls`, `link ls` and `reader ls`, which describe the install and work without root. As root, `doctor`'s `redaction` check seals a synthetic value into the store and removes it; nothing else in these four writes

The guard and the broker refuse an operator command where it would run, and not where text quotes one:

Input | Result
--- | ---
The bare name, quoted or not, or any path to the binary, with or without `sudo` and its flags | Refused
Any command run as a faramir service account through `sudo -u`, `su` or `runuser` | Refused
Any `faramir` subcommand run as another account through `su` or `runuser`, as under `sudo` | Refused
After `;`, `&&`, `\|\|`, `\|`, `&` or a newline, or behind a recognized runner, by name or by path | Refused
In `$( )`, backticks, `( )`, `{ }` or an `if`, `for` or `while` body | Refused
In a script given to a shell with `-c`, to `eval`, to `trap`, to `find -exec` or to a runner that takes one string, such as `su -c`, `env -S`, `watch`, `tmux send-keys` or screen's `stuff`, at any depth of quoting | Refused
In a heredoc or here-string a shell reads, directly or through a pipe, the shell of `sudo -s` and `su` included | Refused
Text `echo` or `printf` pipes into a shell, also through `sudo sh`, `bash -s` or another pipe stage | Refused
In a substitution whose output a shell runs: `bash -c "$(...)"`, `bash < <(...)` | Refused
A command too long or too deeply nested to read to its end | Refused, with a message saying so
A `grep` or `rg` pattern, a commit message, `echo` or `printf` text that no shell reads, a comment, a heredoc written to a file | Allowed
`go run ./cmd/faramir ...` | Allowed

The recognized runners are `sudo`, `doas`, `env`, `nohup`, `time`, `command`, `builtin`, `exec`, `xargs`, `stdbuf`, `nice`, `ionice`, `setsid`, `chronic`, `timeout`, `watch`, `script`, `tmux`, `screen`, `su`, `runuser`, `pkexec`, `systemd-run`, `setpriv`, `strace`, `flock`, `parallel` and `trap`. Of `tmux`, only the subcommands that run something are read, such as `send-keys`, `new-window` and `run-shell`. The value of a runner's own flag is not its command, and an argument of the command behind one is still an argument: `sudo grep "..."` and `xargs grep "..."` pass.

Known limits, shared with [declared command rules](configuration.md#what-each-form-accepts): a name held in a variable, alias or function, a script file, `make`, `at`, another interpreter such as `python3 -c`, another host or container (`ssh`, `docker exec`), and a runner that is not recognized. This is the [accident-prevention check](design.md#three-layers); these commands still need root or the operator's account.

`logs` is refused even though it only reads the audit log: it needs root, and needs it through the broker as well, so allowing it would answer with a permission error pointing at a `sudo` that is also refused.

The table shows `sudo` where root is required. `doctor` runs fewer checks without root. Managed and linked secrets share a ref namespace, so a ref can keep its name when you move the value between them.

Command | Does
--- | ---
`sudo faramir share --group NAME DIR` | Grants filesystem group access without enrolment. Both the group and directory are required. The root gains group rwx and setgid; already group-readable, non-hidden descendants gain group read/write and conditional execute, with setgid on directories. For ACLs, group-readable means the owning group's effective read permission; updating its entry preserves all named users' and groups' effective rights. Hidden entries, private descendants, configured blocked or linked paths, the broker's SSH key and symlinks are skipped; skipped directories are not visited. Name a required hidden subtree directly. Every user owner is preserved. All ancestors are checked for mode or ACL traversal but unchanged. Uses the installed configuration to identify reserved paths; refuses homes, system directories and faramir directories as enrolment does. Writes no agent configuration or enrolment record. `--dry-run` writes nothing; `--json` reports changes
`sudo faramir unenrol [DIR]` | Removes every agent's project routing hooks, the marked shared credentials section and the enrolment record. An explicit missing `DIR` removes only its matching record. `DIR` defaults to the current working directory; `--dry-run` writes nothing and `--json` reports changes. Requires the installed configuration, including for dry runs. Retains project permission rules, global configuration and filesystem sharing. Start fresh agent sessions after project cleanup. [Removal, retention and retry behavior](../README.md#unenrolling-a-project)
`sudo faramir unenrol --missing` | Forgets all confirmed missing project records, with no directory argument. Supports `--dry-run` and `--json`; `changed` remains a boolean. Checks every record before one guarded update; lookup errors and dangling symlinks abort without writing. Restore mounts before cleanup: missing storage can be unmounted. `init` retains missing records; this command removes them. Does not read or alter project files
`sudo faramir enrol [DIR]` | Enrols one working tree, `DIR` defaulting to the current working directory: [shares the tree](layout.md), writes one shared credentials section into the canonical project instructions, combining all enabled harnesses ([layout](layout.md)), and registers the routing hook for the two agents whose hook approves as well as rewrites: Claude Code's in `.claude/settings.local.json` and Codex's in `.codex/hooks.json`. The deny rules are `init`'s and hold account-wide. `--agent` picks the agents ([the names](../README.md#supported-agents)); `--client-group` shares the tree with another group than the installed config's; `--dry-run` writes nothing; `--json` prints the report. Sharing visits every path in the tree, so one holding agent worktrees or `node_modules` takes minutes: a `working` line reports the count every 5 seconds, and a re-run alters only the paths not already shared. The installed `config.toml` must be readable, because the linked and blocked paths are only there. Refused, after resolving symlinks: a home directory, `/`, anything above a home, the system directories (`/etc`, `/usr`, `/var` and their kind) and faramir's own directories
`sudo faramir doctor` | Reports whether the install works, and as root what each account can reach. [What it checks](#checking-an-install)
`sudo faramir vault add NAME` | Writes a new managed file, `NAME` relative to the secrets directory, with `.sops.yml` added for you. Opens an editor on a `0600` file in a tmpfs, so no plaintext reaches a disk. Content that cannot be encrypted or written is discarded with it, and the error says so. The editor runs as root over the decrypted value, so it must be a program only root can write or replace: `--editor`, `$VISUAL` and `$EDITOR` each name one by absolute path with no arguments, and each is checked. [How the editor is chosen](#choosing-the-editor) `--from FILE` encrypts a file you already have. `NAME` may not contain a byte a terminal acts on: every command that touches the file prints it and passes it to a shell. `--dry-run` checks the name, that the file is not there yet, the age key, the editor and that the rule covers the file, and opens no editor and reads no `--from` file. `--json`
`sudo faramir vault ls` | The managed files by name, how many refs each holds, who can read it, and whether it agrees with the rule. Reads the directory rather than asking the broker, so a file the broker refused to load is listed with the reason. Decrypts nothing. `--json`
`sudo faramir vault rm NAME` | Removes a file from the store. Names the refs it will destroy and asks `[y/n]`; `--force` skips confirmation but still refuses a file changed since inspection. The audit record keeps the inspected refs and any removal error. `--dry-run` inspects the file, asks nothing and removes nothing. `--json`
`sudo faramir vault edit FILE` | Opens a managed sops file, decrypted to a `0600` file in a root-owned tmpfs, and re-encrypts it on save. An edit that cannot be re-encrypted or written back is discarded with the tmpfs copy, and the error says so. `FILE` is any managed file, by name, base name or path. `--editor`, `$VISUAL` and `$EDITOR` name the editor. [How the editor is chosen](#choosing-the-editor)
`sudo faramir reader add KEY` | Lets one more key decrypt the store: validates it, adds it to `<config-dir>/.sops.yaml`, and re-encrypts every managed file to it, so the rule and the ciphertext agree. `--dry-run` writes neither. `--json`. [What it refuses](#adding-a-reader)
`sudo faramir reader rm KEY` | The reverse. Does not reach a copy of the ciphertext somebody already holds. `--dry-run`, `--json`
`faramir reader ls` | Who the store is sealed to. Needs no root: `.sops.yaml` holds public keys and no value. As root it also marks this host's own keeper. `--json`
`sudo faramir reader reseal [FILE...]` | Re-encrypts to the recipients `<config-dir>/.sops.yaml` names now: every managed file, or only the ones named. The repair for a pass that reached only some files. `--dry-run` writes nothing. `--json`
`sudo faramir link add REF FILE` | Reads a secret from a file another tool maintains instead of copying it in; `--type` and `--key` say how. `REF` is the name a caller asks by, with or without the `faramir://` prefix `faramir refs` prints. Checks existing broker read access without changing file permissions, refuses the file to the agent's file tools, writes the entry and reloads. `--dry-run`, `--json`. [Detail](configuration.md#linked-secrets)
`sudo faramir link rm REF` | Removes the entry, so the value leaves the redactor, and removes the deny rule it wrote. Leaves file permissions unchanged and prints the `chmod` command to revoke group read access. `--dry-run`, `--json`. [Detail](configuration.md#linked-secrets)
`faramir link ls` | The linked secrets this install declares, and whether each file exists. `--json` prints the entries as the config holds them, without the state column. [Detail](configuration.md#linked-secrets)
`sudo faramir block add --path PATH` | Refuses one path to the agent's file tools, to its shell, and to a brokered command that would print it, without opening it. Writes the entry, re-renders the rules and reloads. No grant, no mode change, no value in the redactor. `--dry-run`, `--json`. [Detail](configuration.md#blocked-paths)
`sudo faramir block add --command COMMAND` | Blocks a command, written as it would be typed (`op read`). Reaches the guard and the broker; a file tool cannot name a command. [Detail](configuration.md#what-each-form-accepts)
`sudo faramir block add --strict --path PATH` | Refuses any brokered command that names a listed path. Applies to every `--path` in the request. A command-only request cannot use `--strict`. Agent-side path checks already apply to every mention. `link add` accepts the same flag. [Strict entries](configuration.md#refusing-every-mention-of-an-entry)
`sudo faramir block rm --path PATH` | Removes the entry, so `init` stops rendering the rule. `--command` removes a command entry; the form is part of the entry's identity. Repeatable, like `add`. `--dry-run`, `--json`. [Detail](configuration.md#how-the-entries-behave)
`faramir block ls` | Everything blocked here: the declared entries in a table of kind and entry, and under it the rules faramir carries itself. `--declared` and `--built-in` show one half. `--json`. [Detail](configuration.md#blocked-paths)
`sudo faramir logs [LOG-ID]` | Recent audit records, one row each: log id, local time, op, outcome, values replaced, and the command. With an id, one record in full. `--count`/`-n` bounds what is parsed as well as printed; `--json` prints records instead of rows; `--watch` follows the log across a rotation. Reads the log `[audit] log_path` names and takes no path of its own. Rotated files are not searched
`sudo faramir sudo ls` | Lists the escalation a brokered command is waiting on, and exits. Exit status is `0` whether or not something was waiting, `1` if the broker refused, `69` if it could not be reached. With nothing waiting, stdout is empty
`sudo faramir sudo watch` | Waits for questions, answers them from that terminal, and reports how each approved run ended. A separate command rather than a flag on `ls`: it holds the terminal and keeps reporting after the question is settled. [How to run a watcher](escalation.md#what-happens-when-a-command-runs-sudo)
`sudo faramir sudo approve ID` | Approves. The id is required, so that nobody approves a command they have not seen
`sudo faramir sudo reject [ID]` | Refuses. The id is optional, because only one question is outstanding at a time. Without one it prints the question it refused
`sudo faramir reload` | Stops the daemons. The next brokered command starts them on the changed config. All three are socket activated, so stopping them is enough. [When you need it](#when-a-reload-is-needed)
`sudo faramir uninstall` | First unenrols every tree in the enrolment record, as `unenrol` does, and removes the hooks, plugins and credentials section `init` wrote into the agent account's home: each execs the binary this removes, and the plugins fail closed. A missing tree, or one that cannot be unenrolled, is a warning naming it, and a missing tree keeps its record. Then removes the broker from the install it finds. Leaves, and lists: the age key, the secrets directory, the config file, the audit log, the broker's SSH key pair, `.sops.yaml`, the enrolment record, the three service accounts with their homes, the client group, each shared tree's group, setgid bits and traversal grants, each enrolled tree's permission rules, each agent's account-wide deny rules, and the `umask 007` line in the operator's `~/.bashrc`. Deleting the age key would make every managed sops file unreadable. Repeated removal is supported. Incomplete cleanup or an unverified service stop exits nonzero; a tree or home that could not be cleaned does not

At the broker these four `sudo` commands are two ops: `ls` and `watch` both ask `escalations`, and `approve` and `reject` both send `answer` with a different verdict. `escalations`, `answer` and `escalate` are root-only there too, checked with `SO_PEERCRED`, so the account the coding agent runs as cannot answer what the agent asked for. `escalate` is the op sudo's PAM helper asks, and the one that decides whether a brokered command becomes root.

**`init` refuses to run inside a brokered command.** It asks the broker what the agent holds before it finishes. A brokered command already holds the escalation that made it root, and no second escalation can run while that one is held, so a nested `init` would do every step and then fail its own verification. `doctor` reports the same nesting as a check it could not ask, not as a broken install. So `faramir run -- sudo make <playbook>` works for every playbook except the one that installs faramir; run that one from your own shell.

**Colour** is on when stdout is a terminal, off under `$NO_COLOR` whatever its value, and forced either way by `--color=always|never`. Every listing and report takes the flag: `block ls`, `link ls`, `vault ls`, `reader ls`, `logs`, `doctor`, `sudo ls`, `sudo watch` and `sudo reject`. `sudo approve` does not: it names an id and prints no report. Only faramir's own words are coloured: column headings, kinds and states. A path, a ref or a filename is never coloured, so a value cannot pass as one of faramir's words. Those are escaped too, along with every path a report prints: a terminal obeys what it is sent, and a carriage return in a filename could make a row read as a different entry. `--json` is never coloured.

## When a reload is needed

The daemons read their configuration at startup. `sudo faramir reload` checks that the installed configuration loads as the broker account before stopping services. The sockets start the services again on demand. Run `reload` in these cases.

- **You edited the installed configuration by hand.** Nothing watches the file.
- **A `block` or `link` command wrote its entry and then failed to reload**, and said so. Until the reload, an added block is not refused, a removed one still is, and an added link is a ref the broker does not serve.
- **You repaired a linked file's group or mode yourself.** [Why that needs a restart](configuration.md#keeping-a-link-working).
- **You restored access to the configuration.** If the broker account cannot read it, the reload check fails and the running daemons keep their previous settings. `doctor` checks access.

A reload is not needed for a new or edited managed sops file, which the next refresh picks up ([why](redaction.md#the-value-set-is-everything-the-keeper-manages)), nor after a converge that found the host already correct: that would restart the daemons under a running brokered command.

## Rules a command does not state

Vault creation publishes without replacement: if another command creates the
same name while the editor is open, the add fails and leaves that file intact.
Publication is a hard link, which refuses an existing name, so it works in an
eCryptfs home; a filesystem without hard links fails the add without falling
back to an overwrite.

Vault removal compares the inspected file's identity and ciphertext before
deleting it. Removal, creation and replacement share a brief advisory lock on
the parent directory during the final check and publication. No lock is held
across confirmation, editing or encryption, and no lockfile is created. This
coordinates Faramir writers; direct privileged tools that do not take the lock
can still race the operation. An unreadable, missing or replaced file is refused.
Malformed ref metadata can still be confirmed for removal, without displaying
values. `--force` skips the question, never the change check.

- **The keeper must be up before the broker.** On a cold start there is no previous value set, so a broker that cannot reach the keeper has nothing to redact with and refuses `run` and `redact`. Its unit `Requires=` the keeper socket. A keeper lost *later* does not stop a running broker: it keeps its current set and retries.
- **Load the plugin in a running Pi Roam.** Pi Roam keeps the plugins it started with, so run `pi-roam apply` or restart it after an `init` that wrote the plugin. Until then its agents run unguarded or on the earlier version.
- **Run `init` before enrolling a tree with opencode, Kilo Code or pi.** Their plugins fail closed, so a binary that predates support for the agent refuses every command in that tree instead of running it unredacted. [What those plugins ask the guard](coding-agents.md#opencode-kilo-code-and-pi).
- **Child environment.** The broker starts with `[command.env]`, adds the SSH agent socket and the configured `FARAMIR_OPERATOR` when available, then injects requested values. The executor supplies its own `HOME` if none was set.
- **Interactive prompts fail rather than hang.** Stdin is `/dev/null` unless the caller piped something in with `faramir run -i`, and the child gets no controlling terminal either way. A prompt falls back to stderr, which is redacted and recorded; one written only to `/dev/tty` is lost ([why](redaction.md#why-a-pty-and-not-a-pipe)). A prompt that reads piped input gets the caller's first line, not a typed passphrase. Pass non-interactive flags.
- **Output is truncated** at the output cap. The audit record keeps the head and the tail and says how many bytes it dropped.
- **The audit log rotates weekly**, 8 kept, compressed, early at 16MB. The record cap bounds one record, not the file. `doctor` fails when logrotate is not installed, when `/etc/logrotate.d/faramir` is absent or unreadable, or when the rule names a log the broker does not write. It warns when logrotate's state shows the rule has never been applied. Rotating some other way makes `doctor` fail on that host.
- **A command needs an audit start record.** Before execution, the broker checks available space and writes the start record. Failure refuses the command with `no_audit`. If the completion record fails after execution, `audit_failed` preserves the redacted output and actual outcome while the CLI exits nonzero. Verify the command's effects before retrying.
- **The audit log holds no value.** Output is recorded after redaction, and `argv` is redacted on the way in.
- **Execution normally has start and completion records sharing one `log_id`.** `run_started` before execution, naming the command, the cwd and the refs; `run` when it ends, adding the exit code, the duration and the output. A pre-execution refusal may have only a `run` record. A run whose status was lost carries `status_unknown` and a stand-in code. So `faramir logs --watch` shows a playbook while it runs, and a run that never returns still leaves a row. `faramir logs <id>` shows the ending if there is one and the start if not. Selecting `op == "run"` excludes start records; a completion-record failure leaves no matching ending.
- **Broker SSH identity.** `init` creates a key pair beside the configuration by default. `--ssh-key` selects another path. A subsequent `init` keeps the configured path unless you override it.
- **A brokered `ssh` logs in as the executor.** `ssh host` with no user asks for `faramir-exec`, which is nobody's account on a managed host. Give the login (`ssh deploy@host.example.com`), or write one `User` per host into `/var/lib/faramir-exec/.ssh/config` as root; that directory is the child's `HOME`. Ansible needs neither: `ansible_user` is in the inventory.
- **A brokered `ssh` verifies against `/etc/ssh/ssh_known_hosts` and the executor's own file**; either is enough. The executor's file starts empty and nothing can prompt you to add to it, so a host trusted only in your `~/.ssh/known_hosts` is refused before the broker's key is offered. `init --known-hosts PATH` pins a file for the executor, replaced whole on each run. The system-wide file is the alternative and covers every account. An entry is filed under the name ssh dials, with the port in brackets when it is not 22 (`[host.example.com]:2222`).

  The import rejects malformed entries, unknown markers, empty host patterns and malformed version-1 hashed names. It checks the base64 key's algorithm envelope and parses known key formats. Future algorithms with an accepted prefix receive envelope validation only. Their usability depends on the installed OpenSSH. `doctor` counts entries that pass these checks, not hosts it has contacted or keys it has authenticated with.

  ```bash
  sudo ssh-keygen -R host.example.com -f /etc/ssh/ssh_known_hosts
  ssh host.example.com 'cat /etc/ssh/ssh_host_*_key.pub' \
    | awk '{print "host.example.com", $1, $2}' \
    | sudo tee -a /etc/ssh/ssh_known_hosts
  ```

  The removal first makes this re-runnable. Take every key type the host offers, because the algorithm is negotiated per connection. [ansible-ctrl's faramir role](https://github.com/andornaut/ansible-ctrl/blob/main/roles/faramir/tasks/ssh.yml) does this across a fleet.
- **Encrypt the disk.** LUKS on the root filesystem covers the age key, the secrets, the audit log and swap at once.

## What a record is

A record's content comes from the account being recorded: the command, the cwd and the output are all the agent's. So every bound below is applied where the record is built, not left to whatever reads it.

- One record is one line within the record cap, counted in encoded bytes: `<`, `>`, `&` and every control character other than newline, carriage return and tab cost six bytes each as JSON.
- An append is exclusive and all-or-nothing. A short write is rolled back, so a torn line cannot swallow the record after it.
- Every `log_id` is distinct: the second it was minted in, the writer's nonce, and a counter that only advances. Fourteen characters, with no readable time; every record says when it happened in a field of its own.

## Choosing the editor

`vault add` and `vault edit` run an editor as root over the decrypted value, so the editor must be a program only root can change. Four sources, in order, each checked:

Source | Is
--- | ---
`--editor PATH` | Given on the command line, for one run
`$VISUAL` | The invoking shell's, if it survived `sudo`
`$EDITOR` | The same, consulted after `$VISUAL`
the built-in list | `/usr/bin/vim`, `/usr/bin/vi`, `/bin/vi`, `/usr/bin/nano`, `/bin/nano`, first that passes

A named source that fails the check is refused, not skipped: you asked for it, and falling through would silently open the store in an editor you did not choose.

The check:

- **An absolute path with no arguments.** `vim -u /somewhere/vimrc` is a common `$EDITOR`, and `-u` names a file of commands vim runs at startup, so an argument is a way to hand root a script no ownership check would see. A path containing a space is refused.
- **Symlinks are resolved first, and the resolved path is what runs.** `/usr/bin/vi` is an alternatives symlink on Debian, and an ownership check of the link says nothing about its target.
- **The binary and every directory above it, up to `/`, belong to root and are writable by nobody else.** Write on a directory is permission to replace what it holds, and write on the parent is permission to replace the directory, so checking one level is not enough.
- **The editor's environment is fixed**: `PATH`, `TERM`, `LANG`, and `HOME` pointed at the `0700` tmpfs holding the plaintext. This stops a root-owned editor from reading somebody else's `.vimrc`.

**`sudo` drops `$VISUAL` and `$EDITOR` unless the sudoers keep them.** Neither is in the default `env_keep`, and sudo reads them itself only for `sudoedit`. So under a stock `sudo faramir vault edit` both are empty and the built-in list decides. They take effect where you are already root, or where `env_keep` has been set.

## Adding a reader

A reader is an age recipient named in `.sops.yaml`: a key that can decrypt the managed store. `init` seals the store to one: the keeper's own, minted on the host. It writes `.sops.yaml` once and keeps it on every later run, reading it back and reporting its readers as `age_recipients`. Re-running the installer never changes a reader. `faramir vault edit` does not apply a changed rule either: it re-encrypts to the readers the file already carries, so an edit cannot drop one.

Granting a second key is one command, as root, at any point:

```bash
sudo faramir reader add age1hwvv...    # the rule and the ciphertext together
```

Where the key comes from is up to you: another operator's key, one a second host's `init` minted, or one a plugin holds. Mint a new one with `age-keygen -o FILE` on the machine that will hold it.

A second reader and a backup cover different losses. Another reader keeps the *values* readable if this host's key is gone; the [archive below](#backing-up-and-restoring) rebuilds *this host*. Neither replaces the other.

`reader add` validates the key, edits the rule, checks the keeper is still a reader, writes the file, and re-encrypts every managed value to the new list, keeping each file's ownership and mode. `--dry-run` reports the rule change and which files would be rewritten, and writes neither.

- **The rule and the ciphertext are changed together.** That is why this is one command. A rule naming a reader the existing files are not sealed to fails nothing by itself: new files get the new list, old ones keep the old, and the mismatch only shows when somebody tries a key they were told they had.
- **The key is checked before anything is written.** An identity (private key) given where a recipient belongs is refused by name. `.sops.yaml` is `0644`, so an identity written there is readable by every account on the host: treat it as disclosed and rotate. `sudo faramir doctor` asks the same question of the file under `sops config`.
- **A rule that drops the keeper's own key is refused** before anything is decrypted. It would leave secrets nothing on the host can open.
- **Dropping a reader does not reach a copy already held elsewhere.** Treat what that key could read as read.
- **`reader reseal` is for a `.sops.yaml` changed some other way.** Root can write a root-owned file by any means. `reseal` takes the rule as it stands and brings the store to it.
- **`doctor` reports the mismatch** under `recipient drift`, so a drifted store is found before a value fails to decrypt.
- **A `.sops.yaml` with more than one creation rule is refused**, because the recipients would then depend on which `path_regex` a file matches. The count holds however the rules are written: keys in any order, flow style, `age:` as a string or a list. Use `sops updatekeys` per file: only sops can say which rule governs which file.
- **A rule that splits the data key is refused too.** `shamir_threshold` means N key groups together, and re-encrypting to one list would make it any one of them.
- **The rule is `<config-dir>/.sops.yaml`, and no flag names another.** Both commands hand sops that file and judge it against the managed file's real path, not the tmpfs copy the plaintext passes through. Left to search, sops walks up from the current working directory, which may be a tree the coding agent writes, and an `unencrypted_regex` in a rule found there would write managed values in the clear. `$FARAMIR_CONFIG` moves the whole install, which is how to act on another one. If the file is removed, `edit` falls back to sops' defaults and `reseal` stops, because that file is where its recipients come from.
- **A file no creation rule covers cannot be written back.** `edit` checks before opening the editor, so the result is a refusal rather than the loss of what you typed. `doctor` checks every managed file under `rule coverage`. This only happens when the rule was narrowed, or the managed store contains a file the shipped `*.sops.yml` rule does not match.

## Backing up and restoring

Back up the config directory as a unit. `/etc/faramir` holds the age key, the creation rule and the ciphertext, and none of the three is useful without the others.

```bash
sudo tar czf faramir-backup.tgz -C / etc/faramir
```

To restore a host that no longer exists, you need that archive, the binary, and `init`:

```bash
sudo tar xzf faramir-backup.tgz -C /
sudo faramir init --agent-user <account>
```

`init` adopts what it finds. An existing `age.key` is not reported as `changed` and is never overwritten, and an existing `.sops.yaml` is kept and read back. The accounts, units, modes and group are rebuilt around the key and the ciphertext, and nothing is re-encrypted. The same run imports a store from elsewhere: put the files in place first.

- **The archive is the secret.** Everything under `secrets/` opens with the key beside it, so the archive is worth exactly what the store is.
- **Nothing exports the identity.** `tar` and `cp` already do, and a command for it would be one more command an agent could be induced to run.
- **No command decrypts with a key other than the install's own.** The check that keeps this host a reader reads the key it is handed, so a run pointed at a second identity could take the host's own key out of the rule and reseal the store without it.
