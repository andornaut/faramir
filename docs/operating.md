# Operating an install

| Task                                           | Start here                                                                                 |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------ |
| Check what the broker loaded                   | `faramir status` and `faramir refs`                                                        |
| Diagnose an installation or permission problem | [`sudo faramir doctor`](#checking-an-install)                                              |
| Locate the active configuration                | [How commands select a file](#finding-the-install)                                         |
| Grant project access or remove agent hooks     | [`share`, `enrol` and `unenrol`](#project-access)                                          |
| Store, link or block a credential              | [Choose the right command](integrations.md#where-the-value-lives)                          |
| Apply a change                                 | [When to reload](#when-a-reload-is-needed)                                                 |
| Look up a run by `log_id`                      | [`sudo faramir logs LOG-ID`](#rules-a-command-does-not-state)                              |
| Approve or reject a sudo request               | [Watch for requests](escalation.md#what-happens-when-a-command-runs-sudo)                  |
| Prepare for key loss or host failure           | [Add a reader](#adding-a-reader) and [back up the installation](#backing-up-and-restoring) |

## Checking an install

```bash
sudo faramir doctor
```

`doctor` checks which accounts exist on this host, what they can access and whether the daemons serve what you configured. Other checks can pass even when the broker serves no refs or the client group has unknown members. The table uses the check names from the report.

| Group            | Checks                                                                                                                                                  | What to look for                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Install identity | `config`, `identities`, `client group`, `secrets group`, `secrets`                                                                                      | The installation, accounts and groups must exist. The first two checks stop the run on failure. The remaining checks look for unnecessary group grants and verify that only the keeper has access to the secrets directory. `secrets group` appears only when it differs from the client group.                                                                                                                                                                                                                                                            |
| Daemons          | `sockets`, `unit drop-ins`, `broker`, `version`, `protectproc`, `managed store`                                                                         | Socket units should be listening and enabled. Check for unit overrides in drop-ins, a passing `--check`, matching CLI and broker builds, and `ProtectProc=invisible` on the units. The report shows what the broker loaded. If no managed file matches, the check only warns because `[[secret.link]]` alone can supply all values. If a matching file cannot load, the check fails.                                                                                                                                                                       |
| Store health     | `refused refs`, `shadowed refs`, `linked refs`                                                                                                          | Faramir never injects or redacts values the redactor refused. If two managed files define a ref differently, the broker refuses `run` and `redact`. If a linked file fails to load, its refs are unavailable.                                                                                                                                                                                                                                                                                                                                              |
| Memory           | `memory bounds`, `broker memory`                                                                                                                        | The executor's per-process limit must fit within its cgroup total. The report also compares the broker's memory usage with its limit. Both checks use systemd because the limits depend on the cgroup's own figures.                                                                                                                                                                                                                                                                                                                                       |
| Key material     | `age key`, `agent keys`, `audit log`, `ssh key`                                                                                                         | Only the keeper can read the age key. The executor has only traversal access to the agent account's home. It cannot read or list `~/.ssh`, `~/.config/sops` or `~/.gnupg` there. It can authenticate without being able to read the audit log or SSH keys.                                                                                                                                                                                                                                                                                                 |
| Files            | `config ownership`, `config reach`, `installed files`, `deny patterns`                                                                                  | The operator cannot write to the config, `.sops.yaml`, the binary, `wrap.sh` or the PAM helper. The broker must be able to read the config to reload it. `deny patterns` regenerates the guard's pattern file and compares the rules, ignoring comments. A missing rule leaves a gap in protection and fails the check. An extra rule triggers a warning. The check first compiles every rule because the hook skips invalid rules and a comparison alone would miss them.                                                                                 |
| Sockets          | `keeper socket`, `executor socket`, `broker socket`, and a `policy` check for each of the first two                                                     | Unauthorised accounts cannot open the internal sockets. The operator can open the broker socket. Each `allowed_user` names the broker.                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Linked secrets   | `linked file access`, `linked files`                                                                                                                    | The broker can read each linked file and the executor cannot. The check runs as each account instead of relying on mode bits. The agent's deny rules must block every linked path.                                                                                                                                                                                                                                                                                                                                                                         |
| Blocked paths    | `blocked paths`, `derived paths`                                                                                                                        | The agent's deny rules must block every `[[secret.block]]` path. This check does not test broker enforcement or require the path to exist. A key on an unmounted volume is still a valid entry. For each `derived_from` entry, the check compares the recorded target with the symlink's current target, skipping missing paths. A changed target fails the check, which prints [the command to run](configuration.md#symlink-targets).                                                                                                                    |
| Behaviour        | `brokered command`, `ssh agent`, `redaction`, `known hosts`                                                                                             | A real command should return the redaction token for an injected managed value. The report also checks the SSH relay and counts host keys available to a brokered `ssh`.                                                                                                                                                                                                                                                                                                                                                                                   |
| sops             | `sops config`, `rule coverage`, `recipient drift`                                                                                                       | sops must accept `.sops.yaml`, which must list the keeper's current recipient. Its rule must cover every managed file, and every encrypted file must be sealed to the current recipients.                                                                                                                                                                                                                                                                                                                                                                  |
| Agents           | `agent rules`, `hook reach`, `agent code`, `agent rule drift`, `install rules`, `tree config`, `tree modes`, `agent file ownership`, `codex hook trust` | The report shows whether deny rules are present, absent or in an extension. Each guard registration must cover every tool or file tools may go unguarded. Plugins and hooks must match what `init` writes. Check for obsolete rules from earlier versions and missing account-wide paths (rerun `init` to restore them). Enrolled trees need agent files with the right modes, credentials sections and rules frontmatter in sticky directories. The report flags files the installer would now refuse to write and checks whether Codex trusts its hooks. |
| Sudo and kernel  | `sudo credential`, `sudo grant`, `cgroup delegation`, `ptrace scope`, `user namespaces`                                                                 | [What escalation costs](escalation.md#what-escalation-costs-beyond-the-grant)                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Rotation         | `log rotation`                                                                                                                                          | logrotate is installed and has applied its rule to the broker's audit log.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |

The report uses four statuses: `ok`, `warn`, `failed` and `n/a`. Checks that do not apply to this installation count separately as `n/a` and never count as passes. If the config is missing or cannot load, or an account cannot be resolved, the run stops. The report counts the remaining checks as unasked under `examination`. Every probe has a deadline, so an unresponsive `systemctl` or broker leaves a check unasked without stalling the run.

- **A version mismatch fails the check.** If you installed a new binary without restarting the daemons, other findings describe the installed build while the old one still runs. Run `sudo faramir reload` or rerun `init`. The daemons also refuse requests from another version ([version](protocol.md#version)). An unresponsive broker triggers a warning because `doctor` also works on stopped installations. The `build` field distinguishes builds with identical version strings, including two `dev` builds.

  `init` restarts the daemons if the binary, config file, unit file or broker's SSH key changed since a running daemon started. It compares inode change times, so it detects manual replacements, writes from a failed run, copies with preserved timestamps and repairs to ownership or mode. Stopped services start on demand through their sockets. `init --dry-run` shows which restarts to expect.

- **`agent rules` reads `<config-dir>/enrolled.json`.** A tree can depend on rules stored elsewhere even if the agent has no files in the home directory. Each entry lists all agents enrolled in that tree, so naming one agent preserves the others. If a tree is missing, the check warns and keeps the entry because the tree may be unmounted.
- **`codex hook trust` fails for untrusted hooks.** Codex skips new or changed hooks until you trust them and directs you to `/hooks` at startup. The check compares the trust records in `~/.codex/config.toml` with the identity Codex computes for each hook on disk. If a release changes a trusted definition, you must review it again. In each affected project, open Codex and use `/hooks` to review and trust the account-wide and project hooks separately.
- **`agent rule drift` lists extra rules without deleting them.** Each entry is a bare string or key, so a rule you wrote looks identical to an obsolete faramir rule for the same path. Extra refusals do not weaken protection.
- **Three checks run brokered commands** instead of inspecting mode bits: `ssh agent`, `brokered command` and `redaction`. The last seals a synthetic value into the store, verifies that the output is exactly its token and removes the value. The first two skip the command if a managed file failed to load or two managed files define a ref differently. `brokered command` and `redaction` require root. The `ssh agent` check runs as the agent's account, via `runuser` for root or directly when that account runs `doctor`. Other callers see it as unasked. If `--check` read every managed file but the running broker refuses the command, the check fails. The daemon may have started before the files were written.

**Without sudo**, checks that require another uid appear together at the end as unchecked. A line below the totals gives the count. Since one account cannot test another's access, the report groups those checks into a single `boundaries` line with a count.

**Without the agent's account**, most boundary checks cannot run. `access(2)` returns "no" both for an unknown account and for a correctly enforced restriction. From a root shell or cron, `doctor` tries `$FARAMIR_OPERATOR`, `SUDO_USER`, the calling account and `[server] agent_user` in that order. It rejects root and faramir's service accounts at each step. It marks the checks unasked for lack of an account only if all four sources fail to name one. In that case, `init` has not finished. Use `faramir init --agent-user` to record the account. `doctor` has no such flag.

### Finding the install

`doctor`, `enrol`, `unenrol`, `share`, `uninstall`, `link`, `block`, `vault`, `reader` and `logs` select a configuration file in this order. A missing file at the selected path does not trigger a search for another one.

| Order | Source                                                                                           |
| ----- | ------------------------------------------------------------------------------------------------ |
| 1     | `$FARAMIR_CONFIG`. Set it to a file. A directory is refused.                                     |
| 2     | The file the running broker reports over `$FARAMIR_SOCKET` (default `/run/faramir/broker.sock`). |
| 3     | The broker unit's `[Service]` section and sorted drop-ins, using `Environment=FARAMIR_CONFIG=…`. |

Listings, edits and rule generation use the exact filename. For example, selecting `/srv/faramir/production.toml` leaves a sibling `config.toml` alone. The enrolment record and managed store stay in the selected file's directory. If discovery finds no install, the command normally fails. If the selected file is missing, `doctor` fails its `config` check and `link ls` and `block ls` report the missing file.

Overriding the file path does not prevent a command from contacting the broker. For example, `doctor` records socket states before asking the broker for its version because that request can activate a stopped service.

**Unit discovery** supports quoted assignments, continuations and C-style escapes. Later assignments win. An empty `Environment=` resets earlier assignments. The path must be absolute. Use `%%` for a literal percent. Dynamic systemd specifiers, malformed declarations and unreadable files stop discovery. If the unit gets its path from `EnvironmentFile=`, set `$FARAMIR_CONFIG` explicitly because discovery does not read those files.

| Command           | Special behavior                                                                                                                                                                                                                                                                                                                                     |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `init`            | Ignores the shell's `$FARAMIR_CONFIG` so a variable inherited through `sudo -E` cannot redirect provisioning. An explicit `--config-dir DIR` selects `DIR/config.toml`. Otherwise it uses the broker or unit, falling back to `/etc/faramir/config.toml` only when no install was found. It reports the path before writing unless you request JSON. |
| `uninstall`       | You can resume an interrupted removal even if it already deleted the units. The command uses default paths only if it finds no installation. Other discovery errors stop removal.                                                                                                                                                                    |
| `enrol --dry-run` | Reports on a tree even without an installation and writes nothing.                                                                                                                                                                                                                                                                                   |
| Daemons           | Daemons skip the broker query to avoid activating a competing daemon. This also applies to `faramir broker --check` from a shell. Under systemd the units supply `FARAMIR_CONFIG`.                                                                                                                                                                   |

## The files an install writes into your agent's config

**Faramir replaces its own files in full.** These are the plugins, Pi's extension and Pi Roam's plugin folder and policy file. Root owns the Pi Roam folder and policy file.

**You keep ownership of your files.** Faramir merges only its own keys into an agent's settings file.

- In an enrolled tree, faramir writes Claude Code's machine-specific paths to `.claude/settings.local.json`. It leaves `.claude/settings.json` alone because Claude Code shares `settings.json` with your team. Account-wide rules go to `~/.claude/settings.json`.
- Codex reads `.codex/hooks.json` in the tree for project hooks and the same relative path in the home directory for account-wide hooks.
- Mistral Vibe uses `.vibe/hooks.toml` in the tree and in the agent account's home.
- Git does not ignore these project files by default. Enrolment warns you if no ignore rule covers a file.
- Faramir combines instructions for all enabled harnesses in one shared project block between `<!-- BEGIN faramir: credentials -->` and `<!-- END faramir: credentials -->`. It leaves other project instruction files unchanged.
- Only new files take their owner from the run. Existing files keep their group too, except in a tree where the client group must be able to read the hook file. Faramir sets rules, hooks and plugins to `0640` in a tree. In the home directory it only removes permissions beyond that mode. Existing instruction files keep their mode. Only new files in a rules directory get the frontmatter the agent needs to load them.

Faramir stops before writing if it finds any of these problems:

- **Someone else owns the file.** These commands run as root in directories your agent's account can write to. Root must never edit someone else's file or transfer ownership to you.
- **A symlink has an invalid target.** Faramir follows symlinks to update a dotfiles-managed `CLAUDE.md` or `settings.json` in place. The target must be a regular file you own. In a project it must also be inside the tree, or the tree's group and mode would apply to an external copy.
- **The credentials markers are missing or incomplete.** Faramir refuses a lone marker or an unmarked credentials section that differs from the current instructions. Writing another section would leave conflicting instructions. Restore the markers or delete the section, then rerun the command.
- **Two paths resolve to the same file.** For example, if `~/.codex/hooks.json` points to `~/.gemini/config/hooks.json`, one agent's settings would overwrite the other's in the same run. Give each a separate file.

  Instruction files are the exception because every agent gets the same section. `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md` and the others may all point to one existing file. The shared section stays until `uninstall` removes it. `uninstall` preserves the file and symlinks. In a tree, harnesses share one managed section per physical project instruction file.

These checks run before either command writes agent files, so a refusal leaves those files unchanged. `init` lists every file it refused and stops before handing files to any account. `enrol` stops before sharing the tree. `doctor` runs the same checks under `agent file ownership`.

The credentials section tells the agent to wait for escalation only if escalation is available. `enrol` checks `[sudo] exec_user` to determine this.

A brokered command cannot delete these files because each agent's directory in the tree has the sticky bit set ([modes](layout.md#what-the-modes-decide)). The tree root deliberately lacks that bit so tools can replace lock files by renaming them. A brokered command can therefore rename an agent's directory too, since renaming changes the tree root.

## Operator commands

The tables below show `sudo` where root is required. `doctor` runs fewer checks without root.

### What the guard refuses

**The guard blocks every faramir command that changes the installation or requires root** in the coding agent's shell, with or without sudo. The agent may run:

- `run`, `redact`, `status` and `refs`
- `version`, `help` and `completion`, which do not reach the broker
- `doctor`, `block ls`, `link ls` and `reader ls`, which describe the installation without requiring root. Only `doctor` writes anything, and only as root: its `redaction` check seals a synthetic value into the store and removes it.

The guard and broker distinguish attempts to run an operator command from text that quotes one:

| Input                                                                                                                                                                                                                 | Result                      |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------- |
| The command name (quoted or unquoted) or any path to the binary, with or without `sudo` and its flags                                                                                                                 | Refused                     |
| Any command run as a faramir service account through `sudo -u`, `su` or `runuser`                                                                                                                                     | Refused                     |
| Any `faramir` subcommand run as another account through `su`, `runuser` or `sudo`                                                                                                                                     | Refused                     |
| After `;`, `&&`, `\|\|`, `\|`, `&` or a newline, or invoked by a recognized runner by name or path                                                                                                                    | Refused                     |
| In `$( )`, backticks, `( )`, `{ }` or an `if`, `for` or `while` body                                                                                                                                                  | Refused                     |
| In a script given to a shell with `-c`, to `eval`, to `trap`, to `find -exec` or to a runner that takes one string, such as `su -c`, `env -S`, `watch`, `tmux send-keys` or screen's `stuff`, at any depth of quoting | Refused                     |
| In a heredoc or here-string read directly or through a pipe by a shell, including shells started by `sudo -s` or `su`                                                                                                 | Refused                     |
| Text piped from `echo` or `printf` into a shell, including through `sudo sh`, `bash -s` or another pipeline stage                                                                                                     | Refused                     |
| In a substitution whose output a shell runs: `bash -c "$(...)"`, `bash < <(...)`                                                                                                                                      | Refused                     |
| A command too long or deeply nested to parse in full                                                                                                                                                                  | Refused with an explanation |
| A `grep` or `rg` pattern, a commit message, `echo` or `printf` text that no shell reads, a comment, a heredoc written to a file                                                                                       | Allowed                     |
| `go run ./cmd/faramir ...`                                                                                                                                                                                            | Allowed                     |

The recognized runners are `sudo`, `doas`, `env`, `nohup`, `time`, `command`, `builtin`, `exec`, `xargs`, `stdbuf`, `nice`, `ionice`, `setsid`, `chronic`, `timeout`, `watch`, `script`, `tmux`, `screen`, `su`, `runuser`, `pkexec`, `systemd-run`, `setpriv`, `strace`, `flock`, `parallel` and `trap`. The same scan applies to commands passed to `faramir redact`. For `tmux`, it covers only subcommands that execute commands, such as `send-keys`, `new-window` and `run-shell`. The scan distinguishes the command from the runner's flag values and the command's own arguments. For example, `sudo grep "..."` and `xargs grep "..."` both pass.

The scan has the same limits as [declared command rules](configuration.md#what-each-form-accepts). It cannot resolve names in variables, aliases or functions, or inspect commands inside script files, `make`, `at` or other interpreters such as `python3 -c`. It also misses commands on another host or in a container (`ssh`, `docker exec`) and commands run by unrecognized runners. This is an [accident-prevention check](design.md#three-layers). Operator commands still require root or the operator's account.

The guard blocks `logs` even though it only reads the audit log. It requires root even through the broker. Allowing it would produce a permission error suggesting `sudo`, which the guard also blocks for this command.

### Project access

| Command                               | What it does                                                                                                                                                                                                                       |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sudo faramir share --group NAME DIR` | Grants group access without writing agent settings or an enrolment record. Specify both the group and directory.                                                                                                                   |
| `sudo faramir enrol [DIR]`            | Enrols one working tree. `DIR` defaults to the current working directory.                                                                                                                                                          |
| `sudo faramir unenrol [DIR]`          | Removes every agent's project routing hooks, the marked shared credentials section and the enrolment record. If you specify a missing `DIR`, only its matching record is removed. `DIR` defaults to the current working directory. |
| `sudo faramir unenrol --missing`      | Removes records for all projects confirmed missing. Omit the directory argument.                                                                                                                                                   |

#### `share`

The `DIR` you name gets group rwx and setgid. Non-hidden descendants already readable by the group get group read/write and conditional execute, plus setgid on directories. With ACLs, the owning group's effective read permission determines eligibility. Updating its entry preserves all named users' and groups' effective rights. The command skips hidden entries, private descendants, configured blocked or linked paths, the broker's SSH key and symlinks. It never enters skipped directories. To share a hidden subtree, name it directly. Each file and directory keeps its user owner.

The command checks whether modes or ACLs allow traversal of every ancestor without changing any of them. Like enrolment, it uses the installed config to identify reserved paths and refuses homes, system directories and faramir directories. `--dry-run` writes nothing. `--json` reports changes.

#### `enrol`

Enrolment [shares the tree](layout.md) and writes one credentials section for all enabled harnesses in the canonical project instructions ([layout](layout.md)). For the two agents whose routing hooks also approve rewrites, it registers Claude Code's hook in `.claude/settings.local.json` and Codex's in `.codex/hooks.json`. `init` supplies the account-wide deny rules. Use `--agent` to [select agents](../README.md#supported-agents) and `--client-group` to override the configured group for sharing.

`--dry-run` writes nothing. `--json` prints the report. Sharing visits every path and can take minutes with agent worktrees or `node_modules`. A `working` line reports the count every 5 seconds. Reruns change only unshared paths.

Except on dry runs, enrolment must be able to read the selected configuration file (normally `config.toml`) for the linked and blocked paths. After resolving symlinks, enrolment refuses home directories, `/`, ancestors of homes, system directories such as `/etc`, `/usr` and `/var`, and faramir's own directories.

#### `unenrol`

`--dry-run` writes nothing and `--json` reports changes. Even dry runs require the installed configuration. Project permission rules, global configuration and filesystem sharing stay in place. Start fresh agent sessions after cleanup. [Removal, retention and retry behavior](../README.md#unenrolling-a-project)

#### `unenrol --missing`

The command checks every record before a single guarded update. Lookup errors and dangling symlinks stop the update before any writes. Restore mounts first because an unmounted project appears missing. `init` retains these records. This command never reads or changes project files. It supports `--dry-run` and `--json`, and `changed` remains a boolean.

### Managed secrets

| Command                        | What it does                                                                                                                                                                                                                                                                                                                                                                               |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `sudo faramir vault add NAME`  | Creates a managed file. Give `NAME` relative to the secrets directory. Faramir appends `.sops.yml` and opens a `0600` file on tmpfs to keep plaintext off disk.                                                                                                                                                                                                                            |
| `sudo faramir vault ls`        | Lists each managed file by name, with its ref count, readers and whether it matches the rule. It reads the directory directly without decrypting files, so it can list files the broker refused and explain why. `--json` prints the listing as JSON.                                                                                                                                      |
| `sudo faramir vault rm NAME`   | Lists the refs you will destroy and asks `[y/n]` before removing the file. `--force` skips confirmation but still refuses a file that changed after inspection. The audit record includes the inspected refs and any removal error. `--dry-run` inspects the file without prompting or deleting it. `--json` prints the report.                                                            |
| `sudo faramir vault edit FILE` | Decrypts a managed sops file to a `0600` file on a root-owned tmpfs, opens it for editing and re-encrypts it on save. If re-encryption or writing fails, the error reports that faramir discarded your changes with the tmpfs copy. Specify `FILE` by name, base name or path. Choose the editor with `--editor`, `$VISUAL` or `$EDITOR`. [How the editor is chosen](#choosing-the-editor) |

#### `vault add`

The command opens an empty file in your editor and encrypts what you save. The editor runs as root with access to the plaintext, so only root may write or replace it. Faramir checks the selected `--editor`, `$VISUAL` or `$EDITOR` path. It must be absolute and take no arguments. [How the editor is chosen](#choosing-the-editor). If encryption or writing fails, the error reports that faramir discarded the contents with the temporary file.

Use `--from FILE` to encrypt an existing file instead. Faramir leaves `FILE` in place and warns that it is still cleartext on disk.

`NAME` must exclude terminal control bytes because commands display the name and you use it in the shell. `--dry-run` verifies that the name is valid and the file does not exist. It checks the age key, rule coverage and, when applicable, the editor. It never opens the editor or reads the `--from` file. `--json` prints the report.

#### Concurrent changes to managed files

Creating a vault file never overwrites an existing file. If another command creates a file with the same name while your editor is open, the add fails and leaves that file intact. Faramir uses a hard link to create the final name. This works in an eCryptfs home. On filesystems without hard links, the add fails rather than risk an overwrite.

`vault edit` refuses to save if the file changed while your editor was open, and discards your changes.

Before deleting a file, faramir checks its identity and ciphertext against what it inspected. It refuses to remove unreadable, missing or replaced files. If the ref metadata is malformed, you can still confirm removal without displaying values. `--force` skips the question, never the change check.

Creation, replacement and removal use the same brief advisory lock on the parent directory for the final check and update. Faramir creates no lockfile and holds no lock during confirmation, editing or encryption. This coordinates faramir writers. Privileged tools that ignore the lock can still race them.

### Store readers

| Command                                | What it does                                                                                                                                                                                                                                           |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `sudo faramir reader add KEY`          | Grants a key access to the store. It validates the key, adds it to `<config-dir>/.sops.yaml` and re-encrypts every managed file to match the updated rule. `--dry-run` writes nothing. `--json` prints the report. [What it refuses](#adding-a-reader) |
| `sudo faramir reader rm KEY`           | Removes the key from the rule and re-encrypts the managed files. The key can still decrypt earlier copies of the ciphertext. Use `--dry-run` to preview changes and `--json` for a JSON report.                                                        |
| `faramir reader ls`                    | Lists the store's recipients. You do not need root because `.sops.yaml` contains public keys and no secret values. As root, the text listing also identifies this host's keeper. `--json` prints the list as JSON.                                     |
| `sudo faramir reader reseal [FILE...]` | Re-encrypts all managed files or only the files you name for the current recipients in `<config-dir>/.sops.yaml`. Use it to finish a partial update. `--dry-run` writes nothing. `--json` prints the report.                                           |

### Linked secrets

Managed and linked secrets share a ref namespace, so a ref can keep its name when you move the value between them.

| Command                          | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sudo faramir link add REF FILE` | Reads a secret directly from a file another tool maintains. Use `--type` and `--key` to specify how to read it. Callers request the secret by `REF`, which you can specify with or without the `faramir://` prefix shown by `faramir refs`. The command verifies broker read access without changing permissions, blocks the agent's file tools from accessing the file, writes the entry and reloads. It supports `--dry-run` and `--json`. [Detail](configuration.md#linked-secrets) |
| `sudo faramir link rm REF`       | Removes the link and its deny rule. The redactor stops covering the linked value. File permissions stay unchanged, but the output shows how to revoke group read access with `chmod`. The command supports `--dry-run` and `--json`. [Detail](configuration.md#linked-secrets)                                                                                                                                                                                                         |
| `faramir link ls`                | Lists configured links and shows whether each file exists. `--json` prints the configured entries without the state column. [Detail](configuration.md#linked-secrets)                                                                                                                                                                                                                                                                                                                  |

### Blocked paths and commands

| Command                                       | What it does                                                                                                                                                                                                                                                                                                                                     |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `sudo faramir block add --path PATH`          | Blocks the path for the agent's file tools, its shell and brokered commands that would print the contents. It writes the entry, regenerates the rules and reloads without opening the file, granting access, changing its mode or adding a value to the redactor. It supports `--dry-run` and `--json`. [Detail](configuration.md#blocked-paths) |
| `sudo faramir block add --command COMMAND`    | Blocks a command in both the guard and broker. Enter it as you would type it (`op read`). File tools cannot name commands. [Detail](configuration.md#what-each-form-accepts)                                                                                                                                                                     |
| `sudo faramir block add --strict --path PATH` | Refuses any brokered command that names a listed path. Applies to every `--path` in the request. A command-only request cannot use `--strict`. Agent-side path checks already apply to every mention. `link add` accepts the same flag. [Strict entries](configuration.md#refusing-every-mention-of-an-entry)                                    |
| `sudo faramir block rm --path PATH`           | Removes the entry so `init` stops generating its rule. The entry type matters: use `--command` to remove a command. You can repeat the options as with `add`. The command supports `--dry-run` and `--json`. [Detail](configuration.md#how-the-entries-behave)                                                                                   |
| `faramir block ls`                            | Lists declared blocks by kind and entry, followed by faramir's built-in rules. Limit the listing with `--declared` or `--built-in`. Use `--json` for JSON output. [Detail](configuration.md#blocked-paths)                                                                                                                                       |

### Audit log

| Command                      | What it does                                                                                                                                                                                                                                                                                                                                                                               |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `sudo faramir logs [LOG-ID]` | Shows recent audit records, one per row, with log ID, local time, op, outcome, values replaced and command. Supply an ID for one full record. `--count`/`-n` limits both parsing and output. `--json` prints records instead of rows. `--watch` follows the log across rotations. The command reads only `[audit] log_path`. It accepts no path argument and never searches rotated files. |

### Sudo requests

| Command                         | What it does                                                                                                                                                                                                                                                          |
| ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sudo faramir sudo ls`          | Lists the pending escalation request and exits. The exit status is `0` even if no request is pending, `1` if the broker refused and `69` if it was unreachable. With no requests, stdout is empty by default.                                                         |
| `sudo faramir sudo watch`       | Waits for requests, accepts your answers in that terminal and reports the outcome of each approved run. It runs separately from `ls` because it keeps the terminal open after you answer. [How to run a watcher](escalation.md#what-happens-when-a-command-runs-sudo) |
| `sudo faramir sudo approve ID`  | Approves the specified request. The required ID helps prevent approval of an unseen command.                                                                                                                                                                          |
| `sudo faramir sudo reject [ID]` | Rejects the pending request. The ID is optional because only one request can be pending. If you omit it, the default output shows the rejected request.                                                                                                               |

The four `sudo` commands use two broker operations. `ls` and `watch` request `escalations`. `approve` and `reject` send `answer` with different verdicts. The broker uses `SO_PEERCRED` to restrict `escalations`, `answer` and `escalate` to root, so the coding agent's account cannot answer its own requests. The sudo PAM helper calls `escalate` to determine whether a brokered command can run as root.

### Installation

| Command                  | What it does                                                                                                                                                                                                        |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sudo faramir init`      | Installs faramir or repairs and updates an existing installation. [Installing](installing.md)                                                                                                                       |
| `sudo faramir doctor`    | Checks whether the installation works. As root, it also checks each account's access. [What it checks](#checking-an-install)                                                                                        |
| `sudo faramir reload`    | Stops all three daemons. Socket activation restarts them with the updated config on the next brokered command. [When you need it](#when-a-reload-is-needed)                                                         |
| `sudo faramir uninstall` | First runs the equivalent of `unenrol` for each recorded tree and removes the hooks, plugins and credentials section that `init` added to the agent's home, then removes the broker from the detected installation. |

#### `uninstall`

The hooks and plugins go first because they call the binary about to be removed, and plugins fail closed. Warnings identify missing trees and those that cannot be unenrolled. Missing trees keep their records.

The command lists and preserves:

- the age key, the secrets directory, `.sops.yaml`, the config file, the audit log, the broker's SSH key pair and the enrolment record
- the three service accounts with their homes, and the client group
- each shared tree's group, setgid bits and traversal grants
- each enrolled tree's permission rules and each agent's account-wide deny rules
- the `umask 007` line in the operator's `~/.bashrc`

Deleting the age key would make every managed sops file unreadable.

You can repeat removal. Incomplete cleanup or an unverified service stop causes a nonzero exit, except that failure to clean a tree or home only triggers a warning.

#### `init` in a brokered command

**`init` refuses to run inside a brokered command.** Its final verification checks through the broker that the SSH agent holds a usable key. The outer command already holds the escalation that made it root. A second escalation cannot run until the first ends, so a nested `init` would complete every step only to fail verification. `doctor` reports the nested check as unasked without failing the installation. Use `faramir run -- sudo make <playbook>` for other playbooks, but run the one that installs faramir from your own shell.

### Colour

Colour is on by default when stdout is a terminal. Setting `$NO_COLOR` to any value disables it. Override either default with `--color=always|never`. Every listing and report accepts this flag: `block ls`, `link ls`, `vault ls`, `reader ls`, `logs`, `doctor`, `sudo ls`, `sudo watch` and `sudo reject`. `sudo approve` takes an ID and prints no report, so it does not accept the flag.

Faramir colours its own text and non-secret metadata, including column headings, kinds, states, refs, redaction counts and redaction tokens. It escapes paths, filenames, commands and secret values and leaves them uncoloured. This keeps values distinct from faramir's own text and prevents control characters such as a carriage return in a filename from changing how a row appears. `--json` output never uses colour.

## When a reload is needed

The daemons read their configuration at startup. `sudo faramir reload` checks that the installed configuration loads as the broker account before stopping services. The sockets start the services again on demand. Run `reload` in these cases.

- **You edited the installed configuration by hand.** Faramir does not monitor the file for changes.
- **A `block` or `link` command reported a reload failure after writing its entry.** Until you reload, the broker ignores new blocks, still enforces removed blocks and cannot serve newly linked refs.
- **You repaired a linked file's group or mode yourself.** [Why that needs a restart](configuration.md#keeping-a-link-working).
- **You restored access to the configuration.** If the broker account cannot read it, the reload check fails and the running daemons keep their previous settings. `doctor` checks access.

The next refresh loads new or edited managed sops files without a reload ([why](redaction.md#the-value-set-is-everything-the-keeper-manages)). Skip the reload after a convergence run that found no changes to make. Otherwise you could restart the daemons during a brokered command.

## Rules a command does not state

- **The keeper must be available before the broker starts.** On a cold start, the broker has no values for redaction. If it cannot reach the keeper, it refuses `run` and `redact`. The broker unit lists the keeper socket in `Requires=`. If the keeper becomes unavailable later, the broker retries and [can continue with its current value set](configuration.md#when-the-broker-refuses-to-run-anything).
- **Restart Pi Roam whenever `init` writes its plugin.** Servers read the device policy only at startup. Run `pi-roam restart` for each Pi. Until then, agents run unguarded or with the previous plugin. Restart after `uninstall` too, or the loaded plugin will block every call.
- **Run `init` before enrolling a tree with opencode, Kilo Code or pi.** Their plugins fail closed. If the binary predates support for that agent, the plugin blocks every command in the tree to prevent unredacted output. [What those plugins ask the guard](coding-agents.md#opencode-kilo-code-and-pi).
- **Child environment.** The broker starts with `[command.env]`, adds the SSH agent socket and the configured `FARAMIR_OPERATOR` when available, then injects requested values. The executor supplies its own `HOME` if none was set.
- **Interactive prompts fail rather than hang.** Stdin is `/dev/null` unless you pipe input through `faramir run -i`. The child never gets a controlling terminal. Prompts that fall back to stderr are redacted and recorded. Those written only to `/dev/tty` are lost ([why](redaction.md#why-a-pty-and-not-a-pipe)). A prompt reading piped input consumes the first line instead of waiting for a passphrase. Use non-interactive flags.
- **Brokered command output has a [fixed limit of 256 KiB](configuration.md#what-is-not-a-key-at-all).** The audit record keeps the beginning and end and reports how many bytes it omitted.
- **The audit log rotates weekly** or earlier at 16MB. logrotate keeps 8 compressed copies. The record cap limits individual records only. `doctor` fails when logrotate is not installed, when `/etc/logrotate.d/faramir` is absent or unreadable, or when the rule names a log the broker does not write. It warns when logrotate's state shows the rule has never been applied. Rotating some other way makes `doctor` fail on that host.
- **A command needs an audit start record.** Before execution, the broker checks available space and writes the start record. If either step fails, the broker refuses the command with `no_audit`. If the completion record fails after execution, `audit_failed` preserves the redacted output and actual outcome while the CLI exits nonzero. Verify the command's effects before retrying.
- **The audit log has the same redaction limits as command output.** Faramir replaces [supported renderings](redaction.md#the-pipeline-in-order) of loaded values in output and `argv` before recording them. A value the broker refused or never loaded, or one a command transformed, [can appear in plaintext or in its transformed form](redaction.md#the-audit-log-is-redacted-too).
- **Start and completion records normally share one `log_id`.** Before execution, `run_started` records the command, working directory and refs. At completion, `run` adds the exit code, duration and output. A refusal before execution may have only a `run` record. If the exit status was lost, the record includes `status_unknown` and a substitute code.

  `faramir logs --watch` shows a playbook while it runs. Even a run that never returns leaves a row. `faramir logs <id>` shows the completion record if available, otherwise the start record. Filtering for `op == "run"` excludes start records, so a failed completion write leaves no match.

- **Broker SSH identity.** `init` creates a key pair beside the configuration by default. `--ssh-key` selects another path. A subsequent `init` keeps the configured path unless you override it.
- **A brokered `ssh` defaults to the executor's login.** Without a user, `ssh host` requests `faramir-exec`, which is not a login on the managed host. Specify the login (`ssh deploy@host.example.com`) or, as root, set `User` for each host in `/var/lib/faramir-exec/.ssh/config` under the child's `HOME`. Ansible uses `ansible_user` from the inventory.
- **A brokered `ssh` accepts host keys from `/etc/ssh/ssh_known_hosts` or the executor's own file.** The executor's file starts empty and the command cannot prompt you to add keys. If only your `~/.ssh/known_hosts` trusts the host, verification fails before SSH offers the broker's key. `init --known-hosts PATH` replaces the executor's entire file on each run. Alternatively, use the system-wide file for all accounts. In either file, list each key under the hostname SSH connects to. For ports other than 22, enclose the hostname in brackets and append the port (`[host.example.com]:2222`).

  The import rejects malformed entries, unknown markers, empty host patterns and malformed version-1 hashed names. It checks the base64 key's algorithm envelope and parses known key formats. For future algorithms with an accepted prefix, it validates only the envelope. Support depends on your OpenSSH version. `doctor` counts entries that pass these checks without contacting hosts or authenticating with the keys.

  ```bash
  sudo ssh-keygen -R host.example.com -f /etc/ssh/ssh_known_hosts
  ssh host.example.com 'cat /etc/ssh/ssh_host_*_key.pub' \
    | awk '{print "host.example.com", $1, $2}' \
    | sudo tee -a /etc/ssh/ssh_known_hosts
  ```

  Removing the old entries first lets you repeat the procedure. Include every key type the host offers because SSH negotiates the algorithm for each connection. [ansible-ctrl's faramir role](https://github.com/andornaut/ansible-ctrl/blob/main/roles/faramir/tasks/ssh.yml) does this across a fleet.

- **Encrypt the disk.** LUKS on the root filesystem covers the age key, the secrets, the audit log and swap at once.

## What a record is

The agent controls the command, working directory and output. Faramir therefore enforces these limits when it builds each record:

- Each record fits on one line. The cap counts encoded bytes. In JSON, `<`, `>`, `&` and every control character except newline, carriage return and tab each take six bytes.
- Appends are exclusive and all-or-nothing. Faramir rolls back short writes so a partial line cannot corrupt the next record.
- Each new `log_id` is distinct. It combines the second of creation, the writer's nonce and an increasing counter. The fourteen characters contain no readable timestamp. Each record has a separate time field.

## Choosing the editor

`vault add` and `vault edit` run the editor as root with access to plaintext. Only root may change the editor. Faramir checks candidates in this order:

| Source            | How faramir selects the editor                                                                               |
| ----------------- | ------------------------------------------------------------------------------------------------------------ |
| `--editor PATH`   | Use this path for one run.                                                                                   |
| `$VISUAL`         | Use the invoking shell's setting if `sudo` preserved it.                                                     |
| `$EDITOR`         | Check the invoking shell's setting after `$VISUAL`, if preserved.                                            |
| the built-in list | Use the first candidate that passes: `/usr/bin/vim`, `/usr/bin/vi`, `/bin/vi`, `/usr/bin/nano`, `/bin/nano`. |

If the editor named by `--editor`, `$VISUAL` or `$EDITOR` fails a check, faramir stops instead of trying the next source. Otherwise it could silently open the store in an editor you did not choose.

- **Specify an absolute path without arguments or spaces.** For example, `vim -u /somewhere/vimrc` is a common `$EDITOR` setting. The `-u` option tells vim to run startup commands from a file. Accepting that argument would let a script run as root without an ownership check.
- **Faramir resolves symlinks first and runs the resolved path.** On Debian, `/usr/bin/vi` is an alternatives symlink. Checking the link's owner tells you nothing about the target's owner.
- **Root must own the binary and every directory above it up to `/`. Only root may write to them.** Write access to a directory lets someone replace its contents. Write access to its parent lets them replace the directory itself.
- **The editor receives a fixed set of environment variables:** `PATH`, `TERM`, `LANG` and `HOME`. The home directory is the `0700` directory on tmpfs that holds the plaintext. This prevents a root-owned editor from reading someone else's `.vimrc`.

**`sudo` drops `$VISUAL` and `$EDITOR` unless sudoers preserves them.** The default `env_keep` omits both, and sudo itself reads them only for `sudoedit`. With the default settings, `sudo faramir vault edit` sees both as empty and uses the built-in list. The variables take effect if you are already root or `env_keep` includes them.

## Adding a reader

A reader is an age recipient or SSH public key listed in `.sops.yaml`. Its private key can decrypt the managed store. Initially, `init` seals the store only to the keeper's key, generated on this host. It writes `.sops.yaml` once. Later runs read the file and report its readers as `age_recipients` without ever changing them. `faramir vault edit` re-encrypts each file for its existing readers, so an edit cannot apply a changed rule or drop a reader.

You can grant a second key access at any time by running this command as root:

```bash
sudo faramir reader add age1hwvv...    # the rule and the ciphertext together
```

You can use another operator's key, a key generated by `init` on another host or one held by a plugin. To generate a new key, run `age-keygen -o FILE` on the machine that will hold it.

A second reader and a backup cover different losses, and neither replaces the other. The second reader keeps the _values_ readable if you lose this host's key. The [archive below](#backing-up-and-restoring) lets you rebuild _this host_.

`reader add` validates the key, edits the rule and verifies that the keeper remains a reader. It then writes the rule and re-encrypts every managed value for the new list, preserving file ownership and modes. `--dry-run` reports the proposed rule change and affected files without writing anything.

- **One command updates both the rule and the ciphertext.** Changing only the rule can succeed while leaving existing files sealed to the old list. New files use the new list, so the new reader may discover the mismatch only when trying to decrypt an older file.
- **Faramir checks the key before writing anything.** If you supply an identity (private key) instead of a recipient, faramir identifies the mistake and refuses it. Every account on the host can read `.sops.yaml` because its mode is `0644`. Treat any identity written there as disclosed and rotate it. `sudo faramir doctor` checks the file for the same mistake under `sops config`.
- **Faramir rejects a rule that drops the keeper's key before decrypting anything.** Such a rule would leave secrets that nothing on the host can open.
- **Removing a reader cannot revoke access to existing copies.** Assume the reader has seen everything that key could decrypt.
- **Run `reader reseal` if you changed `.sops.yaml` another way.** Root can edit the file directly. `reseal` re-encrypts the store to match the current rule.
- **`doctor` reports mismatches under `recipient drift`.** This lets you find them before decryption fails.
- **Faramir rejects `.sops.yaml` files with multiple creation rules.** Recipients would depend on which `path_regex` a file matches. The rule count is independent of key order, flow style and whether `age:` is a string or list. Run `sops updatekeys` on each file because only sops can determine which rule applies.
- **Faramir also rejects rules that split the data key.** `shamir_threshold` requires N key groups together. Re-encrypting to a single list would let any one of them decrypt the file.
- **The rule file is always `<config-dir>/.sops.yaml`.** No flag selects a different rule file. Both commands pass this file to sops and check the managed file's actual path rather than the temporary plaintext copy on tmpfs. Otherwise sops would search upwards from the working directory, which the coding agent may control. An `unencrypted_regex` in a rule there could cause sops to write managed values in plaintext. Use `$FARAMIR_CONFIG` to select a different installation as a whole. If the rule file is missing, `edit` uses the sops defaults. `reseal` stops because it needs the file to identify recipients.
- **Faramir cannot write back a file outside the creation rule.** `edit` checks coverage before opening the editor so you never lose work to this refusal. `doctor` checks every managed file under `rule coverage`. A file can fall outside the rule only if you narrowed it or the store contains a file that does not match the supplied `*.sops.yml` rule.

## Backing up and restoring

Back up the entire [config directory](#finding-the-install). A full restore needs the age key, creation rule and ciphertext together. These commands assume the default directory, `/etc/faramir`.

```bash
sudo tar czf faramir-backup.tgz -C / etc/faramir
```

To rebuild a lost host, install the binary, extract the archive and run `init` with the operator's account name. For a custom directory, check [how `init` selects the config file](#finding-the-install) before running it. Include `--allow-sudo` if you intend to restore the [sudo grant](escalation.md#the-decision-is-made-at-init-per-host).

```bash
sudo tar xzf faramir-backup.tgz -C /
sudo faramir init --agent-user <account>
```

`init` never overwrites an existing `age.key`. It reports the key as `changed` only if it repairs ownership or permissions. It reads and preserves any existing `.sops.yaml` and restores the accounts, units, modes and group without re-encrypting anything. To import a store from another host, put its files in place before running the same command.

- **Protect the archive as carefully as the store.** It contains the key that decrypts everything under `secrets/`.
- **Faramir has no command to export the identity.** `tar` and `cp` already copy it. An export command would give an agent another way to disclose it if prompted.
- **Commands decrypt only with this installation's own key.** Faramir uses that key to verify that the host remains a reader. If you could supply a different identity, the check could pass while removing the host's key from the rule and resealing the store without it.
