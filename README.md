# faramir

[![CI](https://github.com/andornaut/faramir/actions/workflows/test.yml/badge.svg)](https://github.com/andornaut/faramir/actions/workflows/test.yml)
[![Release](https://img.shields.io/github/v/release/andornaut/faramir)](https://github.com/andornaut/faramir/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/license/MIT)

Faramir is a secrets broker for AI coding agents. It runs commands that need credentials under a separate uid, supplies the values through the environment and redacts the output before the agent sees it.

```console
$ faramir run --env ROUTER_PW=faramir://home/router/admin -- printenv ROUTER_PW
«SECRET:home/router/admin»
faramir run: redacted «SECRET:home/router/admin»×1; log_id=w5vq7dbf00002c
```

> [!IMPORTANT]
> **Each host supports one installation for one operator.** The broker treats every member of the client group as the same caller. They share one set of values, one SSH key, one executor uid and the same `agent_user` in every brokered command's environment. A second operator needs a second host.

## Supported agents

The guard blocks declared paths and commands for every agent. With routing enabled, it wraps shell commands so the broker can redact their output. Commands still run as your regular user. Use `faramir run` to run a command under the executor uid for managed credentials, SSH access or approved sudo.

**Enrolling a tree disables Bash permission prompts in Claude Code and Codex.** Both agents treat the hook's decision as final, so a hook that rewrites a command must also approve it. Bash then runs every command outside the deny list without prompting. `faramir init` installs a deny-only hook in your home. Run `faramir enrol` to install the routing hook only in trees where you accept this change.

| Agent                                                             | Registered in                                                                                                                                                                                         | Enrolment cost                                                                                                                                                                                 |
| ----------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Antigravity CLI](https://antigravity.google/docs/cli/) (`agy`)   | `PreToolUse` hook in `~/.gemini/config/hooks.json`; deny rules in `~/.gemini/antigravity-cli/settings.json`; credentials section in the tree's `AGENTS.md` and `~/.gemini/GEMINI.md`                  | None. The CLI checks permissions on the rewritten command. The hook cannot grant approval, so the same prompts still appear. [What a wrapped command costs](docs/coding-agents.md#antigravity) |
| [Antigravity IDE](https://antigravity.google/)                    | The same hook and files. The IDE lacks an account-wide rule file, so the hook enforces restrictions on file tools.                                                                                    | None                                                                                                                                                                                           |
| [Claude Code](https://claude.com/product/claude-code)             | Deny rules and a deny-only `PreToolUse` hook in `~/.claude/settings.json`; in the tree, the routing hook in `.claude/settings.local.json` and a shared credentials section in `AGENTS.md`             | Bash runs without prompts in enrolled trees. The deny list covers only credential disclosure and commands acting on the install. [Cost per permission mode](docs/coding-agents.md#claude-code) |
| [Codex](https://developers.openai.com/codex/cli/)                 | A deny-only `PreToolUse` hook in `~/.codex/hooks.json`; in the tree, the routing hook in `.codex/hooks.json` and a credentials section in `AGENTS.md`                                                 | With approvals enabled, Codex behaves like Claude Code. Codex has no path rule file, so only the hook blocks file tools, including `apply_patch`.                                              |
| [Kilo Code](https://kilo.ai/)                                     | [`tool.execute.before` plugin](https://kilo.ai/docs/automate/extending/plugins) in `~/.config/kilo/plugin/`, loaded by the CLI and the VS Code extension; deny patterns in `~/.config/kilo/kilo.json` | None. A plugin cannot grant approval.                                                                                                                                                          |
| [Mistral Vibe](https://docs.mistral.ai/vibe/code/cli) (`mistral`) | Deny-only hook in `~/.vibe/hooks.toml`, routing hook in the project's `.vibe/hooks.toml`, and credentials sections in the home and project `AGENTS.md` files                                          | Vibe still applies its approval policy. Routing requires a trusted project. [Setup and verification](docs/coding-agents.md#mistral-vibe)                                                       |
| [opencode](https://open-code.ai/)                                 | [The same plugin API](https://open-code.ai/en/docs/plugins) in `~/.config/opencode/plugin/`; deny patterns in `~/.config/opencode/opencode.json`                                                      | Same as Kilo Code                                                                                                                                                                              |
| [Pi](https://pi.dev/)                                             | [`tool_call` extension](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/extensions.md) in `~/.pi/agent/extensions/`                                                         | None. Pi loads the extension from your home for every project, even untrusted ones.                                                                                                            |
| [Pi Roam](https://pi.dev/) (`pi-roam`)                            | Device policy `/etc/pi/pi.d/faramir.json` requires the plugin on every local Pi Roam server. The credentials section is in `~/.config/pi/AGENTS.md`.                                                  | None. The plugin grants no approvals. [Setup and limits](docs/coding-agents.md#pi-roam)                                                                                                        |

Use `--agent` to select agents. You can repeat it with both `init` and `enrol`:

- Valid names are `agy`, `antigravity`, `claude`, `codex`, `kilocode`, `mistral`, `opencode`, `pi` and `pi-roam`. Use `agy` for the Antigravity CLI and `antigravity` for the IDE. They share one enrolment per tree, so either name writes the same files.
- The default, `auto`, selects agents already present. `init` checks your home and `enrol` checks the tree. Both look in your home for Codex and Pi Roam because no project files identify them.
- Naming an agent configures it even if it is absent. You can combine names with `auto`: `--agent auto --agent pi` means "whatever is installed, plus pi".

Faramir blocks declared paths for every agent through a hook, plugin or extension. Claude Code and the Antigravity CLI also enforce path rules in the operator's own rule file. These checks are independent: disabling the hook leaves the file rules in effect. The other agents cannot enforce path restrictions through a rule file:

- Pi, Pi Roam, Mistral Vibe and the Antigravity IDE have no rule file the installer can write.
- Codex's `.rules` files control command execution and cannot specify paths.
- In opencode and Kilo Code, `deny` entries prompt for approval. Autonomous runs approve them.

Faramir explains what the rules block and why in [the instructions file each agent reads for every project](docs/layout.md). See [docs/coding-agents.md](docs/coding-agents.md#what-each-agent-gets) for a feature comparison and how each agent's hook API affects command rewriting.

> [!NOTE]
> **Antigravity enforces the rules even in unenrolled trees.** [Its `PreToolUse` hook](https://antigravity.google/docs/hooks) returns `overwrite`. Antigravity performs a shallow merge into the tool call's arguments and runs the resulting command, routing output through the broker for redaction. The hook also blocks file tools that name key material. The IDE relies on the hook because it stores permission lists internally, beyond the installer's reach. The CLI uses both the hook and a rule file.
>
> `faramir init` installs the hook in `~/.gemini/config/hooks.json`. The CLI and IDE both read it for every workspace. No hook goes into the tree.
>
> Enrolment writes a shared credentials section to the tree's `AGENTS.md`. As `enrol` explains, tree customizations take effect only after Antigravity opens the tree as a project. The hook works independently.

Codex needs two things from you before any of this applies.

> [!IMPORTANT]
> **For Codex, you must trust the hooks and disable its sandbox.** Codex skips new or changed hooks you haven't trusted and prints a startup warning directing you to `/hooks`. In each affected project, open `/hooks` in Codex, review the hooks and trust them. Review them again whenever their definitions change. Both installation and enrolment print reminders until Codex trusts every hook they wrote.
>
> Run Codex without its sandbox (`codex --dangerously-bypass-approvals-and-sandbox`). The sandbox blocks access to the broker socket, so the wrapper fails closed and withholds every command's output instead of redacting it. See [coding-agents.md](docs/coding-agents.md#codex).

## What it protects against

> [!IMPORTANT]
> The broker redacts managed values from command output. It does not contain a compromised agent.

**Redaction covers supported renderings of loaded values in output the broker processes.** Separate uids and file modes restrict direct access to key material. Hooks block matching references to declared paths regardless of model instructions. Deliberate transformations fall outside this guarantee. Only Pi Roam redacts text in file tool results.

### Prevented

| Failure                                                                                    | How                                                                                                                                                                                        |
| ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Accidental disclosure.** `printenv`, a vault read, `-vvv`, a `debug: var=` task          | Only root and the owning service accounts can read the age and broker SSH key files. The agent and unprivileged executor cannot. The broker redacts managed values in output it processes. |
| **Passive discovery.** Reading an age key, an SSH key, or a daemon's `/proc/<pid>/environ` | Separate uids and `ProtectProc=invisible` protect against the agent. Two brokered commands share one uid and can read each other.                                                          |
| **Casual prompt injection.** Instructions to print or exfiltrate credentials               | The broker injects values into the executor's environment and redacts the output it processes.                                                                                             |
| **Master key loss.** The master key decrypts every managed file                            | The keeper's uid runs only sops. No brokered command can read the key, access the keeper's socket or receive the key in its environment.                                                   |

### Not prevented

| Failure                                                                                                                  | Why                                                                                                                                                                                        |
| ------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Adversarial exfiltration.** Transforming a value (`\| rev`, `\| sha256sum`) defeats redaction                          | The child chooses the encoding of its own output, so no matcher can be complete                                                                                                            |
| **Executor privileges.** A brokered command can run anything the executor's uid permits                                  | There is no command allowlist. With `--allow-sudo`, a command may also _request_ root access. A human decides each request.                                                                |
| **Root persistence by the _approved_ command**                                                                           | The same privileges allow host configuration and backdoor installation. The broker serialises approved runs so a _second, unapproved_ command cannot use that approval.                    |
| **Access to every managed value.** `env_refs` limits only what goes into one command's environment                       | The executor belongs to the client group. A brokered command can therefore ask the broker to inject any ref into a second command. The broker still redacts output that passes through it. |
| **Network egress**                                                                                                       | Faramir does not restrict egress with iptables, namespaces or a proxy allowlist.                                                                                                           |
| **Anything at rest**                                                                                                     | Uid boundaries apply only while the machine runs. Use full-disk encryption. `--allow-sudo` creates no credential that someone could recover from a stolen disk to run sudo here.           |
| **Unenrolled trees.** The value set is global                                                                            | A command in an unenrolled tree can print a managed value without redaction.                                                                                                               |
| **Credentials Faramir does not manage.** Examples include an SSH private key, a `.pem`, a `.env` or `~/.aws/credentials` | The default deny rules cover only this installation's paths. External credentials remain accessible unless you declare them with [`faramir block`](docs/configuration.md#blocked-paths).   |

## How it works

The daemons and the guard are subcommands of one binary. Each daemon runs under its own uid in a systemd unit. The agent uses the same binary to contact the broker. No server registration or per-project installation is required.

| uid              | Runs                               | Holds                                                                           |
| ---------------- | ---------------------------------- | ------------------------------------------------------------------------------- |
| you              | the coding agent and `faramir run` | nothing secret                                                                  |
| `faramir-broker` | `faramir broker`                   | plaintext values in memory, SSH keys and, with `--allow-sudo`, pending requests |
| `faramir-exec`   | `faramir exec`                     | nothing                                                                         |
| `faramir-keeper` | `faramir keeper` and only sops     | the age master key                                                              |

The broker handles a request in five steps:

1. The client sends a ref to `/run/faramir/broker.sock`, never a value. `cmd` is an array. There is no command allowlist.
2. The broker requests values over a socket only it can open. The keeper runs sops and returns the values. The key stays with the keeper's uid.
3. The broker creates a PTY and passes its slave end to the executor over `/run/faramir/exec.sock`. The executor forks the command as `faramir-exec` with the value in its environment, never in `argv`.
4. The broker reads output from its end of the PTY and replaces every managed secret with `«SECRET:ref»` before sending any output to the agent.
5. The audit log records the run using tokens for secrets. Only the broker and root can read it. As the operator, use `sudo faramir logs`.

The broker keeps **SSH keys** in its own `ssh-agent`. The child gets only `SSH_AUTH_SOCK`, so it can authenticate but cannot read a key. The broker relays only `REQUEST_IDENTITIES` and `SIGN_REQUEST`. A brokered command may forward the relay with `ssh -A`.

**Sudo is disabled by default.** [Enabling it](#allowing-sudo-on-the-controller) creates no credential.

### Redaction

- The broker redacts **every managed secret**, even if a host prints a credential the command never received. A `[[secret.link]]` entry adds a credential another tool owns by reading it from that tool's storage.
- Child processes run on a PTY so programs behave normally, but they have no controlling terminal. They cannot open `/dev/tty`, so prompts intended for it fall back to stderr, which the redactor reads. The PTY merges stdout and stderr.
- The redactor strips ANSI escapes before matching. It recognizes base64, base32, hex, URL, JSON and shell quoting. A streaming overlap buffer catches values split across reads.
- Tokens are stable, so the model can reason about a secret across turns.
- The broker refuses to load values shorter than `[secret] min_length` because they would match parts of ordinary words. It also refuses values of 16 KiB or more because matching them is too costly. The redaction set excludes the age key, which no child can obtain. `--allow-sudo` adds nothing because escalation creates no credential.

See [docs/redaction.md](docs/redaction.md) for details.

### The audit log

The audit log records command attempts: what was requested, which refs were used, and the outcome. It stores tokens in place of values. Only the broker and root can read the log, and logrotate limits its size.

- An accepted command normally has two records with the same `log_id`: `run_started` before execution and `run` at completion. A request refused before execution may have only a `run` record.
- If the broker cannot write to the log or record the start, it returns `no_audit` without running the command. There may be no audit record. If recording completion fails, the broker returns `audit_failed` with the command's output and outcome, and the CLI exits nonzero. Check what the command changed before retrying.

See [docs/operating.md](docs/operating.md) for what a record contains and the rules a command does not state.

## Installation

Faramir requires [systemd](https://systemd.io/) and [sops](https://github.com/getsops/sops). If `init` creates a new age key, you need SOPS 3.12.1 or newer. Building from source requires Docker. The static binary needs no interpreter on the host.

The agent's session needs a private `XDG_RUNTIME_DIR` to store captured output before redaction. If the hook cannot store it there safely, it refuses every Bash command to prevent other accounts from reading the output.

### Pre-compiled binary

The [releases page](https://github.com/andornaut/faramir/releases) has archives for each tagged version and a `dev` release rebuilt on every push to `main`. Faramir runs only on Linux because the broker reads peer credentials with `SO_PEERCRED` and the executor allocates PTYs with `TIOCGPTN`.

| Platform     | Asset                         |
| ------------ | ----------------------------- |
| Linux x86_64 | `faramir_linux_x86_64.tar.gz` |
| Linux arm64  | `faramir_linux_arm64.tar.gz`  |

Extract only the binary from the archive, which also contains `LICENSE` and `README.md`. Run `init` directly from the extracted binary to install it:

```bash
tar -xzf faramir_linux_x86_64.tar.gz faramir
sudo ./faramir init
```

### Compile from source

```bash
make build
sudo ./bin/faramir init
```

### What init does

`init` creates the accounts and groups, generates the age key and installs the binary, deny list and docs. It renders the config and systemd units and starts the sockets.

To upgrade, run the same command again. It is idempotent and keeps adopted settings unless you override them. **Omitting `--allow-sudo` removes the sudo grant and notifier.** See [docs/installing.md](docs/installing.md) for all flags, which settings carry over and where you can put the config directory.

## Getting Started

1. **Install and provision the host** from [an archive](#pre-compiled-binary) or [a build](#compile-from-source). Both examples run [`init`](#what-init-does), which installs the binary in `/usr/local/bin`. See [all installation flags](docs/installing.md).
2. **Log out and back in.** `init` adds you to the group that can access the broker socket. Existing sessions retain their old group memberships.
3. **Check the installation** with `sudo faramir doctor`. As root, it also reports what each account can access. Without root, it marks [checks](docs/operating.md#checking-an-install) it cannot perform as unasked rather than passing.
4. **[Declare what this machine should block](#declaring-blocked-paths-and-commands).** A fresh installation blocks only its own files. Your agent can still read your SSH key until you declare it.
5. **[Store a value](#onboarding-a-project)** with `sudo faramir vault add svc`. The broker makes the `token` field in the `svc` document available as `faramir://svc/token`.
6. **Enrol a tree if you want agent setup** with `sudo faramir enrol <tree>`. Enrolment configures routing and shares filesystem access. You can also [share access alone](#onboarding-a-project). Broker commands work without enrolment.
7. **Run a command.** Use `faramir refs` to list available refs and `faramir run` to inject a value:

```bash
faramir refs
faramir run --env TOKEN=faramir://svc/token -- printenv TOKEN   # -> «SECRET:svc/token»
```

### Declaring blocked paths and commands

**A fresh installation blocks only Faramir's own files**: `<config-dir>`, the managed store, `/var/log/faramir`, `/usr/local/libexec/faramir` and the three service accounts' directories. To block your agent's access to `~/.ssh`, `~/.gnupg` and `~/.aws/credentials`, you must declare them.

This example is deliberately broad. Remove entries that do not apply to this machine and add any that are missing.

```bash
sudo faramir block add \
    --path ~/.ssh --path ~/.gnupg --path ~/.aws \
    --path ~/.config/sops/age --path ~/.age \
    --path ~/.local/share/keyrings --path ~/.netrc \
    --command 'op read' --command 'pass show'
```

You can combine `--path` and `--command` in one command. Bare arguments are rejected, even for paths.

| Form        | Blocks                                                      | Matched against                                                      |
| ----------- | ----------------------------------------------------------- | -------------------------------------------------------------------- |
| `--path`    | one file or directory on this host, and everything under it | the path as written, so it must be absolute and in its shortest form |
| `--command` | a command as you would type it                              | the start of a command, so `grep` can search for its name            |

Command rules distinguish literal arguments from scripts passed to a shell. See [what each form accepts](docs/configuration.md#what-each-form-accepts).

**Block the whole directory.** `--path ~/.ssh` covers every key under it, including keys named `identity` and those referenced by `IdentityFile`. A list of filenames protects only the keys you list.

**Faramir records both the symlink and its target.** Rules match the path a command uses. Blocking only `~/.config/app/config.json` would leave a symlinked config readable at its path in your dotfiles checkout. `block add` resolves the link and records its target separately. Run `block rm` on the declared path to remove both entries.

**Path rules apply to the agent's file tools and shell. Command rules apply only to the shell.** The broker uses the same entries to prevent brokered commands from printing declared files. It also refuses any command that names one of Faramir's own directories because an approved escalation runs as root and can bypass file modes.

**The agent's shell refuses any command that names a declared path.** For paths you declare, the [broker's default rule](docs/configuration.md#the-brokered-route) blocks only commands that would print the file. A brokered command may still move or overwrite it. The broker must allow commands to use credentials, and no list can cover every program that reads a credential without printing it. Use `--strict` to apply the shell's rule to brokered commands too:

```bash
sudo faramir block add --path ~/.private --strict
```

This blocks `ls` and `chmod` as well as `cat`, so brokered commands cannot rotate the file. Strict mode is off by default. Leave it off for keys that need rotation.

`faramir block ls` lists all active rules, including Faramir's own. It runs without root, as do `reader ls`, `link ls` and `doctor`. The last command gives a less detailed report without root.

`block add` and `block rm` are idempotent, so a configuration manager can declare the whole list on every run. Use `--dry-run` to preview changes and `--json` to report them. See [what each rule matches and the effects of broad rules](docs/configuration.md#blocked-paths).

## Usage

### Onboarding a project

1. **Store the values in a separate file for each consumer.** `sudo faramir vault add NAME` creates `NAME.sops.yml` in the secrets directory. Faramir opens a `0600` file on tmpfs in an editor so plaintext stays off disk. The editor runs as root with access to decrypted values, so you must use a program that only root can modify. To [choose an editor](docs/operating.md#choosing-the-editor), set `--editor`, `$VISUAL` or `$EDITOR` to an absolute path without arguments. The broker loads the file on the next refresh without restarting. If another tool owns a credential, [link it](docs/integrations.md#linking-a-credential-another-tool-owns) instead of copying it.
2. **Have the project read each credential from an environment variable** rather than a file or a vault of its own. Most tools already work this way; Ansible needs `lookup('env', 'NAME')`.
3. **Save the refs in a file beside the project.** Use [either supported format](docs/integrations.md#onboarding-in-three-steps), one ref per line. Never put values in this file.
4. **Run `cd <tree> && sudo faramir enrol`.** This shares the tree so you can [run brokered commands](#running-commands) there. It adds a credentials section to the [project instructions file](docs/layout.md) and registers the project routing hook for Claude Code, Codex and Mistral Vibe.

Broker commands work without enrolment. To grant filesystem access alone,
run `sudo faramir share --group NAME DIR`. This grants the group read, write
and traversal permissions on the directory and sets its setgid bit. It writes
no agent configuration or enrolment record. Use `--dry-run` to preview changes
without writing and `--json` to report them.

Only non-hidden descendants that the group can already read are shared.
Hidden entries, private files and directories, configured blocked or linked paths,
the broker's SSH key and symlinks remain untouched. User ownership stays the
same. Existing ACLs grant the owning group the requested access while preserving
every named user's and group's effective permissions.

Specify only the source, dependency or build subtree the command needs.
If it needs a hidden subtree, name that subtree directly. Ancestors must
already permit traversal. Even with group access, the [executor's service sandbox](docs/layout.md#sharing-a-working-tree)
may prevent writes.

See [docs/integrations.md](docs/integrations.md) for tool recipes, `faramir link` types and selectors, SSH keys and a worked Ansible example.

### Unenrolling a project

Run `sudo faramir unenrol [DIR]` to remove every agent's project routing hooks,
the marked project credentials section and the enrolment record. `DIR` defaults
to the current working directory. `--dry-run` reports changes without writing;
`--json` prints the report. You can safely repeat the command even after a
partial cleanup. It checks known project routing files even if no enrolment
record exists. Once the record is gone, `init` stops maintaining the tree.
`sudo faramir uninstall` unenrols every recorded tree the same way before it
removes the binary.

If you specify a nonexistent `DIR`, the command removes only its matching
enrolment record. To remove records for all confirmed missing projects,
run `sudo faramir unenrol --missing`.
This flag accepts no directory and supports `--dry-run` and `--json`. The JSON
report keeps `changed` as a boolean and adds `bulk`, `record_only` and
`missing_records` for record-only cleanup. An empty scan changes nothing.

**Restore any missing mounts before cleanup.** An unmounted tree can look like
a deleted one. Unlike `init`, which retains records for missing trees, this
command removes them once it confirms the paths do not exist. Permission errors,
other lookup failures and dangling symlinks stop cleanup without rewriting the
record. Relative paths and existing symlink ancestors resolve to the recorded
canonical path. The command rechecks every missing path before a single guarded
update. Other filesystem changes are not atomic with the record write.

Unenrolment preserves unrelated hooks, settings and user text, as well as global
hooks, deny rules, instructions and other project instruction files. It keeps
project permission rules because identical rules may predate enrolment.
You must repair malformed managed markers or project hook JSON before cleanup
can proceed.

**Unenrolment does not revoke access to the tree or broker.** Enrolment does
not save previous permissions, so ownership, groups, modes (including setgid
and sticky bits) and traversal grants stay unchanged. Start fresh agent sessions
afterwards because existing sessions may retain project hooks and instructions.
Review changed hooks in the agent when prompted.

### Running commands

```bash
faramir status                          # config path, sources, ref count
faramir refs                            # ref names, never values
faramir run --env NAME=faramir://ref -- CMD
faramir run --env-file deploy.env -- ansible-playbook site.yml
faramir run --quiet -C ~/src/project -t 120 -- CMD
kubectl get secret -o yaml | faramir redact
faramir redact -- ./deploy.sh
```

| `faramir run`              | Effect                                                                                                                                                                                                                                                                                                                                 |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--env NAME=faramir://ref` | Repeat for each secret. A bare `NAME` means `faramir://NAME`.                                                                                                                                                                                                                                                                          |
| `--env-file FILE`          | Use one `NAME=faramir://ref` per line, or a bare `NAME` for `faramir://NAME`. A `#` starts a comment at the beginning of a line or after whitespace.                                                                                                                                                                                   |
| `--stdin`/`-i`             | Send piped input to the command. Input over 128 KiB is rejected in full. For larger inputs, use a file the command opens itself.                                                                                                                                                                                                       |
| `--quiet`                  | Suppress the redaction summary on stderr and the `log_id` for a command that ran. The CLI still prints the `log_id` for refused requests, the reason for any `sudo` refusal and all notices about altered output, including truncation.                                                                                                |
| `--cwd`/`-C`               | Set the working directory. The caller's directory is the default and the base for relative paths.                                                                                                                                                                                                                                      |
| `--timeout`/`-t`           | Set how long the broker waits before killing the command. Use whole seconds, either as a duration (`90s`, `5m`) or a bare number. The default is `[command] timeout_sec` and the maximum is `max_timeout_sec`.                                                                                                                         |
| `--json`                   | Print the broker's response as JSON. `sudo ls --json` prints the questions instead. All commands that contact the broker accept this flag except `redact`, which prints redacted text, and `sudo watch`, which takes answers at a terminal. For `status`, `output` contains the status document as a JSON object rather than a string. |

- Without `--stdin`, `faramir run` rejects piped input and leaves other standard input untouched. A `while read ... done < hosts.txt` loop or an `ssh host 'faramir run …'` session keeps its input. An empty anonymous pipe is accepted once all writers have closed it, as can happen when a program starts `faramir run` as a subprocess. A named FIFO is always rejected without the flag because another writer could reopen it.
- Flags after the program name belong to the program. Parsing stops at the first non-flag word, so `--` works but is not required.
- `--env` and `--env-file` reject literal values and invalid environment variable names. You cannot assign different refs to the same name within a file, across files or across `--env` flags. Bare names and explicit mappings count as the same name. `--env` still overrides `--env-file`. Errors identify the file and line without ever showing the offending value. A bare name must be valid both as a variable name and as a ref that a store can hold.
- **Both forms of `faramir redact` write only redacted output.** If redaction fails, the command withholds the affected chunk, stops the stream and exits nonzero. With `-- CMD`, a failed child's exit status takes precedence. Otherwise the status is `69` if the broker was unreachable and `1` for any other failure. Already redacted chunks remain in the output, so losing the broker midstream truncates it.

| Exit code             | Meaning                                                                                                                                                           |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| the child's           | The command ran and the broker recorded completion. If the exit status was lost, the CLI keeps the output, substitutes a nonzero code and reports this on stderr. |
| 69 (`EX_UNAVAILABLE`) | The broker is not running                                                                                                                                         |
| 75 (`EX_TEMPFAIL`)    | The broker has reached its concurrency limit. This is the only refusal for which retrying the same request may work.                                              |
| 126, 127              | As in a shell, 126 means the program cannot run and 127 means it was not found.                                                                                   |
| 2                     | Usage error                                                                                                                                                       |
| 1                     | Any other refusal, a failure to write output or a failure to record completion after execution.                                                                   |

### Allowing sudo on the controller

By default, brokered commands run as `faramir-exec` without sudo access. If a playbook also configures the controller, you must exclude the controller with `--limit '!controller'`.

To allow sudo, run `sudo faramir init --allow-sudo`. Instead of requesting a password, a PAM service asks the broker for approval once per run. Approve a request with `sudo faramir sudo approve ID`. **An approved command can make its root access permanent.** Approve only if you trust _that command_ with permanent root access.

**Faramir supports both sudo implementations** shipped by Ubuntu since 25.10. `init` checks the version banner of the binary that `sudo` resolves to and installs the [matching configuration](docs/escalation.md#the-two-sudos). It requires `sudo` 1.9.11 or `sudo-rs` 0.2.9 or newer and writes nothing on older versions.

- [Running and approving sudo commands](docs/escalation.md)
- [Why sudo approval works this way](docs/design.md#allowing-sudo-on-the-controller)
- [Using sudo with Ansible](docs/integrations.md#becoming-root-on-the-controller)

### Operator commands

**The agent's shell blocks every operator command that changes the installation or requires root**, even with sudo. The agent may run the four commands that only describe the installation. See [what each command does](docs/operating.md#operator-commands).

| Group                                    | Commands                                                             |
| ---------------------------------------- | -------------------------------------------------------------------- |
| The install                              | `doctor`, `enrol`, `init`, `reload`, `share`, `unenrol`, `uninstall` |
| The managed store                        | `vault add`, `vault edit`, `vault ls`, `vault rm`                    |
| Who can decrypt it                       | `reader add`, `reader ls`, `reader reseal`, `reader rm`              |
| A secret another tool owns               | `link add`, `link ls`, `link rm`                                     |
| A path or command blocked from the agent | `block add`, `block ls`, `block rm`                                  |
| Audit logs and sudo                      | `logs`, `sudo approve`, `sudo ls`, `sudo reject`, `sudo watch`       |

A configuration manager can declare every entry on every run. The following operations are idempotent: `init`, `enrol`, `unenrol`, the four `link` and `block` edits, `reader add`, `reader rm` and `reader reseal`.

These commands, `vault add` and `vault rm` all accept `--dry-run` to preview changes without writing. Use `--json` for a single document listing the `steps` with a `changed` flag for each and an overall `changed` flag. `vault add` refuses to overwrite an existing file, and `vault rm` fails if the file is missing.

### What the agent runs

Use `faramir run` when a command needs broker-managed credentials or configured SSH access to fleet hosts the regular account cannot reach. Also use it for sudo when the operator requests it and sudo is enabled. Each sudo command requires explicit approval.

Run other commands normally, including Git fetch and push with existing authentication. Enrolment alone does not require explicit wrapping. Secret protections, deny rules and automatic routing hooks still apply.

| Command                                                | What it is for                                                                                        |
| ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------- |
| `faramir run --env NAME=faramir://ref -- program args` | Injects the value into the command and replaces each managed value in its output with `«SECRET:ref»`. |
| `faramir refs`                                         | Lists the refs available to `run` through `--env`. It never prints values.                            |

The agent may also use `redact`, `status`, `version`, `help` and `completion`, plus the four inspection commands: `doctor`, `block ls`, `link ls` and `reader ls`. All other subcommands are reserved for the operator. The CLI can reach the broker from any directory on the host without project registration or enrolment. See [docs/protocol.md](docs/protocol.md) for the wire protocol.

## Configuration

`init` rewrites the [selected configuration file](docs/operating.md#finding-the-install) from [the template](etc/config.toml.tmpl). Without `--config-dir`, it keeps the filename reported by the broker or its unit and ignores the shell’s `FARAMIR_CONFIG`. Use the [corresponding flags](docs/configuration.md#what-a-flag-sets) to change settings.

There is no command allowlist. Brokered commands run with the executor's uid and are subject to `[command.env] PATH`, `[command] max_timeout_sec`, the output cap and `[secret] min_length`. See [docs/configuration.md](docs/configuration.md) for details.

## Documentation

See the [documentation index](docs/README.md) for installation, operation, and design.

## Developing

| Target                           | Does                                                                                                                         |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `make`, `make check`             | Run all lint, test and build checks, in that order                                                                           |
| `make build`                     | Build a static binary in `bin/`                                                                                              |
| `make test`                      | Run E2E tests with both sudo implementations, then run the Go suite with race detection                                      |
| `make test-go`                   | Verify dependencies, check module tidiness, build, run Go tests with race detection and write `bin/coverage.txt`             |
| `make e2e`                       | Run only the end-to-end suites against a real installation in a container                                                    |
| `make fuzz`                      | Run each fuzz target for `FUZZTIME` (default 30s). This time-limited check is not exhaustive, so run it manually outside CI. |
| `make fmt`                       | Apply CI's Go import, Go formatting and Prettier rules to tracked files in the check container                               |
| `make lint`                      | Run Go lint and formatting checks, ShellCheck, Prettier, Markdown and release configuration checks in a container            |
| `make shellcheck`                | Check only the shell scripts, as CI does                                                                                     |
| `make exec COMMAND='...'`        | Run a command against an isolated writable copy of tracked source                                                            |
| `make release-check`             | Build snapshot archives from clean source in a new directory under `dist/` without publishing or using credentials           |
| `make release`                   | Publish the exact tag from authorized CI in an isolated GoReleaser container                                                 |
| `make install`, `make uninstall` | Install the binary in `/usr/local/bin` or remove it. Both commands use sudo.                                                 |
| `make clean`                     | Remove `bin/` and `dist/`, which hold build, test, coverage, release and fuzz output                                         |

CI calls `make test-go` for Go checks and `make lint` for lint. Builds use `tests/artifacts.sh build`, and tagged releases use `tests/container/run release`. These scripts run native tools in the same project images that Make uses.

[tests/container/run](tests/container/run) launches the checks. Docker manages the module and compiler caches. Each run has its own source snapshot and test state. Tests use `-count=1` to prevent reuse of test results even when the compiler reuses cached builds. Checks never mount a Docker socket or host credentials. The E2E target refuses to replace stacks that already exist.

- `assets.go` embeds the files under `systemd/`, `etc/`, `agent/` and `docs/design/`, the top-level Markdown files in `docs/`, plus `README.md` and `LICENSE`. This lets `init` provision a host without a checkout. The `.tmpl` files ship as written. Put operator documentation in `docs/` and developer documentation beside the code it covers. Project work items in `docs/work/` and developer documentation such as `tests/e2e/README.md` do not ship.
- Tests live beside the logic they cover. Tests in `internal/broker` substitute the executor to focus on broker decisions. Tests in `internal/execclient` run a real child because synthetic bytes cannot exercise the PTY or the streaming redactor. They also test rune and truncation rules directly. Tests that require a cgroup cannot run everywhere.
- The Go suite runs under one uid, so it never covers uid separation. Use `sudo faramir doctor` and [tests/e2e](tests/e2e/README.md) to check that on a host. The suite makes no guarantee against [adversarial exfiltration](#not-prevented). `internal/redact/adversarial_test.go` tests where that limit lies.
- Each brokered command runs in its own cgroup. Tests need cgroup v2 with `cgroup.kill` (kernel 5.14 or newer) and a cgroup the test process can subdivide. Both locally and in CI, [tests/go/run.sh](tests/go/run.sh) runs Go checks in a container with a private cgroup and a scratch copy of tracked source. These checks require delegation. Running Go directly without it skips about two dozen tests. Faramir does not support cgroup v1.
- The suite requires `sops` on `PATH`. `internal/sopstest` runs it to create encrypted fixtures, just as the keeper runs it for decryption. This keeps sops libraries and their AWS, GCP, Azure and Vault SDK dependencies out of the module and binary. Suites that need sops fail if it is missing. They exercise how sops resolves creation rules to guard against a `.sops.yaml` planted in the agent's tree. `cmd/faramir/nosops_test.go` verifies that `go.mod` requires no getsops module, so the binary cannot link one.
- The non-Go code that ships consists of the opencode, Kilo Code and Pi Roam plugins, Pi's extension and the shell code in `wrap.sh` and the PAM helper. Node runs the rendered plugins and extension with a substitute guard in the Go suite and the real binary and broker in [tests/e2e](tests/e2e/README.md). Tests cover command rewriting, refusals, a non-shell tool and each way the plugins and extension fail closed. The Go suite skips these tests if Node is absent. ShellCheck covers the shell code, and E2E tests run it against a real installation. These suites do not run opencode, Kilo Code, Pi, Pi Roam or Bun. The separate agent suite runs the four agents.
