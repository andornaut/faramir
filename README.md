# faramir

[![CI](https://github.com/andornaut/faramir/actions/workflows/test.yml/badge.svg)](https://github.com/andornaut/faramir/actions/workflows/test.yml)
[![Release](https://img.shields.io/github/v/release/andornaut/faramir)](https://github.com/andornaut/faramir/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/license/MIT)

A secrets broker for AI coding agents. Commands that need credentials run as a separate uid with the values in their environment, and their output is redacted before the agent sees it.

```console
$ faramir run --env ROUTER_PW=faramir://home/router/admin -- printenv ROUTER_PW
«SECRET:home/router/admin»
faramir run: redacted «SECRET:home/router/admin»×1; log_id=w5vq7dbf00002c
```

> [!IMPORTANT]
> **One install per host, serving one operator.** Every member of the client group is the same caller to the broker: one value set, one SSH key, one executor uid, one `agent_user` in every brokered command's environment. A second operator needs a second host.

## Supported agents

For every agent, the guard refuses declared paths and commands. Where routing is enabled, it wraps shell commands so their output passes through the broker's redactor. The command still runs as the regular user; `faramir run` explicitly uses the executor uid for managed credentials, SSH access or approved sudo.

Claude Code and Codex differ. They take the hook's decision as the permission decision, so a hook that rewrites a command must also approve it, and that approval suppresses the Bash permission prompt for every command the deny list does not name. `faramir init` installs only a deny-only hook in their home. `faramir enrol` writes the routing hook into the tree, so the operator gives up the prompt per tree.

| Agent                                                             | Registered in                                                                                                                                                                                         | Enrolment cost                                                                                                                                                                                                          |
| ----------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Antigravity CLI](https://antigravity.google/docs/cli/) (`agy`)   | `PreToolUse` hook in `~/.gemini/config/hooks.json`; deny rules in `~/.gemini/antigravity-cli/settings.json`; credentials section in the tree's `AGENTS.md` and `~/.gemini/GEMINI.md`                  | None: the permission check runs on the rewritten command and does not take the hook's allow as an approval, so nothing that prompted stops prompting. [What a wrapped command costs](docs/coding-agents.md#antigravity) |
| [Antigravity IDE](https://antigravity.google/)                    | The same hook and the same files. No account-wide rule file: the hook refuses its file tools instead                                                                                                  | None                                                                                                                                                                                                                    |
| [Claude Code](https://claude.com/product/claude-code)             | Deny rules and a deny-only `PreToolUse` hook in `~/.claude/settings.json`; in the tree, the routing hook in `.claude/settings.local.json` and a shared credentials section in `AGENTS.md`             | Bash no longer prompts in an enrolled tree, except for what the deny list refuses. The list names credential disclosure only. [Cost per permission mode](docs/coding-agents.md#claude-code)                             |
| [Codex](https://developers.openai.com/codex/cli/)                 | A deny-only `PreToolUse` hook in `~/.codex/hooks.json`; in the tree, the routing hook in `.codex/hooks.json` and a credentials section in `AGENTS.md`                                                 | Same as Claude Code, when Codex runs with approvals on. Codex has no rule file, so the hook alone refuses its file tools, `apply_patch` included                                                                        |
| [Kilo Code](https://kilo.ai/)                                     | [`tool.execute.before` plugin](https://kilo.ai/docs/automate/extending/plugins) in `~/.config/kilo/plugin/`, loaded by the CLI and the VS Code extension; deny patterns in `~/.config/kilo/kilo.json` | None: a plugin cannot return an allow                                                                                                                                                                                   |
| [Mistral Vibe](https://docs.mistral.ai/vibe/code/cli) (`mistral`) | Deny-only hook in `~/.vibe/hooks.toml`, routing hook in the project's `.vibe/hooks.toml`, and credentials sections in both scopes' `AGENTS.md`                                                        | Vibe runs its usual approvals. The project must be trusted for routing. [Setup and verification](docs/coding-agents.md#mistral-vibe)                                                                                    |
| [opencode](https://open-code.ai/)                                 | [The same plugin API](https://open-code.ai/en/docs/plugins) in `~/.config/opencode/plugin/`; deny patterns in `~/.config/opencode/opencode.json`                                                      | Same as Kilo Code                                                                                                                                                                                                       |
| [Pi](https://pi.dev/)                                             | [`tool_call` extension](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/extensions.md) in `~/.pi/agent/extensions/`                                                         | None: Pi loads an extension from the home for every project, without the project being trusted                                                                                                                          |
| [Pi Roam](https://pi.dev/) (`pi-roam`)                            | A plugin that the device policy `/etc/pi/pi.d/faramir.json` requires in every Pi Roam server on the machine; credentials section in `~/.config/pi/AGENTS.md`                                          | None: the plugin approves nothing. [Setup and limits](docs/coding-agents.md#pi-roam)                                                                                                                                    |

Choose agents with `--agent`, repeatable on `init` and `enrol`:

- Names: `agy`, `antigravity`, `claude`, `codex`, `kilocode`, `mistral`, `opencode`, `pi`, `pi-roam`. `agy` is the Antigravity CLI and `antigravity` the IDE. They share one tree enrolment, so naming either writes the same files.
- The default is `auto`: whichever agents are already present. `init` looks in your home, `enrol` in the tree. Codex and Pi Roam are detected from your home either way, since a tree holds no files that identify them.
- A name configures that agent whether or not it is present, and composes with `auto`: `--agent auto --agent pi` means "whatever is installed, plus pi".

Faramir refuses a declared path itself for every agent, from its hook, plugin or extension. Claude Code and the Antigravity CLI also refuse it from a rule file of their own: two enforcements that fail differently, a rule being an entry in the operator's own file and the hook being a program that can be turned off. The others have no rule file that can refuse a path:

- Pi, Pi Roam, Mistral Vibe and the Antigravity IDE have none an install can write.
- Codex's `.rules` files decide commands and cannot name a path.
- opencode's and Kilo Code's `deny` entries prompt rather than refuse, so an autonomous run approves them.

Each agent is also told what the rules refuse and why, in the file it reads for every project ([which file, per agent](docs/layout.md)). [docs/coding-agents.md](docs/coding-agents.md#what-each-agent-gets) lists what each agent gets, feature by feature, and how each agent's hook contract shapes the rewrite.

> [!NOTE]
> **Antigravity is covered by its hooks.** [Its `PreToolUse` hook](https://antigravity.google/docs/hooks) returns `overwrite`, a shallow merge into the tool call's arguments, and the merged form is what runs: the command goes through the broker and comes back redacted. The same hook refuses a file tool that names key material. The IDE depends on this, since its permission lists are internal state rather than a file an install can write. The CLI has both.
>
> `faramir init` writes the hook into `~/.gemini/config/hooks.json`, which the CLI and the IDE both read for every workspace, so an unenrolled tree is covered too. No hook goes into a tree.
>
> An enrolment writes one shared credentials section into the tree's `AGENTS.md`. Antigravity loads a tree's customizations only after it has opened that tree as a project. Until then the files are inert, and `enrol` says so. The hook does not depend on them.

Codex needs two things from you before any of this applies.

> [!IMPORTANT]
> **Codex has two conditions faramir cannot meet for you.** Codex skips new or changed untrusted hooks and prints a startup warning directing you to `/hooks`. Open Codex in each affected project, open `/hooks`, then review and trust the hooks. Re-review changed definitions. And Codex must run without its own sandbox (`codex --dangerously-bypass-approvals-and-sandbox`): sandboxed, it cannot reach the broker socket, the wrapper fails closed, and every command's output is withheld instead of redacted. Both commands print a reminder until Codex trusts every hook they wrote. Details in [coding-agents.md](docs/coding-agents.md#codex).

## What it protects against

> [!IMPORTANT]
> The broker redacts managed values from command output. It does not contain a compromised agent.

**Enforced scope:** the broker redacts supported renderings of loaded values from output it processes. Uid boundaries and file modes restrict direct access to key material; hooks refuse matching references to declared paths independently of model instructions. File-tool results are not redacted, and deliberate transforms remain outside this guarantee.

### Prevented

| Failure                                                                                    | How                                                                                                                                                                                 |
| ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Accidental disclosure.** `printenv`, a vault read, `-vvv`, a `debug: var=` task          | The agent and unprivileged executor cannot read the age or broker SSH key files; root and their owning service accounts can. Managed values in broker-processed output are redacted |
| **Passive discovery.** Reading an age key, an SSH key, or a daemon's `/proc/<pid>/environ` | Uid separation plus `ProtectProc=invisible`. This holds against the agent. Two brokered commands share one uid and can read each other                                              |
| **Casual prompt injection.** Instructions to print or exfiltrate credentials               | Injected values enter the executor's environment, and broker-processed output is redacted                                                                                           |
| **Master key loss.** The master key decrypts every managed file                            | It is held by a uid that executes nothing but sops. No brokered command can read it, reach the keeper's socket, or receive it in its environment                                    |

### Not prevented

| Failure                                                                                                                                 | Why                                                                                                                                                                                                    |
| --------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Adversarial exfiltration.** Transforming a value (`\| rev`, `\| sha256sum`) defeats redaction                                         | The child chooses the encoding of its own output, so no matcher can be complete                                                                                                                        |
| **Blast radius.** A brokered command runs anything the executor's uid can                                                               | Out of scope. That uid is the bound. With `--allow-sudo` it may also _ask_ to become root, and a human answers per command                                                                             |
| **Root persistence by the _approved_ command**                                                                                          | Configuring a host and backdooring it use the same primitives. A _second, unapproved_ command cannot run under that approval: the broker serialises approved runs                                      |
| **Every managed value, not only the injected ones.** `env_refs` scopes one command's environment, not what a brokered command can reach | The executor is in the client group, so a brokered command is itself a broker client and can ask for a second command with any ref injected. Redaction still covers what comes back through the broker |
| **Network egress**                                                                                                                      | Out of scope. No iptables, namespaces or proxy allowlist                                                                                                                                               |
| **Anything at rest**                                                                                                                    | The uid boundaries hold only while the machine runs. Full-disk encryption is the measure. `--allow-sudo` creates no credential, so a stolen disk carries nothing that can sudo here                    |
| **Unenrolled trees.** The value set is global                                                                                           | A command in a tree you never enrolled can print a managed value uncaught                                                                                                                              |
| **Credentials faramir does not manage.** An SSH private key, a `.pem`, a `.env`, an `~/.aws/credentials`                                | The deny rules cover this install's own paths. Declare anything else with [`faramir block`](docs/configuration.md#blocked-paths). Declaring nothing leaves those external credentials unblocked        |

## How it works

One binary. The daemons and the guard are subcommands of it, each run by a systemd unit as its own uid. The agent reaches the broker through the same binary: there is no server to register and nothing to install per project.

| uid              | Runs                                   | Holds                                                                               |
| ---------------- | -------------------------------------- | ----------------------------------------------------------------------------------- |
| you              | the coding agent, and `faramir run`    | nothing secret                                                                      |
| `faramir-broker` | `faramir broker`                       | plaintext values in memory, SSH keys, and with `--allow-sudo` the pending questions |
| `faramir-exec`   | `faramir exec`                         | nothing                                                                             |
| `faramir-keeper` | `faramir keeper`, and nothing but sops | the age master key                                                                  |

One call, end to end:

1. The request reaches `/run/faramir/broker.sock` carrying a ref, never a value. `cmd` is an array; there is no allowlist.
2. The broker asks the keeper over a socket only it can open. The keeper execs sops and returns values. The key stays in the keeper's uid.
3. The broker creates a PTY, hands the slave to the executor over `/run/faramir/exec.sock`, and the executor forks the command as `faramir-exec`, with the value in the environment and never in `argv`.
4. Output returns through the broker's end of the PTY. Every managed secret becomes `«SECRET:ref»` before any of the output reaches the agent.
5. The audit log records the run. Tokens only, readable by the broker and root only; the operator reads it through `sudo faramir logs`.

**SSH keys** are held by the broker in an `ssh-agent` it owns. The child gets only `SSH_AUTH_SOCK`, so it can authenticate but cannot read a key. The broker relays only `REQUEST_IDENTITIES` and `SIGN_REQUEST`. A brokered command may forward the relay onward with `ssh -A`.

**Allowing sudo** is off by default and adds no credential. See [below](#allowing-sudo-on-the-controller).

### Redaction

- The value set is **every managed secret**, not only the injected ones, so a credential that nothing injected is still redacted when a host prints it. A `[[secret.link]]` entry adds a credential another tool owns, read from where that tool keeps it.
- Children run on a PTY, so programs behave normally. They get no controlling terminal, so `/dev/tty` cannot be opened: a prompt that would have gone there falls back to stderr, which the redactor reads. One consequence is that stdout and stderr arrive merged.
- ANSI escapes are stripped before matching. base64, base32, hex, URL, JSON and shell quoting are matched as encodings. A streaming overlap buffer catches a value split across reads.
- Tokens are stable, so the model can reason about a secret across turns.
- Outside the value set: a value shorter than `[secret] min_length` (refused at load, since it would match inside ordinary words), a value of 16 KiB or more (refused at load, for the cost of matching it), and the age key, which no child can obtain. `--allow-sudo` adds nothing to the set: escalation creates no credential.

Details in [docs/redaction.md](docs/redaction.md).

### The audit log

The audit log records command attempts: what was requested, which refs were used, and the outcome. It holds tokens, not values. Only the broker and root can read it, and logrotate bounds it.

- Accepted execution normally has two records under one `log_id`: `run_started` before execution and `run` at completion. A pre-execution refusal may have only a `run` record.
- An unwritable audit log or failed start record refuses execution with `no_audit`, possibly without an audit record. A completion-record failure returns `audit_failed`, preserving output and outcome while the CLI exits nonzero. Verify effects before retrying.

What a record contains, and the rules a command does not state: [docs/operating.md](docs/operating.md).

## Installation

Requires [systemd](https://systemd.io/) and [sops](https://github.com/getsops/sops), with SOPS 3.12.1 or newer required when `init` creates a new age key. Docker is needed to build from source. The binary is static, so the host needs no interpreter. The agent's session needs `XDG_RUNTIME_DIR`: the hook writes captured output there before redacting it, and refuses every Bash command rather than write it where another account could read it.

### Pre-compiled binary

Archives are on the [releases page](https://github.com/andornaut/faramir/releases): one per tagged version, plus a `dev` release rebuilt on every push to `main`. Linux only: the broker reads peer credentials with `SO_PEERCRED` and the executor allocates PTYs with `TIOCGPTN`.

| Platform     | Asset                         |
| ------------ | ----------------------------- |
| Linux x86_64 | `faramir_linux_x86_64.tar.gz` |
| Linux arm64  | `faramir_linux_arm64.tar.gz`  |

The archive also holds `LICENSE` and `README.md`, so extract only the binary. `init` installs it, so there is nothing to copy into place first:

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

`init` creates the accounts and groups, generates the age key, installs the binary, the deny list and the docs, renders the config and the systemd units, and starts the sockets. It is idempotent, so it is also the upgrade. Adopted settings keep their installed values when omitted, except `--allow-sudo`: omitting it removes the sudo grant and notifier.

Every flag, what a re-run adopts, and where the config directory may not go: [docs/installing.md](docs/installing.md).

## Getting Started

From a bare host to a redacted command in seven steps.

1. **Install and provision the host**, from [an archive](#pre-compiled-binary) or [a build](#compile-from-source). Both examples run `init`, which puts the binary in `/usr/local/bin`. [What it does](#what-init-does), and [every flag](docs/installing.md).
2. **Log out and back in.** `init` adds you to the group the broker socket admits, and an open session does not pick that up.
3. **Check it** with `sudo faramir doctor`. It reports whether the install works and, as root, what each account can reach. Without root it still runs, and reports what it could not check as unasked rather than as passing. [What it checks](docs/operating.md#checking-an-install).
4. **Declare what this machine should block.** A fresh install refuses only its own files, so your SSH key stays readable to your agent until you declare it. [Below](#declaring-blocked-paths-and-commands).
5. **Write a value** with `sudo faramir vault add svc`. A document holding `token` under `svc` serves `faramir://svc/token`. [Writing the values](#onboarding-a-project).
6. **Enrol a tree if you want agent setup**, with `sudo faramir enrol <tree>`. Enrolment configures routing and shares filesystem access. Broker commands also work without it. [What an enrolment writes, and how to share access alone](#onboarding-a-project).
7. **Run something.** `faramir refs` lists what the broker serves, and `faramir run` injects one into a command:

```bash
faramir refs
faramir run --env TOKEN=faramir://svc/token -- printenv TOKEN   # -> «SECRET:svc/token»
```

### Declaring blocked paths and commands

**A fresh install blocks its own files and nothing else**: `<config-dir>`, the managed store, `/var/log/faramir`, `/usr/local/libexec/faramir` and the three service accounts' directories. `~/.ssh`, `~/.gnupg` and `~/.aws/credentials` are refused to your agent only once you declare them.

This example is deliberately broad: delete the lines that do not apply to this machine, and add the ones that do.

```bash
sudo faramir block add \
    --path ~/.ssh --path ~/.gnupg --path ~/.aws \
    --path ~/.config/sops/age --path ~/.age \
    --path ~/.local/share/keyrings --path ~/.netrc \
    --command 'op read' --command 'pass show'
```

`--path` and `--command` mix in one command. A bare argument is refused rather than read as a path.

| Form        | Blocks                                                      | Matched against                                                      |
| ----------- | ----------------------------------------------------------- | -------------------------------------------------------------------- |
| `--path`    | one file or directory on this host, and everything under it | the path as written, so it must be absolute and in its shortest form |
| `--command` | what may not be run, written as it would be typed           | the start of a command, so `grep` naming one is left alone           |

Command rules distinguish literal arguments from scripts passed to a shell. [What each form accepts](docs/configuration.md#what-each-form-accepts).

**Name the directory, not the files in it.** `--path ~/.ssh` refuses every key under it, including one named `identity` and whatever an `IdentityFile` line points at. A list of file names covers only the ones you thought of.

**A symlink is recorded at both names.** A rule matches the path a command names, so a dotfiles-managed config blocked under `~/.config/app/config.json` alone stays readable under the checkout path it points at. `block add` resolves the path and writes the target as a second entry; `block rm` on the one you declared takes both away.

**A path rule reaches the agent's file tools and its shell; a command rule reaches the shell only.** The broker holds the same entries, so a brokered command cannot print a declared file either. The broker also refuses a brokered command that names one of faramir's own directories, because an approved escalation runs as root, where a file mode refuses nothing.

**The two sides refuse differently.** The agent's shell is refused any command that names a declared path, whatever the command would do with it. A brokered command is refused only the commands that would print the file, and may still move it or write over it. It has to be able to use a credential, and the programs that read one without printing it cannot be listed in full. [How that line is drawn](docs/configuration.md#the-brokered-route). `--strict` extends the shell's rule to brokered commands:

```bash
sudo faramir block add --path ~/.private --strict
```

That refuses `ls` and `chmod` as well as `cat`, so nothing can rotate the file. It is the wrong flag for a key something has to rotate, which is why it is off by default.

`faramir block ls` lists everything in force, including the rules faramir carries itself. It runs without root, as do `reader ls`, `link ls` and `doctor`, which reports less without root.

`block add` and `block rm` are idempotent, preview with `--dry-run` and report what changed with `--json`, so a configuration manager can declare the whole list on every converge. [What each form matches, and what a wide one costs](docs/configuration.md#blocked-paths).

## Usage

### Onboarding a project

1. **Write the values**, one file per thing that consumes them. `sudo faramir vault add NAME` creates `NAME.sops.yml` in the secrets directory. The content comes from an editor faramir opens on a `0600` file in a tmpfs, so no plaintext reaches a disk. The editor runs as root over the decrypted value, so it must be a program only root can change: `--editor`, `$VISUAL` and `$EDITOR` each name one by absolute path with no arguments ([how the editor is chosen](docs/operating.md#choosing-the-editor)). Nothing restarts: the next refresh picks the file up. A credential another tool already owns is [linked](docs/integrations.md#linking-a-credential-another-tool-owns) instead of copied in.
2. **Have the project read each credential from an environment variable** rather than a file or a vault of its own. Most tools already work this way; Ansible needs `lookup('env', 'NAME')`.
3. **Write the refs beside the project**, one per line, in a file that holds refs and never values: [the two line forms](docs/integrations.md#onboarding-in-three-steps).
4. **`cd <tree> && sudo faramir enrol`.** Shares the tree so a brokered command can run in it, writes the credentials section into the tree's instructions file ([which file, per agent](docs/layout.md)), and registers the project routing hook for Claude Code, Codex, and Mistral Vibe.

What to run in an enrolled tree: [below](#running-commands).

Enrolment is optional for broker commands. To grant filesystem access alone,
run `sudo faramir share --group NAME DIR`. The directory gains group read/write,
traversal and setgid. Only already group-readable, non-hidden descendants are
shared. Hidden entries, private files and directories, configured blocked or
linked paths, the broker's SSH key and symlinks are left alone. User ownership
is preserved. Existing ACLs grant the owning group the requested access while
retaining every named user's and group's effective permissions. Name only the
source, dependency or build subtree the command needs. Name a required hidden
subtree directly. Ancestors must already permit traversal. Group access alone
may not permit writes through the [executor's service sandbox](docs/layout.md#sharing-a-working-tree).
`--dry-run` previews without writing. `--json` reports changes. No agent
configuration or enrolment record is written.

Per-tool recipes, the `faramir link` types and selectors, SSH keys, and a worked Ansible example: [docs/integrations.md](docs/integrations.md).

### Unenrolling a project

Run `sudo faramir unenrol [DIR]` to remove every agent's project routing hooks,
the marked project credentials section and the enrolment record. `DIR` defaults
to the current working directory. `--dry-run` reports changes without writing;
`--json` prints the report. Repeating the command is safe, including after a
partial cleanup. It also checks known project routing files when no enrolment
record exists. Removing the record stops `init` maintaining that tree.
`sudo faramir uninstall` unenrols every recorded tree the same way before it
removes the binary.

An explicit missing `DIR` removes only its matching enrolment record. To forget
all confirmed missing project records, run `sudo faramir unenrol --missing`.
This flag accepts no directory and supports `--dry-run` and `--json`. The JSON
report keeps `changed` as a boolean and adds `bulk`, `record_only` and
`missing_records` for record-only cleanup. An empty scan changes nothing.

Missing means a confirmed nonexistent path. Permission errors, other lookup
failures and dangling symlinks stop cleanup without rewriting the record.
Relative paths and existing symlink ancestors resolve to the recorded canonical
path. Missing storage may be unmounted rather than deleted: restore mounts before
cleanup. `init` retains missing records; this command removes them.
Every missing candidate is checked again before one guarded record update;
filesystem changes outside that check are not atomic with the record write.

Unrelated hooks, settings and user text remain. Project permission rules remain:
an identical rule may have existed before enrolment. Global hooks, deny rules
and instructions remain. Other project instruction files are left as they are.
Malformed managed markers or project hook JSON require repair before cleanup
proceeds.

Filesystem ownership, groups, modes, setgid/sticky bits and traversal grants
remain because enrolment stores no previous permissions. Unenrolment does not
revoke access to the tree or broker. Start fresh agent sessions afterwards;
loaded sessions may retain project hooks and instructions. Review changed hooks
in the agent when prompted.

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

| `faramir run`              | Effect                                                                                                                                                                                                                                                                                                                |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--env NAME=faramir://ref` | Once per secret, or a bare `NAME` meaning `faramir://NAME`                                                                                                                                                                                                                                                            |
| `--env-file FILE`          | `NAME=faramir://ref` per line, or a bare `NAME` meaning `faramir://NAME`. `#` starts a comment, at the start of a line or after whitespace                                                                                                                                                                            |
| `--stdin`/`-i`             | Send what you pipe in to the command, up to 128 KiB. More is refused rather than cut; a larger input belongs in a file the command opens itself                                                                                                                                                                       |
| `--quiet`                  | Suppress the redaction summary on stderr, and the `log_id` of a command that ran. Only those: a refused request still prints its `log_id`, why a `sudo` was refused is printed either way, and so is every note saying the output is not what the command produced, truncation included                               |
| `--cwd`/`-C`               | Where the command runs. A relative path is resolved against the caller's directory, which is also the default                                                                                                                                                                                                         |
| `--timeout`/`-t`           | How long before the broker kills it: a duration (`90s`, `5m`) or a bare number of seconds, in whole seconds. Defaults to `[command] timeout_sec`; `max_timeout_sec` is the ceiling                                                                                                                                    |
| `--json`                   | The broker's response as JSON; `sudo ls --json` prints the questions instead. Every broker-facing command accepts it except `redact`, whose output is the redaction itself, and `sudo watch`, which answers at a terminal. For `status`, `output` is the status document as an object rather than a string holding it |

- Without `--stdin`, a pipeline is refused rather than dropped. `faramir run` does not own the file on its standard input, so a `while read ... done < hosts.txt` loop and an `ssh host 'faramir run …'` session keep theirs. An anonymous pipe every writer has closed with nothing in it is not refused, since that is what a program driving `faramir run` as a subprocess hands it. A FIFO stays refused, since another writer can open one after the last has closed.
- Flags after the program name belong to the program. Parsing stops at the first non-flag word, so `--` works but is not required.
- `--env` and `--env-file` both refuse a literal value and a name that cannot be an environment variable. A name given twice with different refs is refused, within a file, across files, and across `--env` flags; the bare and the mapping form count as the same name. `--env` still overrides `--env-file`. A bad line is reported with file and line, and the offending value never appears. A bare name must be both a usable variable name and a ref a store can hold.
- **`faramir redact` writes nothing it could not redact**, in either form. A chunk the broker cannot cover is withheld, the stream stops there, and the exit status is non-zero: for `-- CMD` the child's own status when it failed, otherwise `69` when the broker could not be reached and `1` for any other failure. Chunks already redacted are kept, so a broker lost mid-stream truncates the output rather than emptying it.

| Exit code             | Meaning                                                                                                                                                           |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| the child's           | The command ran and its completion record was written. A run whose exit status was lost keeps its output, reports a non-zero stand-in code, and says so on stderr |
| 69 (`EX_UNAVAILABLE`) | The broker is not running                                                                                                                                         |
| 75 (`EX_TEMPFAIL`)    | The broker is at its concurrency limit. The one refusal after which the same request may succeed if retried                                                       |
| 126, 127              | The program cannot be run, or is not there, as a shell reports them                                                                                               |
| 2                     | Usage error                                                                                                                                                       |
| 1                     | Every other refusal, an output write failure, or an audit completion failure after execution                                                                      |

### Allowing sudo on the controller

A brokered command runs as `faramir-exec`, which has no sudo, so a playbook that also configures the controller has to leave it out with `--limit '!controller'`. `sudo faramir init --allow-sudo` removes that restriction: no password, a PAM service that asks the broker, and one question per run answered by `sudo faramir sudo approve ID`. An approved command gets real root and can make it permanent, so approving is trusting _that command_ with permanent root.

**Works with either sudo.** Ubuntu ships two from 25.10 on. `init` reads the version banner of the binary `sudo` resolves to and writes the arrangement that sudo can read. It needs `sudo` 1.9.11 or `sudo-rs` 0.2.9, and writes nothing on an older host. What each arrangement touches: [the two sudos](docs/escalation.md#the-two-sudos).

- How to run it: [docs/escalation.md](docs/escalation.md)
- Why it is shaped this way: [docs/design.md](docs/design.md#allowing-sudo-on-the-controller)
- With Ansible: [docs/integrations.md](docs/integrations.md#becoming-root-on-the-controller)

### Operator commands

**Every operator command that changes the install or needs root is refused to the coding agent's shell**, with sudo and without. The four that only describe the install are allowed: [which commands, and what each does](docs/operating.md#operator-commands).

| Group                                    | Commands                                                             |
| ---------------------------------------- | -------------------------------------------------------------------- |
| The install                              | `doctor`, `enrol`, `init`, `reload`, `share`, `unenrol`, `uninstall` |
| The managed store                        | `vault add`, `vault edit`, `vault ls`, `vault rm`                    |
| Who can decrypt it                       | `reader add`, `reader ls`, `reader reseal`, `reader rm`              |
| A secret another tool owns               | `link add`, `link ls`, `link rm`                                     |
| A path or command blocked from the agent | `block add`, `block ls`, `block rm`                                  |
| The record, and sudo                     | `logs`, `sudo approve`, `sudo ls`, `sudo reject`, `sudo watch`       |

`init`, `enrol`, `unenrol`, the four `link` and `block` edits and `reader add`, `reader rm` and `reader reseal` are idempotent, so a configuration manager can declare every entry on every run. They and `vault add` and `vault rm` take `--dry-run`, which writes nothing and reports what a real run would change, and `--json`, which prints one document of `steps`, each with a `changed` flag, and an overall `changed`. `vault add` refuses a file that exists, and `vault rm` one that does not.

### What the agent runs

Faramir lets commands use secret values without exposing them to the agent. Use `faramir run` for broker-managed credentials, configured SSH access to fleet hosts unavailable to the regular account, or operator-requested sudo when enabled, with explicit approval per command. Commands that need none of these run normally, including Git fetch and push using existing authentication. Enrolment alone does not require explicit wrapping. Secret protections, deny rules and automatic routing hooks still apply.

| Command                                                | What it is for                                                                                              |
| ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------- |
| `faramir run --env NAME=faramir://ref -- program args` | Runs the command with the value injected, and returns its output with each value replaced by `«SECRET:ref»` |
| `faramir refs`                                         | The names that exist, never the values. Where `run`'s `--env` refs come from                                |

These two are how a value reaches a command. `redact`, `status`, `version`, `help` and `completion` are open to the agent as well, and so are the four that only describe the install: `doctor`, `block ls`, `link ls` and `reader ls`. Every other subcommand is the operator's. The CLI needs no project registration: the binary reaches the broker from any directory on the host, enrolled or not. Wire protocol: [docs/protocol.md](docs/protocol.md).

## Configuration

`init` rewrites the [selected configuration file](docs/operating.md#finding-the-install) from [the template](etc/config.toml.tmpl). Without `--config-dir`, it keeps the filename reported by the broker or its unit and ignores the shell’s `FARAMIR_CONFIG`. Use the [corresponding flags](docs/configuration.md#what-a-flag-sets) to change settings.

There is no command allowlist. A brokered command is bounded by the executor's uid, then by `[command.env] PATH`, `[command] max_timeout_sec`, the output cap and `[secret] min_length`. Reference: [docs/configuration.md](docs/configuration.md).

## Documentation

See the [documentation index](docs/README.md) for installation, operation, and design.

## Developing

| Target                           | Does                                                                                                                        |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `make`, `make check`             | All lint, test and build gates, in that order                                                                               |
| `make build`                     | A static binary into `bin/`                                                                                                 |
| `make test`                      | Both sudo E2E arrangements, then the race-enabled Go suite                                                                  |
| `make test-go`                   | Dependency verification, module tidy check, build, race-enabled Go tests and `bin/coverage.txt`                             |
| `make e2e`                       | The end-to-end suites alone, against a real install in a container                                                          |
| `make fuzz`                      | Every fuzz target, `FUZZTIME` each (default 30s). Time-boxed rather than exhaustive, so it is run by hand rather than by CI |
| `make fmt`                       | Apply the Go import and format rules and the Prettier formatting CI checks to tracked files, in the check container         |
| `make lint`                      | Containerized Go lint and formatting checks, ShellCheck, Prettier, Markdown and release configuration checks                |
| `make shellcheck`                | The shell scripts alone, as CI checks them                                                                                  |
| `make exec COMMAND='...'`        | A command against an isolated writable copy of tracked source                                                               |
| `make release-check`             | Snapshot release archives from clean source, without publishing or credentials, into a fresh directory under `dist/`        |
| `make release`                   | The authorized exact-tag CI publisher, using an isolated GoReleaser container                                               |
| `make install`, `make uninstall` | Copy the binary to `/usr/local/bin` and remove it. Both use sudo                                                            |
| `make clean`                     | Remove `bin/` and `dist/`, which hold build, test, coverage, release and fuzz output                                        |

CI calls `make test-go` for Go checks and `make lint` for lint. Builds use `tests/artifacts.sh build`, and tagged releases use `tests/container/run release`. The dispatchers run native tools inside the same project images used by Make.

The check launcher is [tests/container/run](tests/container/run). Docker owns the module and compiler caches; source snapshots and test state are isolated per run. Tests use `-count=1`, so compiler reuse does not reuse a previous test result. Checks never mount a Docker socket or host credentials. The E2E target refuses to replace stacks that already exist.

- The files under `systemd/`, `etc/`, `agent/` and `docs/design/`, the top-level Markdown files in `docs/`, and `README.md` and `LICENSE` are embedded into the binary by `assets.go`, so `init` installs a host without a checkout, and the `.tmpl` files are the shipped files themselves. Operator documentation goes in `docs/`, but project work items in `docs/work/` do not ship. Developer documentation goes beside what it covers, such as `tests/e2e/README.md`, which does not.
- Tests live beside the logic they cover. Most of what the broker does is decide, so `internal/broker` substitutes the executor. `internal/execclient` drives a real child, because the PTY and the streaming redactor cannot be tested against synthetic bytes, and tests the rune and truncation rules directly. A test that needs a cgroup does not run everywhere.
- The Go suite runs under one uid, so it never covers the uid boundary. That boundary exists only on a host, which is what `sudo faramir doctor` and [tests/e2e](tests/e2e/README.md) are for. The suite does not claim to prevent adversarial exfiltration, as [Not prevented](#not-prevented) says; `internal/redact/adversarial_test.go` pins the boundary.
- The tests need cgroup v2 with `cgroup.kill` (kernel 5.14 or newer) and a cgroup the test process can subdivide, since every brokered command is confined to its own. Local and CI Go gates use a private-cgroup container ([tests/go/run.sh](tests/go/run.sh)) with a tracked source snapshot copied into scratch. The canonical gate refuses to proceed without delegation. Running Go directly without such a cgroup skips about two dozen tests. cgroup v1 is unsupported.
- The suite needs `sops` on `PATH`. `internal/sopstest` builds its encrypted fixtures by running it, not by linking it, so the sops libraries are absent from the module as well as from the binary. The keeper execs sops, and linking it anywhere would add the AWS, GCP, Azure and Vault SDKs as dependencies. A missing binary fails the suites that need one rather than skipping them. Those suites hold sops' own resolution of a creation rule, which guards against a `.sops.yaml` planted in the agent's tree. `cmd/faramir/nosops_test.go` asserts that `go.mod` requires no getsops module, which covers the binary too: nothing can be linked without its module being required.
- The shipped logic that is not Go is the plugins opencode, Kilo Code and Pi Roam load, Pi's extension, and the shell of `wrap.sh` and the PAM helper. Node drives the rendered plugins and extensions against a stand-in guard in the Go suite and against the real binary and broker in [tests/e2e](tests/e2e/README.md), covering the rewrite, the refusal, a tool that is not a shell, and each way of failing closed. The Go tests skip where node is absent. ShellCheck covers the shell, and the E2E suite executes it against a real install. No test covers a running opencode, Kilo Code, Pi or Pi Roam, or Bun.
