# Installing

To install or upgrade Faramir, run `sudo faramir init` using the binary from [an archive or a source build](../README.md#installation). Both examples include this step.

The installer creates the accounts and groups, generates the age key and installs the binary, deny list and docs. It then renders the config and systemd units and starts the sockets. The command is idempotent. It writes this version's layout and leaves older files in place without migrating them.

New installs generate a hybrid age identity and require SOPS 3.12.1 or newer. An existing install keeps its identity, recipient configuration and encrypted files.

## A re-run keeps what the install already uses

**Pass `--allow-sudo` on every run to keep the sudo grant and notifier.** Use `--dry-run` to preview changes.

If you omit any of these flags, the installed setting takes precedence over the built-in default:

| Flag left out                                                                                                                                                                     | Read from                                                                                                             |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `--broker-user`, `--keeper-user`, `--exec-user`                                                                                                                                   | each unit's `User=`                                                                                                   |
| `--client-group`, `--ssh-key`                                                                                                                                                     | the installed config file                                                                                             |
| `--secrets-group`                                                                                                                                                                 | the group owning `<config-dir>/secrets`                                                                               |
| `--command-timeout`, `--command-max-timeout`, `--command-concurrency`, `--command-max-memory-percent`, `--command-max-process-memory-mb`, `--sudo-timeout`, `--secret-min-length` | the installed config file ([which key](configuration.md#what-a-flag-sets)). The adoption report omits these settings. |
| `--command-env`                                                                                                                                                                   | the installed config file. Only the variables you name are added or updated.                                          |
| `--notify-command`                                                                                                                                                                | the installed config file. Omitting `--allow-sudo` removes both the grant and the notifier.                           |

Before writing, `init` reports each adopted account, group, SSH key path and notifier that differs from the built-in default. Explicit flags override those values. If you omit `--config-dir`, it keeps the exact filename [reported by the broker or its unit](operating.md#finding-the-install). If that file exists but fails to parse, the run stops regardless of which flags you pass.

## What each flag sets

`faramir init --help` describes each flag in full. See [configuration.md](configuration.md#what-a-flag-sets) for the settings stored in the config file.

| Flag                                            | Default                                                                                  | Sets                                                                                                                                                                                                                                                                                                                                                                   |
| ----------------------------------------------- | ---------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--agent-user NAME`                             | `$FARAMIR_OPERATOR`, then `$SUDO_USER`, then the invoking user                           | The coding agent runs as this account (`agent_user` in the config). It owns the checkouts where brokered commands run, so you cannot use root or a Faramir service account. Only `init` accepts this flag. All other commands use the account that `init` recorded.                                                                                                    |
| `--client-group NAME`                           | the install's, then `faramir-client`                                                     | This group owns enrolled trees and can access the broker socket. Choose carefully: every member can request any managed value. If the group already exists, all current members gain that permission.                                                                                                                                                                  |
| `--secrets-group NAME`                          | the install's, then the keeper's own group                                               | This group owns the ciphertext. `doctor` fails if the operator belongs to it.                                                                                                                                                                                                                                                                                          |
| `--config-dir DIR`                              | the install's ([how it is found](operating.md#finding-the-install)), then `/etc/faramir` | Selects `DIR/config.toml`. The directory also holds the age key and the managed sops files. Only `init` takes this flag. Use an absolute path outside `/tmp` and `/var/tmp` with an existing parent. Changing directories requires `--repoint-config`.                                                                                                                 |
| `--repoint-config`                              | off                                                                                      | Allows the daemons to switch to a different config directory. **Nothing is moved.** The broker stops redacting values from the old directory. Its age key and ciphertext stay on disk until you retire them.                                                                                                                                                           |
| `--broker-user`, `--exec-user`, `--keeper-user` | the install's, then `faramir-broker`, `faramir-exec`, `faramir-keeper`                   | Names the three service accounts and creates any that are missing. Each must have a distinct name.                                                                                                                                                                                                                                                                     |
| `--ssh-key PATH`                                | the install's, then `<config-dir>/id_ed25519`                                            | Sets the location of the broker's SSH key pair. The installer creates it if missing even when you omit this flag. The installer reuses an existing key, which must be `0600` and owned by `faramir-broker`, with its `.pub` beside it at `0644`. The deny rule uses the configured path, so agent tools and brokered commands are refused the key wherever you put it. |
| `--known-hosts PATH`                            | none                                                                                     | Copies a `known_hosts` file to `<exec-home>/.ssh/known_hosts`, replacing the entire file. If you omit this flag, the installed copy stays unchanged. The installer rejects malformed entries. For future key formats it validates only the envelope. [Validation and host verification](operating.md#rules-a-command-does-not-state)                                   |
| `--agent NAME`                                  | `auto`                                                                                   | Selects which agents get deny rules and a credentials section in the agent account's home. Rules use the agent's rule file, plugin, extension or hook ([files by agent](layout.md)). If `init` finds no agents, it reports that and writes no agent files.                                                                                                             |
| `--allow-sudo`                                  | off                                                                                      | Lets a brokered command _request_ root access. The sudoers entry requires a password, but Faramir's PAM stack asks the broker to authenticate the request ([PAM setup by sudo implementation](escalation.md#the-two-sudos)). Repeating the install without this flag removes the grant. [What it writes](escalation.md#the-decision-is-made-at-init-per-host)          |
| `--notify-command ARG`                          | the install's, then none                                                                 | Announces a pending escalation request. Requires `--allow-sudo`. See [accepted arguments](configuration.md#what-a-flag-sets) for the command stored in `config.toml`.                                                                                                                                                                                                  |
| `--command-env NAME=VALUE`                      | the install's, then the built-in table                                                   | Adds a variable to the built-in environment for every brokered command. Repeat this flag for each variable. See [accepted values](configuration.md#what-a-flag-sets) for entries in `config.toml`.                                                                                                                                                                     |
| `--command-timeout DURATION`                    | the install's, then 600 seconds                                                          | Sets the timeout for brokered commands that omit it. Use a duration such as `90s` or `5m`, or a number of seconds. See [limits](configuration.md#what-a-flag-sets) for this setting in `config.toml`.                                                                                                                                                                  |
| `--command-max-timeout DURATION`                | the install's, then 3600 seconds                                                         | Limits the timeout a caller may request and how long a redaction stream may remain idle. See [limits](configuration.md#what-a-flag-sets) for this setting in `config.toml`.                                                                                                                                                                                            |
| `--command-concurrency N`                       | the install's, then 10                                                                   | Limits how many brokered commands may run at once. The broker rejects further requests as busy. See [limits](configuration.md#what-a-flag-sets) for this setting in `config.toml`.                                                                                                                                                                                     |
| `--command-max-memory-percent N`                | the install's, then 25                                                                   | Sets `MemoryMax=` on the executor unit as a percentage of host memory. The cgroup total includes all brokered commands, their child processes and the page cache. Set it to 100 for no limit. See [limits](configuration.md#what-a-flag-sets) for this setting in `config.toml`.                                                                                       |
| `--command-max-process-memory-mb N`             | the install's, then 4096                                                                 | Sets `LimitDATA=` on the executor unit to limit anonymous memory per brokered process. The page cache is excluded. At the limit, allocation fails without invoking the OOM killer. See [limits](configuration.md#what-a-flag-sets) for this setting in `config.toml`.                                                                                                  |
| `--sudo-timeout DURATION`                       | the install's, then 120 seconds                                                          | Sets how long the broker waits before refusing an unanswered escalation request. This cannot exceed `--command-max-timeout` because the command waits in sudo. The installer records it in `config.toml` only with `--allow-sudo`. See [limits](configuration.md#what-a-flag-sets).                                                                                    |
| `--secret-min-length N`                         | the install's, then 8                                                                    | Rejects shorter secrets because they would match parts of ordinary words. See [limits](configuration.md#what-a-flag-sets) for this setting in `config.toml`.                                                                                                                                                                                                           |
| `--dry-run`                                     | off                                                                                      | Reports what would change without writing anything. All other invocations require root.                                                                                                                                                                                                                                                                                |
| `--json`                                        | off                                                                                      | Prints a JSON report with one entry per step and a `changed` flag for each.                                                                                                                                                                                                                                                                                            |

## The config directory is not a free choice

Choose a config directory that systemd can pass to the sandboxed units:

- `init` rejects whitespace and `%` in the path because systemd interprets both in `Environment=` when splitting and expanding values.
- The selected config filename must also contain no control characters, spaces, tabs, `%`, backslashes or quotes, so the unit can record it literally.
- The installer rejects directories under `/tmp` or `/var/tmp` before writing anything. With `PrivateTmp=true`, each unit has its own temporary directories. Installation could appear to succeed even though none of the daemons could see the files or start.

See [layout.md](layout.md) for every installed path, its mode and its owner.

## Deny rules

By default, `--agent` installs deny rules **only for Faramir's own paths**. The installer uses the actual locations on this host:

- `<config-dir>`, wherever `--config-dir` put it
- the secrets directory
- `/var/log/faramir`
- `/usr/local/libexec/faramir`
- the three service accounts' directories under `/var/lib`

Each rule blocks everything under its path, including the age key, the broker's SSH key, the managed sops files, the audit log and the executor's `known_hosts`. Run `faramir block ls` to see the rules on this host.

See [layout.md](layout.md) for the file each agent reads the rules from and [coding-agents.md](coding-agents.md) for how the rules affect each agent.

If the rendered list is missing, the guard uses built-in rules that cover only Faramir's own paths and commands. Faramir cannot automatically locate credentials you create elsewhere. For example, it creates one age key in its own directory. A second identity exists only if you create one, and `reader add` takes a public key without learning where the private key is. A default rule for `~/.config/sops/age` would usually cover a nonexistent file and give a misleading impression of protection.

File modes protect every secret the installer writes independently of the deny rules.

| File                  | Mode and owner              |
| --------------------- | --------------------------- |
| `age.key`             | `0400 faramir-keeper`       |
| the broker's SSH key  | `0600 faramir-broker`       |
| the secrets directory | `2750 root:<secrets-group>` |
| the audit log         | `0600 faramir-broker`       |

> [!IMPORTANT]
> **You must declare credentials that Faramir does not read or write.** Otherwise, an agent's file tools can open your SSH private key, a `.pem`, a `.env` or `~/.aws/credentials`. Use `faramir block add --path` to declare a file or a directory and [everything under it](configuration.md#blocked-paths). With `--strict`, the broker also refuses any command that names the path. Run `faramir block ls` to see both installed and declared rules. For a fleet, declare the paths once in your configuration management tool.

## Checking it worked

If `init` added you to the client group, log out and back in so your session can access the broker socket. Then check the installation.

```bash
sudo faramir doctor
```

You can also run this command without root. It marks [checks](operating.md#checking-an-install) it cannot perform as unasked rather than passing.

Continue with [blocked paths, your first ref and optional enrolment](../README.md#getting-started).
