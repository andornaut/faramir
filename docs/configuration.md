# Configuration

Faramir uses one [configuration file](operating.md#finding-the-install), by default `/etc/faramir/config.toml`. Each time you run `faramir init`, it writes the selected file from [the template](../etc/config.toml.tmpl). You can select the file with systemd drop-ins, but the configuration file itself doesn't support drop-ins.

| Task                                            | Where to look                                                                                             |
| ----------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Change the environment, timeouts or concurrency | [Flags, keys and defaults](#what-a-flag-sets)                                                             |
| Limit memory per process or across commands     | [The two memory settings](#the-two-memory-settings)                                                       |
| Check whether an edit survives an upgrade       | [What `init` keeps](#the-file-is-rewritten-on-every-init)                                                 |
| Find the input, output or audit limits          | [Fixed limits](#what-is-not-a-key-at-all)                                                                 |
| Use a credential another tool manages           | [`link add` and file permissions](#linked-secrets)                                                        |
| Restrict access to a path or command            | [`block add`](#blocked-paths) and [strict mode](#refusing-every-mention-of-an-entry)                      |
| Diagnose a missing ref or `no_secrets`          | [Broken links](#when-a-link-breaks) and [managed file failures](#when-the-broker-refuses-to-run-anything) |

## What bounds a brokered command

Faramir has no command allowlist. These limits apply alongside [declared blocks](#blocked-paths) and the [memory settings](#the-two-memory-settings).

| Setting                     | Effect                                                                                                                                                                  |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `[command.env] PATH`        | The broker looks up bare program names here. This is the only `PATH` the child receives.                                                                                |
| `[command] max_timeout_sec` | This limits how long a command may run.                                                                                                                                 |
| `[secret] min_length`       | The broker rejects values too short to redact at load time, so they cannot be injected. It always rejects values of 16 KiB or more. You cannot change that upper limit. |
| Executor account            | Its user and group permissions determine which files the command can access.                                                                                            |

## The file is rewritten on every `init`

To apply a manual edit to the running daemons, check [when to reload](operating.md#when-a-reload-is-needed). The next `init` reads the file before rewriting it.

| Edited by hand                                       | Survives an `init`?                                                                                              | Why                                                                                                                                              |
| ---------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| Settings under [what a flag sets](#what-a-flag-sets) | **Yes**, unless you supply the matching flag. Keeping the `[sudo]` section requires `--allow-sudo` on every run. | `init` keeps the installed settings unless you override them with flags.                                                                         |
| `[[secret.link]]` and `[[secret.block]]` entries     | **Yes**                                                                                                          | `faramir link` and `faramir block` write these entries. No flag sets them. Reading them back preserves their deny rules across `init` runs.      |
| A **new** `[command.env]` variable                   | **Yes**                                                                                                          | Faramir applies the variables from the file first, then any you set with flags.                                                                  |
| A **deleted built-in** `[command.env]` variable      | **No**                                                                                                           | Each run starts with the built-in variables, so you cannot unset them.                                                                           |
| Comments, ordering, whitespace                       | **No**                                                                                                           | The template determines the comments, order and spacing.                                                                                         |
| Anything under [what is derived](#what-is-derived)   | **No**                                                                                                           | Each run recalculates these values. For example, account names come from the units' `User=` lines, so editing `allowed_user` cannot change them. |

- **Use flags for persistent changes.** Faramir saves flag values in the file and reads them back on the next run. If you edit a derived value, the daemons use your edit until the next `init` silently discards it.
- **An invalid file stops the run.** If `init` cannot load the file, the daemons cannot load it either. Faramir leaves the file intact so you can fix the edit. Correct the file or delete it to start a fresh installation.

## What a flag sets

`init` saves these settings and reads them back on the next run. Setting a numeric flag to 0 has the same effect as omitting it: `init` keeps the installed value and uses the default only if the file has no value. The bounds below apply to the file.

| Flag                              | Key                               | Default                                             | Bounds                                                                                                                                                                                                                                                                                                                                                                                                      |
| --------------------------------- | --------------------------------- | --------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--command-env NAME=VALUE`        | `[command.env] NAME`              | `PATH`, `TERM`, `LANG`, `LC_ALL`, `DEBIAN_FRONTEND` | Repeat this flag for each variable. Setting one variable leaves the others unchanged. `PATH` must be nonempty and every component must be absolute.                                                                                                                                                                                                                                                         |
| `--command-timeout`               | `[command] timeout_sec`           | 600                                                 | Specify a duration (`10m`) or a number of seconds. Use whole seconds, with a minimum of 1. A timeout of zero would kill every command at startup.                                                                                                                                                                                                                                                           |
| `--command-max-timeout`           | `[command] max_timeout_sec`       | 3600                                                | Specify a duration or a number of seconds. The maximum must be at least 1 second and at least as long as `timeout_sec`. A lower limit would silently override `timeout_sec` for every command.                                                                                                                                                                                                              |
| `--command-concurrency`           | `[command] concurrency`           | 10                                                  | Choose 1 to 16 concurrent commands. The executor can fork at most 16 at once. `init` rejects negative values and values above 16. Otherwise the executor would reject excess commands _after_ the broker recorded them as started.                                                                                                                                                                          |
| `--command-max-memory-percent`    | `[command] max_memory_percent`    | 25                                                  | Specify a percentage from 1 to 100. Faramir sets `MemoryMax=` on the executor unit.                                                                                                                                                                                                                                                                                                                         |
| `--command-max-process-memory-mb` | `[command] max_process_memory_mb` | 4096                                                | Specify a limit from 256 to 1048576 MB. Faramir sets `LimitDATA=` on the executor unit. Every child inherits the limit.                                                                                                                                                                                                                                                                                     |
| `--sudo-timeout`                  | `[sudo] timeout_sec`              | 120                                                 | Specify how long to wait for a human to approve sudo, as a duration or a number of seconds. The range is 1 to 3600 seconds. Faramir caps longer waits at `[command] max_timeout_sec`. A long timeout can block all other brokered commands on the host: the broker refuses them while the question is open and until any approved run finishes.                                                             |
| `--secret-min-length`             | `[secret] min_length`             | 8                                                   | The minimum must be 6 or more. Faramir counts characters rather than bytes.                                                                                                                                                                                                                                                                                                                                 |
| `--client-group`                  | `[server] allowed_group`          | `faramir-client`                                    | Members of this group can connect to the broker socket.                                                                                                                                                                                                                                                                                                                                                     |
| `--ssh-key`                       | `[ssh] key`                       | `id_ed25519` in the config directory                | Faramir generates the key if it's missing.                                                                                                                                                                                                                                                                                                                                                                  |
| `--notify-command ARG`            | `[sudo] notify_command`           | none                                                | Supply one argument per flag. Using this flag **replaces** the entire installed list. The command must include `{prompt}` or `{id}` to identify the question. You must pass `--allow-sudo` to write the `[sudo]` section. Omitting it on a later run removes both the grant and the notifier. The program must be installed. Even a previously configured notifier stops the run if its program is missing. |

On hosts that grant sudo, Faramir also writes `[command.env]` variables to `/usr/local/libexec/faramir/sudo-env`. When a command runs `sudo`, `env_reset` clears the caller's environment. This file restores the variables from a location the caller cannot write.

Sudo sets `HOME`, `PATH` and `SUDO_*` itself, so Faramir doesn't restore them. Faramir [warns and skips a variable](escalation.md#what-a-brokered-command-keeps-across-sudo) if its name is reserved or invalid, or its value contains a newline or a `#`.

### The two memory settings

`init` reads both settings. If you edit either by hand, the systemd unit won't change until you run `sudo faramir init` again.

- `max_memory_percent` limits **total memory** across all brokered commands in the cgroup, including page cache. One process using all the memory counts the same as twenty sharing it equally. This catches excessive use spread across processes that each stay below their individual limits. Faramir uses a percentage because it doesn't know the host's memory capacity. At 100, the entire machine's memory is available, so there's no effective limit.

  The kernel reclaims cache before killing a process. A source build that reaches the limit loses cache. If the processes' own allocations reach the limit, the OOM killer terminates a process.

- `max_process_memory_mb` limits **each process** to catch the more common case of one process allocating far too much memory. It counts only anonymous memory and never charges for page cache. At the limit, the process gets an allocation failure it can report instead of being killed.

### Why `--secret-min-length` has a floor of 6

The minimum is low because missing a secret is more dangerous than redacting ordinary text. If the broker rejects a value as too short, the redactor cannot hide it in output. A false match only obscures some of the operator's text. Even the default of 8 can match ordinary words such as `password`, which is eight characters long. See [what the gate is for](redaction.md#the-pipeline-in-order).

## What is derived

On every run, `init` recalculates the remaining settings from the installation and writes them to the file.

| Key                                                      | Derived from                                                                                                                                                                                                                                                                                                                                                                   |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `socket_path` on `[server]`, `[keeper]`, `[executor]`    | Faramir writes these paths when it generates the `.socket` units.                                                                                                                                                                                                                                                                                                              |
| `[server] agent_user`                                    | Faramir uses the first available name from `faramir init --agent-user`, `$FARAMIR_OPERATOR`, `$SUDO_USER` and your own account. Only the installer accepts this flag. Other commands read this key, so adding an entry cannot change the host's owner. Every brokered command gets this name as `FARAMIR_OPERATOR`. Its `sudo` gets it through the environment file PAM reads. |
| `[keeper] allowed_user`, `[executor] allowed_user`       | `--broker-user`                                                                                                                                                                                                                                                                                                                                                                |
| `[keeper] age_key_file`                                  | `--config-dir`                                                                                                                                                                                                                                                                                                                                                                 |
| `[keeper] age_key_credential`                            | Faramir writes this name with the keeper unit's `LoadCredential=` setting.                                                                                                                                                                                                                                                                                                     |
| `[ssh] exec_group`                                       | Faramir uses the primary group of the account named by `--exec-user`.                                                                                                                                                                                                                                                                                                          |
| `[ssh] ssh_agent`, `[ssh] ssh_add`                       | The installer looks up both programs on `PATH`. The broker runs them under its own UID.                                                                                                                                                                                                                                                                                        |
| `[ssh] agent_socket`, `[audit] log_path`                 | The binary fixes these directories at `/run/faramir` and `/var/log/faramir`. No flag changes them.                                                                                                                                                                                                                                                                             |
| `[sudo] exec_user`, `pam_service`, `pam_stack`, `helper` | `--allow-sudo` sets these keys. `pam_stack` names the file containing Faramir's PAM stack on this host. It can differ from `pam_service`. See [the two sudos](escalation.md#the-two-sudos).                                                                                                                                                                                    |

## What is not a key at all

The binary fixes these eleven values. You cannot change them at installation.

| Value                    | Is                                                                                                                                                                                                                                                                                                                                                                                                          |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `max_output_bytes`       | 256 KiB, roughly 64k tokens. This limits how much text reaches the model regardless of the host. Faramir always reports truncation.                                                                                                                                                                                                                                                                         |
| `max_request_bytes`      | 256 KiB per request line on the broker socket. This fixed limit protects against malformed requests.                                                                                                                                                                                                                                                                                                        |
| `max_stdin_bytes`        | 128 KiB of piped input per brokered command. The request includes the base64-encoded input, so this limit leaves room under `max_request_bytes` for the command, working directory and refs. Faramir rejects larger inputs because running a command on partial input could change its behavior.                                                                                                            |
| `max_record_bytes`       | 256 KiB per encoded audit line. Faramir keeps the beginning and end of the output and shortens other fields as needed so even a long command gets an audit record.                                                                                                                                                                                                                                          |
| `min_record_bytes`       | 4 KiB. This is the smallest record limit the audit log supports. The reducer must fit the `log_id`, operation and caller within this limit even if it discards everything else. That guarantee holds for any larger limit.                                                                                                                                                                                  |
| `term_cols`, `term_rows` | 120x40. Every child gets a PTY of this size, which determines where programs wrap output.                                                                                                                                                                                                                                                                                                                   |
| `kill_grace_sec`         | 5 seconds between SIGTERM and SIGKILL. This grace period applies only after a command times out.                                                                                                                                                                                                                                                                                                            |
| `min_refresh_sec`        | At least 1 second between managed file checks. The broker asks the keeper only when a command arrives, so an idle host makes no requests. Each check costs one stat per managed file. A longer interval would delay redaction of values rotated outside Faramir. The broker normally checks linked files on every request. It skips this check during another refresh or while the last set is unconfirmed. |
| the managed store        | Faramir looks in `<config-dir>/secrets/` for files matching `*.sops.yml`. The configuration file's location determines the directory, so you cannot redirect the store to a checkout. Deny rules block the agent from opening that directory by path.                                                                                                                                                       |
| the decrypt command      | Faramir always invokes sops the same way. An alternative would give the account holding the age key another command it could redirect.                                                                                                                                                                                                                                                                      |

## Linked secrets

Use a `[[secret.link]]` entry (a link) to read one secret from a file another tool maintains without copying it into the managed store. See [when to use one](integrations.md#where-the-value-lives).

```sh
sudo faramir link add gh/token ~/.config/gh/hosts.yml \
    --type yaml --key github.com/oauth_token
```

Use [`link add` or `link rm`](operating.md#linked-secrets) to change entries. `link ls` lists them. The example above creates this entry.

```toml
[[secret.link]]
ref  = "gh/token"
path = "/home/operator/.config/gh/hosts.yml"
type = "yaml"
key  = "github.com/oauth_token"
```

| Field    | Rule                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ref`    | Callers use this name to request the secret. Links share the sops store's namespace, so you can move a secret into the store later without changing its name or any `faramir.env` file that uses it. If the store already defines the ref, `link add` rejects the link before writing an entry.                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `path`   | Use the shortest absolute path. Faramir opens the file and matches the deny rule using the path as written. For example, `/etc/./k` and `/etc/k` open the same file but produce different rules, one of which matches nothing. Faramir doesn't expand `~`. The broker runs under a separate account with a different home directory. Control characters are forbidden. A newline would split a single-line rule into two invalid expressions. You cannot use wildcards or `/`. A link must open a specific file on every load, so even a trailing `*` would generate a rule but leave the ref permanently unavailable. Otherwise [the same rules apply as for a blocked path](#what-each-form-accepts). Only the entry named in a refusal differs. |
| `type`   | Use `text` or `base64` for the whole file. Use `json`, `yaml`, `toml` or `ini` to select one value.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `key`    | The four structured types require a key. The two whole-file types reject it. The same control character restrictions apply as for `path` because `faramir link ls` prints the key to a terminal. Use `a/b/c` to select nested values as in a sops ref, or a number to index a list. For `ini`, supply the whole key. See [selectors, escaping and the per-tool recipes](integrations.md#linking-a-credential-another-tool-owns).                                                                                                                                                                                                                                                                                                                   |
| `strict` | Set this optional field with `link add --strict` to block every brokered command that names the file, even if it wouldn't print the contents. The ref remains available. See [refusing every mention of an entry](#refusing-every-mention-of-an-entry).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |

### The three commands are idempotent

Your configuration manager can repeat these commands on every run. Adding an identical entry regenerates the deny rules and configuration and checks file access again. `--json` reports `changed: false`. The daemons reload only if something changed. Removing a nonexistent ref removes no entry but still regenerates the deny rules and configuration.

`--dry-run` performs the same checks, including the broker query, and reports what would change without writing anything.

If you reuse a ref with a different file, type or key, Faramir rejects the change and shows both definitions. Replacing the entry would change the credential every caller receives.

### `link add` asks everything before it writes

`link add` never modifies the file to make a check pass. For a new link, it runs these checks before saving the entry.

1. Resolve any symlink. The group and access grant apply to the target, and all mode checks use the target's permissions.
2. Reject the ref if an existing definition uses a different file, type or key.
3. Check that the file exists.
4. Read it as root to verify that the type and key select a value.
5. Ask the running broker whether it already serves the ref.
6. Check the file's ownership and mode.
7. Read it again as the broker's account to verify that the account can access the value.
8. Write the entry.

For a symlink, Faramir also records the path you typed in a `[[secret.block]]` entry with `derived_from`. This protects both names because rules match the path in the command and your agent may use the original name. `link rm` removes the extra entry unless another link or `[[secret.block]]` entry still names the target.

If the path you typed is or contains an enrolled tree, Faramir reports that it skipped the block so the agent can still access its working directory. A direct path to the file needs no derived entry.

See [why Faramir reads the file twice in this order](integrations.md#linking-a-credential-another-tool-owns).

Step 5 requires a running broker. `link add` stops if it cannot check for a duplicate because a conflict with the managed store would block every brokered command on the host. `refs` works even before you add your first secret. If the file has the wrong owner, group or mode, Faramir reports the commands to fix it without writing an entry.

Before rewriting the file, `init` reads the entries back. It reapplies every deny rule and checks each file again, catching any mode or group changes another tool made.

### The permissions a link needs

**Faramir checks these permissions but never changes them.** Whoever manages permissions on the host must set the ownership and mode of the file and its parent directories. `link add`, `init` and `doctor` each report problems and the commands to fix them.

| Path                                    | Has to be                                                                                                                                                                                                                                                                                                                                                                                                         |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The linked file                         | The file must belong to the broker's group and allow group read access. Only the broker belongs to that group. You choose the owner and owner permissions, but the executor and other users must have no read access. The entry must never name a symlink. `link add` resolves symlinks before writing. If you enter one manually or the file later becomes a symlink, Faramir rejects it and reports the target. |
| Every ancestor from the filesystem root | The mode or access ACL must let the broker traverse the directory. Traversal doesn't require read access. Never use `chmod o+x`, which grants traversal to every account on the machine.                                                                                                                                                                                                                          |

The [design notes](design.md#linked-secrets-are-read-by-the-broker) explain why each entry selects one ref, why the broker reads linked files instead of the keeper and why Faramir checks file modes rather than an ACL.

### Keeping a link working

- **The agent's file tools cannot open linked paths.** `link add` and `init` include every linked path in the account-wide deny rules. `faramir doctor` fails if any path is unprotected. Agents without a rule file get the same list from `faramir guard`.
- **Replacing a file can remove group access.** A tool that renames a temporary file over the original replaces its group ownership too. A new file with mode `0600` gives the group no read access. `faramir doctor` checks that the broker's account can still read each file. `init` and `link add` repeat the check on every run.
- **Reload after repairing permissions.** The broker checks modification time and size. A change to the owning group or file mode can leave both unchanged, so the broker may still report the ref as broken. Run [`sudo faramir reload`](operating.md#when-a-reload-is-needed). `init` and `link add` restart services only when they make changes.

### When a link breaks

**A missing or unreadable linked file disables only the affected ref.** Each link names one ref, so the broker can identify it, refuse requests for it and continue serving the others. A managed file can contain any number of refs. Until the keeper decrypts it, the broker cannot tell which values are missing, so a load failure blocks command execution and redaction.

Three commands report a broken link:

- `faramir status` names the ref and exits non-zero.
- `faramir doctor` fails so you can catch the problem before running a command.
- `faramir init` normally warns and finishes. It has already written the configuration and cannot repair another tool's file. Stopping would leave the installation incomplete. The warning gives the repair command, and `--json` includes it under `warnings`. If the executor can read the file, both `init` and `link add` stop because a brokered command could print it.

**An unreadable file can still expose a value.** Plaintext remains on disk, but the redactor lacks the value. Any program that can read the file could print it in the clear. Suppressing all output would break unrelated commands, so the broker identifies the missing ref and continues. A missing file leaves no plaintext to protect.

**A conflict with a managed ref blocks command execution and redaction.** If a link claims a ref the managed store already defines, the store supplies the value. The linked value goes unused and unredacted. Faramir treats this as a managed file load failure. Rename the link or remove the managed value.

## Blocked paths

A `[[secret.block]]` entry (a block) refuses the agent one path or one command. Use it for credentials Faramir never needs to read, such as a LUKS keyfile or an SSH identity. See [when to use one](integrations.md#where-the-value-lives).

```sh
sudo faramir block add --path /etc/luks/volume.key   # this file, on this host
sudo faramir block add --path ~/.ssh                 # and everything under it

# Each flag given is one entry, and one command writes them all
sudo faramir block add --path ~/.gnupg --path ~/.config/sops/age --path ~/.netrc

# A command, for what a tool does rather than for a file it names
sudo faramir block add --command 'op read' --command 'pass show'
```

**Specify the form of each entry with its flag.** The two forms block different things, so there's no default. Faramir rejects bare arguments.

| Form        | Covers                                        | Blocks                                                                            |
| ----------- | --------------------------------------------- | --------------------------------------------------------------------------------- |
| `--path`    | The path on this host and everything under it | File tools, the shell and brokered commands that would print the contents         |
| `--command` | Command text                                  | Shell and brokered commands. File tools take paths, so command rules don't apply. |

With `--path`, you can add [`--strict`](#refusing-every-mention-of-an-entry) to restrict **brokered** commands further. The agent's own shell and file tools already refuse any request naming a declared path.

The deny rules, guard patterns and broker checks all use the same entries. This protects each path against reads through file tools, `cat` and `faramir run`. `faramir init` reapplies all three protections.

**To block every file in a directory, name the directory.** `--path ~/.ssh` covers every key under it, including `identity` and any key there that an `IdentityFile` line points to. Listing `id_rsa`, `id_ecdsa` and `id_ed25519` protects only those three files.

### What each form accepts

| Form      | Rule                                                                                                                                                                                                                                                                                                                         |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `path`    | Use the shortest absolute path. The only wildcard allowed is a trailing `*` after a literal filename prefix, as described below.                                                                                                                                                                                             |
| `command` | Type the command you want to prevent the agent's shell from running, such as `op read` or `sops -d`. Words match literally and a space matches any run of whitespace. The guard checks commands, but file tools check only paths. Faramir rejects single-character words because they would match nearly every command line. |

**Path entries:**

- Write the shortest absolute path. Rules match the path as written, so `/etc/./k` and `/etc/k` produce different rules, one of which matches nothing.

- For paths under the agent account's home directory, Faramir also blocks three shell forms: `~/`, `$HOME/` and `${HOME}/`. Don't put a bare `~` in the configuration. Faramir won't expand it.

- The rule also matches the home-relative part alone if that part contains a `/` or starts with a dot. A rule cannot track the shell's working directory, so this is what blocks `cd $HOME && cat .ssh/id_rsa`. The same rule also blocks `/home/other/.ssh/id_rsa` under another account's home. The broker's refusal names your account's entry, even when the command names a different file. The guard's refusal quotes the text it matched. This broader match is deliberate. Restricting it to your home would also miss paths built from variables such as `$PWD/.ssh/id_rsa`.

- If the home-relative part is a plain word, as in `~/notes`, only the absolute path and the three shell forms match. Blocking the word alone would reject every command that uses it.

- The guard misses filenames relative to other directories, as in `cd ~/.ssh && cat id_rsa`. The same limit applies to `git -C`, `pushd` and directory changes in earlier calls. File tools normally receive the full path, which the guard blocks.

- Faramir rejects `/` because it covers every file on the host.

- **Only one wildcard position is allowed.** Faramir normally matches paths literally. A rule for `/srv/keys/*.key` would block a command containing that exact pattern but leave `/srv/keys/server.key` readable. Name the directory to cover everything under it.

- You can use a **trailing `*` in the last component after at least one literal character**. For example, `/srv/keys/server*` blocks `/srv/keys/server-2026.key` and every other name starting with `server` in that directory. The wildcard stops at the end of the component. Use this form when you can't specify the full name, as with a sentry or session file containing a per-account number.

- Faramir rejects `/srv/keys/*`, `/srv/*/key` and `/srv/keys/*.key`. The first duplicates a directory rule. The other two leave the directory or set of files unspecified. A top-level prefix such as `/h*` is also invalid. Rules aren't anchored on the left, so without a literal parent directory the prefix could match paths under both `/home` and `/etc`.

- Only `[[secret.block]]` accepts this form. A link must name a specific file to open. As with literal paths, Faramir rejects rules that would cover an enrolled tree. It compares the literal prefix, so you cannot block `~/pro*` if `~/project` is enrolled.

**Command rules apply at executable positions.** The guard parses shell syntax. The broker keeps the argument boundaries it receives and parses scripts passed to a recognized shell. Both check nested commands, including command substitutions inside double quotes.

| Input                                                                                        | How a command rule applies                                                                                                                                                                                              |
| -------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A command after an assignment, pipe or separator, in a subshell, or in a shell's `-c` script | Faramir checks the command, even if its name is quoted.                                                                                                                                                                 |
| A quoted argument, environment value or wrapper option containing the command name           | Spaces inside the argument do not start another command.                                                                                                                                                                |
| A wrapper such as `sudo`                                                                     | Faramir checks the command after a [recognized runner](operating.md#what-the-guard-refuses), by name or by path. An unknown wrapper can hide the command from this [accident-prevention check](design.md#three-layers). |
| A heredoc or shell text the parser cannot read                                               | Faramir scans for possible commands. The receiving program can execute a heredoc even when its delimiter is quoted, so a document can trigger a refusal too.                                                            |

Path rules still check quoted text. When documentation needs to quote a protected path or a blocked command, use an editing tool instead of a shell heredoc.

### How the entries behave

- **Both forms reject control characters.** Each generated rule occupies one line. A newline would split it into two unbalanced expressions that the guard cannot compile. The guard skips invalid expressions, so adding a file could disable rules protecting the installation. Other control characters could affect the terminal when you list entries. `faramir doctor` fails if any generated rule fails to compile, regardless of what wrote it.
- **Faramir records missing paths and warns you.** The warning mentions both spelling errors and unmounted volumes because they look the same. If the file is on an unmounted volume, the rule protects it as soon as the volume mounts.
- **A rule covers the path and everything under it**, even if the path isn't currently a directory. Faramir generates rules from the configuration alone, without checking the filesystem. A key on an unmounted volume already has a subtree rule before the volume mounts. Matches end at component boundaries, so `~/.sshrc` falls outside `~/.ssh`.
- **Rules also block shell patterns that could match the last component.** The guard checks command text before the shell expands `*`. A literal check for `~/.ssh/id_rsa` alone would let `cat ~/.ssh/*` print the file.

  The rule blocks `~/.ssh/*`, `~/.ssh/id_r*` and `~/.ssh/id_rs?`. It allows `~/.ssh/known_*` because `known_` isn't a prefix of `id_rsa`. Patterns elsewhere are unaffected. The check misses wildcards higher in the path (`~/.s*/id_rsa`), character classes in place of literals (`~/.ssh/id_[r]sa`) and paths built at runtime.

  For an entry ending in `*`, the rule cannot constrain the end of the name. It blocks patterns whose literal opening is a prefix of the declared one. For example, `~/.ssh/id_*` blocks `~/.ssh/*`, `~/.ssh/i*` and `~/.ssh/id_*` but allows `~/.ssh/known_*`.

- **You cannot remove a built-in path rule.** For example, `block rm --path /etc/faramir/age.key` fails because Faramir generates the rule from the installation layout on every run. Reporting "nothing removed" could suggest that the file was now readable. If you also declared that path yourself, Faramir removes your entry and names the directory rule that still blocks it. You can remove other declared entries normally. If the generated list is missing or unusable, the guard's compiled fallback protects Faramir's own paths and commands.
- **Changes reload the daemons.** The broker compiles its rules at startup. Until it reloads, it ignores new rules and still applies removed ones. `block add` and `block rm` reload the daemons only when something changes.
- **Symlinks can add a second rule.** See [symlink targets](#symlink-targets).
- **You cannot block an enrolled tree or a directory containing one.** This also applies to `[[secret.link]]` entries. The rules apply wherever the agent works, so such an entry would deny it access to every file in the tree.
- **Removing an entry also removes its rule from agent files.** `block rm` and `link rm` regenerate rules just as `add` does. Faramir tracks what it last wrote to each file and removes only recorded rules that no entry still needs. It preserves all unrecorded rules as the operator's own. Removing a link leaves the access grant in place. `link rm` prints the `chmod` command to restrict it.
- **Use the same form to remove an entry.** `block rm --command` removes a command entry. Passing the same text to `--path` won't remove it.
- **Both commands are idempotent.** Adding the same path again keeps the entry, regenerates the rules and reports `changed: false` in `--json` output. Removing a path that isn't blocked removes no entry but still regenerates the rules.
- **Use `faramir block ls` to answer "what is blocked here".** Only this command lists declared and built-in rules. A refusal identifies only the matching rule.

  The table lists configured entries by kind, then by entry. The kind (`path` or `command`) determines where the rule applies. The label `path (strict)` identifies paths that even brokered commands cannot name.

  Below the table, separate sections list the installation's directories and built-in command rules. These rules protect the binary, files installed during enrolment and commands that manage the installation itself. Use `--declared` for configuration entries alone or `--built-in` for rules generated from the installation layout. Both appear by default, so Faramir rejects the two flags together.

  Each section sorts its own lines by the text shown. Path rules show the entry itself. Built-in command rules describe what they block. For automated checks, `--json` gives the actual regular expression as `entry`.

  `--json` also includes details without dedicated table columns:

  - `state` tells you whether a declared path currently exists.
  - `strict` corresponds to the label in the kind column. The installation's own directories also have this flag because the broker rejects any command naming them.
  - `source` identifies the origin of the rule. It is `declared` for an explicit configuration entry, `built-in` for a rule generated from the layout and `derived` for a path added because of a symlink. The table marks a derived path as `path (derived)`. Its `derived_from` field identifies the entry whose removal also removes this rule.

  If you use a configuration manager, filter the results to `declared`. Otherwise it may treat derived entries as unwanted and remove them on every run.

`init` reads the selected configuration before rewriting it and restores missing rules in agent settings.

### Symlink targets

Faramir checks the final path component when you add an entry. If it creates a block for the other path, that block inherits the original entry's strictness. An existing explicit block keeps its own setting. `block ls` shows both rules.

| Operation                                           | Effect                                                                                                                                                                                                                  |
| --------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `block add` on a symlink                            | Blocks the given name and derives a block for the target. The target's `derived_from` names the symlink. Faramir skips and reports a target that is or contains an enrolled tree.                                       |
| `link add` on a symlink                             | Records the target as the linked file and derives a block for the name you supplied. Here `derived_from` names the target.                                                                                              |
| Create or repoint a symlink after declaring a block | Run `block add` again to update the target. Until then the old rule remains. `sudo faramir doctor` reports drift under `derived paths`.                                                                                 |
| Repoint a symlink used with `link add`              | The link keeps reading the original file. Run `link rm`, then `link add` again to follow the new target. To keep the original file, run the `block rm --path` command `doctor` prints, which removes the derived block. |
| Remove the source with `block rm` or `link rm`      | Removes the derived block unless another entry still reaches the file. In that case `derived_from` switches to that entry. If another source might still exist, Faramir keeps the rule.                                 |
| Declare the target separately                       | The explicit block survives removal of the symlink entry.                                                                                                                                                               |
| Remove the derived block directly                   | The next `block add` or `link add` for the symlink can recreate it.                                                                                                                                                     |

A directory block covers the whole target, including files with individual rules. To protect only selected files, declare each file under both the symlinked and canonical directory names. Faramir doesn't generate another rule for a symlink in a parent directory.

### Where an entry is enforced

**Declare the entry on the host where the agent runs**, even for remote files. The guard runs as a hook in the agent's session, and `faramir run` contacts the local broker. These checks apply only to commands issued locally. Hosts don't consult each other's rules.

For example, declare `/home/other/.ssh/id_rsa` on the agent's host to block `ssh other-host sudo cat /home/other/.ssh/id_rsa`. Declaring it only on the remote host has no effect on this command because the remote guard and broker never see it.

With a strict entry, the guard blocks the agent's own command and the broker blocks the same command under `faramir run`. Without strict mode, the guard still blocks it, but the broker checks for [commands that could disclose the contents](#the-brokered-route).

**The guard also blocks shell commands that quote a protected path.** It checks the text alone, so it cannot distinguish a reference in documentation from an attempt to use the path. Even an `echo`, a heredoc or a comment on the same line can trigger the rule. Use an editing tool to write files that quote protected paths.

### What a block does not cover

**Path rules check names before execution.** Filesystem permissions control access when a process opens a file.

| Input                  | How Faramir checks relative paths                                                                                                                                                                     |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ordinary shell command | The guard checks command text. It does not evaluate shell variables or track changes of directory within a script.                                                                                    |
| File tool or patch     | The guard can resolve relative paths when it has a working directory. See [agent-specific behavior](coding-agents.md).                                                                                |
| Brokered command       | The broker also checks relative arguments against the absolute working directory in the request. It skips the program name, flags and arguments containing spaces, tabs or newlines during this step. |

Local rules cover paths named in a command sent to another host. They cannot inspect later input to a remote session. Limit access on the remote host through file permissions and the account's privileges.

Faramir redacts known managed and linked values in output that passes through the broker. A block alone never loads a value into the redactor.

### The brokered route

**The broker checks declared paths before running a command.** The agent's deny rules and guard cover its own file tools and shell. Brokered commands run under a different UID, so the broker checks the same entries itself. A refusal returns the [`blocked`](protocol.md) code and names the matching entry and its list.

The guard and broker share one rule catalogue and the same case handling. The guard combines paths into one pattern per kind because its pattern file cannot store messages. The broker keeps a separate rule for each entry so it can identify the match. The catalogue also covers Faramir's own commands. The executor isn't the operator, so the broker rejects `faramir run -- faramir vault ls` just as the guard rejects the direct shell command.

The same protection applies to `[[secret.link]]` entries. The redactor replaces the selected value with a token wherever it appears, but the file may contain other, unredacted values. The installer and `doctor` check that the file mode denies access to the executor's UID. The broker checks the command again at runtime.

**By default, the broker blocks commands known to disclose file contents wherever the declared path appears in the command.** It allows other operations, including moving and overwriting the file. In the agent's own shell, the guard blocks any command that names a declared path.

Brokered commands sometimes need to use a credential file without printing it. Since there's no complete list of programs that do this safely, only the broker uses a list of commands that could disclose the contents.

| Through the broker | Example                                                                                                                                          |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| Refused            | `cat`, `head`, `python3`, `jq`, `cp`, `tar`, `scp`, `sops -d`, `< file`, and `p=/srv/keys/luks.key`                                              |
| Refused            | `sed -n p`, `awk`, `rev`, `zcat`. The broker identifies these programs by name.                                                                  |
| Left alone         | `chmod`, `chown`, `setfacl`, `rm`, `shred`, `truncate`, `echo x > file`, `mv`, `ln`, `gzip`, `cryptsetup --key-file`, `stat`, `test -f`, `ls -l` |

The guard blocks both reads and writes because the operator hasn't authorized the agent's own commands. Even if the agent cannot read a secret, it could still destroy it. Replacing an age key would make every existing managed file unreadable.

A brokered command runs under a separate account and can manage declared files without exposing their contents. It can fix permissions, change ownership, move a file into place or remove an obsolete file. Blocking disclosure matters because a block alone never loads a value and a link selects only one ref. The redactor cannot protect the rest.

Only the operator may read the file directly or remove the entry with `faramir block rm` or `faramir link rm`. An agent must not route around a refusal.

**A file can become readable under another name.** A brokered `mv` or `ln -s` may give a declared file a name outside the rules. The agent may then be able to read it with its own file tools. The agent can invoke `faramir run` itself. Only escalation requires approval, so these two deliberate steps can happen without anyone being asked.

Blocking those operations would also prevent a configuration manager from rotating a keyfile by moving a replacement into place. Use `--strict` on entries where preventing that access matters more than allowing automated rotation.

**No brokered command may name Faramir's own directories.** Brokered commands may need to manage credential files, but they don't need to manage the installation. File modes alone cannot protect it from an approved escalation. The agent's UID cannot read the age key, but a brokered command runs under a different account and can run as root with approval. Faramir generates these rules from the layout on every run, so the refusal offers no removal command.

The rules check command text before execution. A configuration manager can still set up the installation: `sudo ansible-playbook site.yml` passes the check, while `sudo cat <config-dir>/age.key` fails it.

### Refusing every mention of an entry

The default lets brokered commands manage declared files. For example, rotating a keyfile may require `chmod`. If no brokered command should ever name a particular file, set `--strict` for that entry with `block add` or `link add`:

```sh
sudo faramir block add --path ~/.private --strict
sudo faramir link add --strict gh/token ~/.config/gh/hosts.yml --type yaml --key github.com/oauth_token
```

The flag restricts only **brokered** commands. The agent's shell and file tools already reject any request naming the path. For those tools, only the first line of the refusal changes to identify the entry as strict.

By default, a brokered command can manage the file without printing its contents. This includes `chmod`, `chown`, `rm`, `truncate`, output redirection, `mv`, `ln` and `gzip`. The command runs under a separate account on the operator's behalf and can move the file to a name outside the rule. The broker still rejects commands that print the contents, including less obvious reads such as `sed -n p`. With `--strict`, no brokered command may name the path for any reason.

**A brokered configuration manager cannot maintain a strict path by name.** Reserve this setting for files that only their own tool should manage. Avoid it for keys that brokered commands must rotate. `faramir block ls` identifies strict entries.

**Repeating `block add` or `link add` sets strict mode to match that command.** Leaving out `--strict` removes it from an existing entry.

Command rules already match wherever a command starts, so strict mode doesn't apply to `--command`. `block add --strict` affects only the `--path` entries in that invocation. It leaves `--command` entries alone and fails if you omit `--path`. Faramir rejects a `[[secret.block]]` entry at load time if it specifies `command` and enables `strict`.

For links, strict mode protects the file while keeping the ref available. `faramir run --env NAME=faramir://gh/token` still injects the token because it names no path. A brokered command that names `~/.config/gh/hosts.yml` to manage the file is blocked.

A link provides additional protection because Faramir reads the file:

| What happens to the file                                         | `[[secret.link]]`         | `[[secret.block]]`          |
| ---------------------------------------------------------------- | ------------------------- | --------------------------- |
| The agent's file tools cannot open it                            | Yes                       | Yes                         |
| A brokered command cannot print it                               | Yes                       | Yes                         |
| The file mode prevents the executor's UID from reading it        | Yes, checked and reported | No, the mode is not checked |
| The redactor replaces the value with a token wherever it appears | Yes                       | No, Faramir never reads it  |
| The broker can inject the value by ref                           | Yes                       | No                          |

**A path can have both a link and a block.** Faramir generates one rule because only the refusal message differs. The refusal names the link. If either entry has `--strict`, the stricter rule applies even when only the block is strict. Both entries remain visible in their respective listings, `faramir block ls` and `faramir link ls`.

## The sockets belong to their units

- With socket activation, systemd binds each socket according to `ListenStream=` and `SocketMode=` and passes the listening descriptor to the daemon.
- No configuration key sets a file mode. `--check` and `doctor` use stat to check the bound socket directly.
- The broker uses `socket_path` to connect to the keeper and executor. Outside systemd, each daemon binds its own socket at that path. `init` writes the configuration and units together to keep them consistent.
- The broker binds its own ssh-agent socket. Its mode is fixed in the code that sets it, so you cannot widen access beyond the group named by `exec_group`.
- Only `[server]` accepts `allowed_group`. This client group includes the agent's own UID. The sole client of `[keeper]` and `[executor]` is the broker, identified by `allowed_user`. Setting a group in either section stops loading with an unknown-key error that lists the valid keys.

## The install gate, and the same gate at startup

`faramir broker --check` exits non-zero if it finds a problem that compromises the broker's protections. Run it as the broker's own account:

```sh
sudo -u faramir-broker faramir broker --check
```

The broker has no configuration flag or fallback path. It reads `$FARAMIR_CONFIG` or [finds the file](operating.md#finding-the-install) from the installed unit and sorted drop-ins. To select a file explicitly, put the variable after sudo: `sudo -u faramir-broker env FARAMIR_CONFIG=FILE faramir broker --check`.

Running the check as root can hide permission problems because root can read files the broker cannot. It also skips the `allowed_user` check because the broker's UID won't match root's.

| Fails on                                                                        | Because                                                                                                                                                                                     |
| ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| An unknown key or `[section]`, or a value out of range                          | An invalid setting could appear to be in effect. The loader reports the error and exits 2.                                                                                                  |
| A managed file that exists but failed to load                                   | The redactor lacks its values, so a command could print them in the clear.                                                                                                                  |
| Two managed files defining the same ref with different values                   | The broker uses one value. The other remains on disk without redaction.                                                                                                                     |
| A ref with a value too short to redact                                          | The broker rejects the value at load time and cannot redact it. `init` warns and continues because it can't lengthen a secret. `doctor` fails.                                              |
| A `[[secret.link]]` entry whose file is missing or cannot be read               | The exit code signals a missing credential. The broker keeps running. See [when a link breaks](#when-a-link-breaks).                                                                        |
| An `[ssh] key` the SSH agent cannot load                                        | `ssh-add` rejects passphrase-protected or unreadable keys and paths to the `.pub` file. The broker cannot reach managed hosts that require the key.                                         |
| A missing `[sudo] helper`, PAM service file or `notify_command` program         | A missing helper or PAM file makes `sudo` report authentication errors on every escalation. Without the notifier, pending questions go unannounced.                                         |
| `[keeper]` or `[executor] allowed_user` naming an account other than the broker | Only the broker may use these sockets. Another client could read all decrypted values through the keeper or run commands through the executor without policy checks, redaction or auditing. |
| Any world permission bits on the bound broker socket                            | World access can expose the broker to every account regardless of `allowed_group`. The check uses stat on the socket and reports an unbound socket as unchecked.                            |
| An audit log that cannot be written                                             | The broker refuses any command it cannot record.                                                                                                                                            |

**The broker checks every request against the rules below.** Both `init` and `doctor` run `--check` for broader installation diagnostics. These diagnostics don't replace the request-time checks.

### When the broker refuses to run anything

**The broker serves `run` and `redact` only if it successfully loaded every managed file it found and no two files give one ref different values.** This applies to `run` because the broker uses the same set of values to redact command output.

- **An empty value set is valid.** The broker can run commands if you configured no secrets, haven't written the store yet, have no matching files or have lost all linked files. There's no value to redact in these cases. The broker logs the empty set at startup, `status` reports `count: 0` alongside any unmatched pattern and `doctor` warns.
- **A managed file load failure returns `no_secrets`** with the reason. The broker still starts and answers `status` and `refs` requests.
- **A ref with different values in two managed files returns `no_secrets`.** Only one of the values would be redacted. `sudo faramir doctor` names the ref and the files. Remove the ref from one file with `sudo faramir vault edit`.
- **An undefined ref returns `unknown_secret`.** The absence of a particular ref doesn't affect whether the broker serves other requests.
- **If the keeper becomes unreachable, the broker can reuse the last set if it was complete and read at least one managed or linked file.** It marks the set unconfirmed and retries on the first request after the refresh interval. If a managed file had failed to load or two files disagreed about a ref, the broker keeps refusing. On a cold start, or if the last set came from no files, it has nothing to reuse, so it refuses to run commands or redact output and returns `no_secrets`.

Two cases get a warning rather than a refusal:

- **The broker cannot distinguish an unmounted store from one you haven't written yet.** In both cases it serves requests without redacting anything. Check `status` and `doctor` for warnings.
- **SSH key errors do not stop the broker.** The broker logs an error if the SSH agent cannot load the key. Commands requiring that identity fail when they connect. `doctor` reports a missing `[ssh] key`. `init` records the path and creates a key pair if needed.

## What no setting changes

- **Nothing the broker starts receives the age key.** The broker doesn't hold the key, and no flag grants access to it.
- **Secrets are injected as environment variables only.** They never go into `argv`, which is visible in `ps` and `/proc/<pid>/cmdline`.
- **`cmd` is an argument array.** The broker does not implicitly invoke a shell.
- **The broker runs the working tree as it is on disk.** There is no promotion step.
- **The request sets the working directory.** `faramir run` uses the current directory unless you supply `-C DIR` or `--cwd DIR`. The broker refuses a request without `cwd`. [Brokered sudo](escalation.md#where-a-brokered-sudo-runs) has additional rules.
- **Brokered sudo always requires human approval.** No setting expands what one approval covers. You can enable brokered sudo only at installation with `--allow-sudo`. There is no configuration key for it.
- **Every run must be confined to a cgroup and reaped there.** Otherwise Faramir refuses the run. `init` sets `Delegate=` on the executor unit for every installation.
- **`redactions` reports only counts.** It never includes values.
