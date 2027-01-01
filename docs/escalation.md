# Allowing sudo on the controller

Brokered commands run as `faramir-exec`, which has no sudo access by default. If a playbook also needs root to configure the controller, you must skip the controller with `--limit '!controller'`. To let a run request approval without changing the uid boundary, use `sudo faramir init --allow-sudo`.

Before enabling sudo, review [what one approval covers](#one-question-per-run-and-what-to-expect) and [which sandbox restrictions the grant removes](#what-escalation-costs-beyond-the-grant). See [the design rationale](design.md#allowing-sudo-on-the-controller).

For a pending request, [answer from a terminal the agent cannot control](#what-happens-when-a-command-runs-sudo). The [command reference](operating.md#sudo-requests) lists the options for approving or rejecting a request.

## The decision is made at `init`, per host

The grant is off by default. **Re-running `init` without `--allow-sudo` removes it.** Use `faramir doctor` to check whether a host has the grant.

You cannot enable it at runtime or through a config key. Granting access requires root to install files and change the executor's sandbox. The installer makes these changes:

- It adds a **password-required sudoers entry** for `faramir-exec` in `/etc/sudoers.d/faramir`. The `CWD=*` tag lets the executor pass `-D` to [set the working directory](#where-a-brokered-sudo-runs). Both sudo implementations support the tag, whereas sudo-rs before 0.2.14 lacks `Defaults runcwd`.
- It installs **faramir's PAM stack**, which asks the broker to authenticate the request. The [sudo implementation](#the-two-sudos) determines its location.
- It writes the variables a command keeps across sudo to an **environment file**, `/usr/local/libexec/faramir/sudo-env`.
- It **locks the executor's password** (`usermod -L`) so no password can authenticate that account.
- It generates `faramir-exec.service` **without the sandbox restrictions that would also apply to root**. See [what that costs](#what-escalation-costs-beyond-the-grant).

### The two sudos

Ubuntu 25.10 and later ship two sudo implementations, and both read `/etc/sudoers.d`. The original sudo supports the grant on all of these releases. sudo-rs supports it from Ubuntu 26.04. Ubuntu 25.10 ships sudo-rs 0.2.8, which is [too old](#minimum-sudo-versions), so select `sudo.ws` there. The `sudo` alternatives group selects `/usr/bin/sudo`: sudo-rs has priority 50 and the original, `sudo.ws`, has priority 40.

The implementations differ in how they select the PAM stack for a brokered command. To install the right stack, `init` checks the version banner of the binary that `sudo` resolves to rather than relying on package information.

|                             | The original sudo                                                                         | sudo-rs                                                                                        |
| --------------------------- | ----------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| PAM stack location          | `/etc/pam.d/faramir-sudo`, selected by `pam_service` and `pam_login_service` in the grant | a `# BEGIN faramir` block in `/etc/pam.d/sudo` and `/etc/pam.d/sudo-i`                         |
| Changes to shared PAM files | None                                                                                      | Each of the two files gains four auth lines: an account check and the three lines it can skip. |

For both implementations, a `pam_env` line in the PAM stack reads the environment a brokered command keeps across `sudo`. The original sudo also supports the sudoers setting `env_file`, but faramir uses the mechanism that works on both.

sudo-rs lacks `pam_service` and `env_file`. Its service names, `sudo` and `sudo-i`, are compiled in, so faramir installs its stack directly in those files. For the executor, the block runs three modules after checking the account. They decide the request, load the environment and end authentication. Every other account skips all three and continues with the original stack. If a missing module or an unparseable line sends `faramir-exec` to the stock stack, its locked password prevents authentication.

**The branch's jump count must be exact.** `default=3` skips the three modules after the branch. A jump one line short would send other accounts directly to `sufficient pam_permit`, authenticating them without a password. A jump is reliable only within one file. Faramir therefore generates the branch and all three modules from one template to keep the count in sync, instead of using `auth include` for a separate file. `faramir doctor` checks the count on the host, and `init` refuses to leave a block it did not generate.

**On a sudo-rs host, run `faramir doctor` after a package upgrade.** `/etc/pam.d/sudo` is a dpkg conffile. If an upgrade installs the maintainer's version, it removes the block and all subsequent escalations fail. The `sudo grant` check reports a missing block. Re-run `init --allow-sudo` to restore it. The check also detects a mismatch if you switch sudo implementations through the alternatives group after installation.

<a id="minimum-sudo-versions"></a>

**Minimum versions.** The grant sets `noninteractive_auth`, which requires sudo 1.9.10 or later, or sudo-rs 0.2.9 or later. Before installing the grant, `init` checks it with `visudo` and reports the minimum version if an older version rejects it. If the validator is missing, installation proceeds with a warning.

**Refusals send no mail.** Only `y` or `Y` approves a request at the prompt. With the original sudo, a refusal or timeout fails authentication, which would normally trigger `mail_badpass` in `/etc/sudoers` and send mail to the `mailto` address. sudo-rs ignores that setting. The grant sets `!mail_badpass` only for the executor. Failed authentications by other accounts still send mail.

## Where a brokered sudo runs

A brokered command normally starts in the caller's directory as `faramir-exec`. If that account cannot enter the directory, the command fails before it runs.

With the grant, a top-level `sudo` that runs a command as root starts in `/`. Faramir adds `-D <cwd>` after `sudo` so root enters the caller's directory after approval. This lets you request approval even from a tree you never enrolled. A login shell (`-i`, `--login`) starts in `/` with its original arguments for any target account. It changes to the target's home regardless of its starting directory and stays in `/` only if it cannot enter that home.

The top-level rule applies only when `cmd[0]` resolves to the same file as `sudo` on `[command.env] PATH`. A `sudo` inside a script inherits the script's directory as usual.

Without the grant, faramir keeps the original arguments and starts the command in the caller's directory. It does the same for these `sudo` options, subject to the login shell exceptions below:

| Option                                                                                       | Why it is left alone                                                                               |
| -------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `-D`, `--chdir`                                                                              | The caller chose a directory.                                                                      |
| `-s`, `--shell`                                                                              | The shell uses its starting directory, so starting in `/` would change its behaviour.              |
| `-u` naming an account other than `root` or `#0`, or `-g` without `-u`                       | With `-D`, that account must enter the directory itself, which can fail where inheriting it works. |
| `-e`, `-l`, `-v`, `-K`, `-V`, `-h`, `-R` and their long forms                                | These options run no command, change the root directory or conflict with `-D` on sudo-rs.          |
| No command (including `-k` alone) or an unknown option, including an abbreviated long option | Faramir cannot safely rewrite the command.                                                         |

A login shell still starts in `/` with `-u` or `-g`, or without a command. Options such as `-D`, `-s` or an unknown option leave even a login shell in the caller's directory.

The question and audit records show the original command and working directory. If the command started elsewhere, the `run_started` and `run` records include the actual starting directory in `started_in`. If faramir added `-D`, they also include the directory it passed in `sudo_chdir`. `faramir logs <id>` displays these fields as `started in` and `sudo -D`.

## What happens when a command runs `sudo`

Leave a watcher running as root, in a terminal the coding agent cannot type into:

```bash
sudo faramir sudo watch
```

1. When `sudo` reaches the `auth` step of [faramir's PAM stack](#the-two-sudos), `pam_exec` runs the helper as **root**.

   The helper sends its ancestor pids to the broker, which asks the executor to match them to a live run. Only the executor can do this because it obtained a pidfd when it forked the process. A pid the kernel has since reused cannot match. If the executor finds no match, the broker refuses the request without prompting you. The command's environment contains no run identifier a caller could copy or pass on.

2. The broker records the question and keeps the helper's connection open while `sudo` waits for authentication.
3. Your watcher prints the question and reads your answer from **its** terminal:

   ```text
   faramir: Approve this command to run as root?
     id       9f2a1c
     log_id   w5vq7dbf000119
     cmd      ansible-playbook msmtp.yml
     cwd      /srv/ansible
     caller   you (uid 1000)
     host     controller
     received 2026-08-20 20:21:44 EDT (expires 97s, waited 23s)
     Approve? [y/n]
   ```

   | Field      | Meaning                                                                                                                                                                                                                                                                                                       |
   | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
   | `id`       | The question identifier. Use it to answer the request. It becomes invalid once the question is answered.                                                                                                                                                                                                      |
   | `log_id`   | The identifier in the audit log and the `run` record. Use it to look up the run later.                                                                                                                                                                                                                        |
   | `cmd`      | The caller's command appears on its own line to keep other fields visible. The broker quotes arguments containing control characters, quotes or spaces.                                                                                                                                                       |
   | `program`  | The resolved program path appears only if it differs from argv[0]. For example, a relative path may resolve to a program in a tree the agent can modify.                                                                                                                                                      |
   | `caller`   | Check this uid to see who requested the run. Several accounts can belong to the client group. This field never identifies the execution account, which is always the executor.                                                                                                                                |
   | `received` | The wall clock time when `sudo` requested approval. Compare it with other timestamps in the terminal. It uses the date and zone from the day heading in `faramir logs`, with the row time between them.                                                                                                       |
   | `expires`  | The time you have left to answer before the broker refuses the request.                                                                                                                                                                                                                                       |
   | `waited`   | How long the command had been waiting since `sudo` asked, measured when the watcher printed the line. The value appears only if it rounds to at least one second and never updates. Startup, password entry or a polling round trip can account for a second or two, even if the watcher was already running. |

   **Colour.** When stdout is a terminal, the watcher displays the first sentence in bold, colours the labels and dims the two ids. It leaves other values uncoloured to distinguish caller input from the prompt. Outcomes use the same green and red as the `faramir logs` outcome column. Use `--color=never` or [`NO_COLOR`](https://no-color.org) to disable colour, or `--color=always` to keep it through a pipe.

4. Type `y` or `Y` to approve. One approval covers [the entire run](#one-question-per-run-and-what-to-expect), including every subsequent `sudo` call until the command exits. A blank line repeats the prompt. Any other answer, including `yes`, rejects the request.

   If you do not answer, the request expires `[sudo] timeout_sec` seconds after the broker raised it. The default is 120 seconds and the maximum is 3600 seconds. `sudo` then fails, and running the command again prompts you again. The timeout never exceeds `[command] max_timeout_sec` because the command waits inside `sudo` throughout. A longer timeout could let you answer after the broker had killed the run. The watcher uses the broker's deadline:

   ```text
     Approve? [y/n]
     w9h4d78d000016 expired
   ```

   At expiry the watcher stops waiting for input and resumes polling. Otherwise it could not display the next question until you pressed a key.

5. On approval, the helper exits `0` and PAM's `auth` stack continues to `pam_permit`. Otherwise the helper exits with a non-zero status and `requisite` stops authentication immediately. Since `sudo` reports the same authentication failure in every case, `faramir run` prints the reason on exit and saves it in the `run` record:

   ```text
   faramir run: escalation rejected: rejected by root (pid 1000)
   faramir run: escalation expired: nobody answered within 120s
   ```

   Even with `--quiet`, you see the reason so you can decide whether to try again.

6. The audit log records every request, approved or refused. For requests matched to a run, it identifies the command, the corresponding `run` record and who answered, if anyone. Use `outcome_code` to distinguish `expired` from `rejected` without matching the sentence in `outcome`. `faramir logs` displays `approved` and `rejected` unchanged but shortens other codes to labels (`expired` appears as `timed out`). Filter on the record's `outcome_code` for consistent results. See [protocol.md](protocol.md#escalations) for all codes.
7. `sudo watch` prints how an approved run ended:

   ```text
     w5vq7dbf000119 started
     w5vq7dbf000119 exited 0 in 1.0s (40.0s waiting to be approved, 41.0s total)
   ```

   Each line identifies the run because other output may appear before the result. The watcher reports the result as soon as the run ends, without waiting for the poll to time out. For waits of at least one second it shows the running time excluding the wait, the wait itself and the total elapsed time. For shorter waits it shows only the total. `[command] max_timeout_sec` applies to the total.

   Other possible results are:

   - `exited 2 in 3.1s, timed out` if the command timeout ended the run.
   - `failed: <reason>` if the outcome includes an error.
   - `ended, no exit status` if the outcome has no error or exit status.
   - `exit status unknown` after a substitute code if the executor did not report the actual status.

   If you refuse a request, the watcher prints `<log_id> rejected:` followed by your answer in quotes and reports nothing more for that run. Another command can start immediately and request approval once it is the only run. As usual, the broker writes the refused command's `run` record when it ends.

Your decision authenticates the request to `sudo`. No password is created, stored, injected or typed. The broker uses `SO_PEERCRED` to verify that the answer came from root.

**Wait for the prompt before typing.** After displaying a question and just before its `Approve? [y/n]` prompt, `sudo watch` flushes the terminal's input queue and discards any lines it already read. Keys pressed while no question was pending never count as an answer, even if a question appears immediately afterwards. Type your answer again at the prompt.

**All watchers show the same question.** When one answers, the others dismiss the prompt, print `<log_id> no longer pending` and wait for the next question. They do the same if the run ends, or print `expired` if the question expires. Only the watcher that answered prints `started` or `rejected:` and reports the outcome of an approved run. If two answers arrive together, the broker refuses the second and the watcher reports `closed without approval`.

**Watch from a terminal the agent cannot control.** The socket check verifies the account sending the answer but cannot tell who typed it. The agent runs as _your_ account and can access any terminal you own. Both `tmux send-keys` and screen's `stuff` accept input from any process running as the user who started the session.

Use a console, an ssh session from another machine or a login as another account. `sudo watch` warns if it detects a multiplexer or a terminal owned by someone other than root. The deny rules allow only the faramir subcommands the agent needs in its own shell. They block the entire `sudo` group. These precautions make an attack harder but cannot prevent it.

**To answer without a watcher**, run `sudo faramir sudo ls` to list pending requests and exit. Then run `sudo faramir sudo approve 9f2a1c` or `sudo faramir sudo reject`. Rejection accepts an optional id because only one question can be pending.

With `--json`, `sudo ls` prints an array, which is empty if nothing is pending, and uses the same [exit statuses](operating.md#sudo-requests). A failed query prints nothing to stdout, only an error to stderr, so you can distinguish failure from an empty list.

Approve from your own shell only as a last resort. It leaves a valid sudo timestamp in a shell the agent can use. Consider `Defaults:<you> timestamp_timeout=0`.

You can set `[sudo] notify_command` at install time to announce pending questions. The broker does not wait for the notifier to finish or accept answers from it. Pass one argument per flag:

```sh
sudo faramir init --allow-sudo \
    --notify-command=/usr/bin/curl \
    --notify-command=--silent \
    --notify-command=--data \
    --notify-command='{prompt}' \
    --notify-command=https://notify.example.com/faramir
```

The broker passes the arguments directly to the program without a shell. A later `init` [reads the list back](configuration.md#what-a-flag-sets) and keeps the notifier if you renew the grant. Specifying the flag again replaces the whole list. Omitting `--allow-sudo` removes the notifier with the grant.

**Keep `{id}` off any channel the agent can read**, such as a shared chat room, a log file or a terminal it has open. The id is not a credential, but publishing it removes the need to guess which request to name in an approval command. Use `{prompt}` to describe the request without revealing the id. It is a single line with the question followed by the command in backquotes.

**The notifier runs under the broker's uid and sandbox, with less access than your account.** It can send a network request, but these restrictions limit local notifications:

- Its environment contains only a fixed `PATH`, so programs that depend on your session cannot work. A desktop notifier needs `DBUS_SESSION_BUS_ADDRESS` and access to `/run/user/<uid>`, which you own with mode `0700`.
- `PrivateTmp=` gives the unit a private `/tmp`. Files written there do not appear in your `/tmp`. Elsewhere, `ProtectSystem=strict` restricts writes to the broker's own directories.
- `wall` cannot write to another account's terminal. The unit's `NoNewPrivileges=` prevents it from gaining setgid `tty` privileges, and the broker does not belong to the `tty` group.
- `MemoryDenyWriteExecute=` blocks notifiers that generate code at runtime, such as Node.js or a JVM.

To see the same questions on your desktop, run `sudo faramir sudo watch` in your session, in a terminal the agent cannot control.

## One question per run, and what to expect

`ansible-playbook` calls `sudo` once for each task that uses privilege escalation. To avoid prompting you repeatedly, one approval covers every `sudo` call in that run and expires when the run exits. A second `faramir run` gets its own question.

These limits apply to requests and approvals ([see the reasoning](design.md#what-the-escalation-does-not-reach)):

- **Other brokered commands fail** with `escalation_in_progress` while a question is pending and until an approved run ends. This prevents other commands from using the approval. The refusal is final: the broker does not run or queue the command. Run it again afterwards.
- **The broker can refuse an approval** (`not_quiescent`) if it finds a stray process running under the executor's uid outside the run being approved. The `sudo` call fails. Run the command again once the host is quiet. If this persists, check the executor's journal for the process names.
- **You must trust the approved command with permanent root access.** Keep the code it executes under the operator's ownership and give brokered commands only read access. Otherwise the agent can write code that root will run.

## What a brokered command keeps across `sudo`

`sudo` discards the caller's environment because every brokered command shares the executor's uid and could supply its own values. The command gets its configured values from `/usr/local/libexec/faramir/sudo-env`, which root owns and the executor cannot write. Using `env_keep` would restore the caller's value under the same name.

A `pam_env` line in faramir's PAM stack reads the file and supplies the variables to the command. See [where the stack is and why it uses `pam_env` instead of `env_file`](#the-two-sudos).

The file contains two kinds of settings:

- **`[command.env]`** lets a command keep `TERM`, `LANG` and other configured variables across `sudo`. Set them with `--command-env` as described in [configuration.md](configuration.md#what-a-flag-sets).
- **`FARAMIR_OPERATOR`** identifies the host owner's account, which runs the coding agent. The broker sets it for every command, but `env_reset` would discard it. `SUDO_USER` cannot replace it because `sudo` sets that variable to the invoking account. Here that is the executor, whose home contains none of your configuration.

Only some `[command.env]` entries take effect. Variables from PAM cannot override values set by `sudo`, so `HOME`, `PATH` and `SUDO_*` retain `sudo`'s values. The installer silently omits `PATH` and `HOME` because sudo sets them itself. It warns when omitting these entries:

- **Invalid variable names.** `--command-env` splits on the first `=`. A newline in the name could introduce a second variable.
- **Names [forbidden for injected values](protocol.md#run).** The same restrictions apply here because variables from `pam_env` bypass `env_keep` and `env_check`.
- **Values containing a newline, carriage return or `#`.** When `sudo` loads the file through PAM, `#` starts a comment anywhere on the line, even inside quotes. Only the preceding text survives. Omitting the value avoids giving the command and its `sudo` call different values.

`faramir init` rewrites the file whenever it grants sudo. An install without `--allow-sudo` removes it with the rest of the grant.

## What escalation costs, beyond the grant

On a host with the grant, the installer removes these restrictions from `faramir-exec.service` because they would also restrict approved commands running as root:

| Dropped                                                                                                                                                                                                                                                                                                   | Why                                                                                                                                                                                                                                                         |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `NoNewPrivileges=`                                                                                                                                                                                                                                                                                        | It prevents every setuid binary from gaining privileges, so `sudo` fails regardless of the sudoers entry.                                                                                                                                                   |
| `CapabilityBoundingSet=` (empty)                                                                                                                                                                                                                                                                          | Even root cannot change file ownership or mount filesystems.                                                                                                                                                                                                |
| `ProtectSystem=strict`                                                                                                                                                                                                                                                                                    | A read-only filesystem causes host configuration to fail with `EROFS`.                                                                                                                                                                                      |
| `DevicePolicy=closed`                                                                                                                                                                                                                                                                                     | It restricts an approved task's device access to the PTY.                                                                                                                                                                                                   |
| Every seccomp-based directive: `SystemCallFilter=@system-service`, `SystemCallArchitectures=`, `RestrictAddressFamilies=`, `RestrictSUIDSGID=`, `RestrictRealtime=`, `LockPersonality=`, and `ProtectClock=`, `ProtectHostname=`, `ProtectKernelLogs=`, `ProtectKernelModules=`, `ProtectKernelTunables=` | Before systemd 255, any of these settings makes systemd re-enable `NoNewPrivileges=`, which prevents `sudo` from working. On every version, `@system-service` also excludes `@mount`, `@swap`, `@module` and `@reboot`, which an approved command may need. |

The unit retains `ProtectProc=invisible`, `PrivateTmp=`, `LimitCORE=0`, the supplementary groups, the umask and `AmbientCapabilities=`. Re-running `init` without `--allow-sudo` restores all the removed restrictions.

**The broker still enforces its own rules** before the command runs, independently of the unit. With or without the grant, it refuses commands that match a disclosure rule for a declared file. It also refuses any command naming a strict path or one of faramir's own directories. These rules matter because root can ignore file modes and read the age key.

`faramir doctor` checks hosts with and without the grant:

| Check               | Asserts                                                                                                                                                                                                                                                                                                                                                                                                                                                      | Without the grant                                |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------ |
| `sudo credential`   | `faramir-exec` has no passwordless sudoers grant (`NOPASSWD` or `Defaults !authenticate`) and no password of its own. Either would let it use sudo without the broker. If `sudo -l` cannot list entries, the result is unchecked. Otherwise a parse error could look like an empty sudoers file.                                                                                                                                                             | still checked                                    |
| `sudo grant`        | PAM denies access by default. The check matches `requisite`, `seteuid` and faramir's helper as whole fields. Only the sudo-rs branch may precede the helper, so nothing can approve a request before the broker sees it. You and the executor lack write access to the helper and environment file. `/etc/pam.d/other` cannot grant unconditional access. Both shared stacks must contain the branch on sudo-rs, and both must omit it on the original sudo. | `n/a`                                            |
| `cgroup delegation` | The executor unit has a delegated cgroup so even a child that calls `setsid` cannot outlive its run.                                                                                                                                                                                                                                                                                                                                                         | Missing delegation still fails the check.        |
| `ptrace scope`      | `/proc/sys/kernel/yama/ptrace_scope` must differ from `0` to avoid a warning. Use `sysctl -w kernel.yama.ptrace_scope=1` and add the setting in `/etc/sysctl.d`. This limits tracing between brokered commands. The daemons already mark themselves undumpable.                                                                                                                                                                                              | `n/a`, since `@system-service` excludes `ptrace` |
| `user namespaces`   | The check warns if the host does not restrict unprivileged user namespaces. The uid boundary still holds because a namespace maps only the executor's uid. The unit cannot set `RestrictNamespaces=`. Seccomp cannot read the flags `clone3()` takes, so systemd disables the call, and the executor needs it to start each run in its cgroup.                                                                                                               | `n/a`, since `@system-service` excludes `@mount` |

`init` leaves both sysctls unchanged because the same settings affect every container runtime and browser sandbox on the host.
