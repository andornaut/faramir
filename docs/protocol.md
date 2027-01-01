# Wire protocol

Three Unix sockets carry newline-delimited JSON, normally one request and one response per connection. A `redact` stream exchanges multiple request/response pairs on one connection.

| Socket                     | Who may connect                           | What it does                   | Request limit |
| -------------------------- | ----------------------------------------- | ------------------------------ | ------------- |
| `/run/faramir/broker.sock` | the agent (`0660 root:<client-group>`)    | run commands, list refs        | 256 KiB       |
| `/run/faramir/keeper.sock` | the broker (`0660 root:<broker's group>`) | return decrypted values        | 65536 bytes   |
| `/run/faramir/exec.sock`   | the broker (`0660 root:<broker's group>`) | fork a command on a passed PTY | 1 MiB         |

Root owns both internal sockets. Their permissions prevent the keeper and executor from connecting under their own uids. A child with access to the executor socket could run commands without broker authorisation or logging.

All three daemons close the connection if no request arrives within 30s. Before closing, the broker returns `timeout` and the executor returns `bad_request`. The keeper sends no response.

## version

Every request on all three sockets must include `version`, the sending binary's version string. The receiving daemon rejects a mismatch before checking the op.

The three daemons run the same binary under separate units. The agent runs that binary as the CLI. If two versions are running on one host, a process was still running when an install replaced the binary. The daemon reports the mismatch like this:

```json
{
  "version": "<this daemon's>",
  "error": {
    "code": "bad_request",
    "message": "the caller names faramir <the caller's> and this is faramir <this daemon's>: restart it with `sudo faramir reload`"
  }
}
```

Every broker error response includes the broker's `version`. This lets [`doctor`](operating.md#checking-an-install) report version skew even when the mismatch prevents it from querying the version through an op.

`status` also includes `build`. Unstamped builds from a checkout report the version `dev`. When revision information is available, `build` identifies the commit and adds `-modified` for uncommitted edits. Release builds leave it empty because the version identifies the release. An unstamped binary built from a released module can report that release's version too.

`doctor` compares `build` when the versions match. Since `build` is separate from `version`, only a change of release triggers the refusal above. Rebuilding alone doesn't.

If the caller omits `version`, the daemon rejects the request and reports the omission. Without this check, a mismatch could produce a misleading unknown-op error or cause the daemon to silently ignore a field it no longer reads.

## The broker socket

In addition to socket permissions, the broker checks `SO_PEERCRED` against `[server] allowed_group`. Every audit record includes the peer's uid, gid and pid.

| Op            | Does                                                                                                                                                                                                                                                                 | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `run`         | run a command                                                                                                                                                                                                                                                        | This is the default if `op` is absent. The broker rejects an unknown `op`.                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `redact`      | scrub text the caller already holds                                                                                                                                                                                                                                  | This deliberately provides an oracle. The audit records the input size and which secrets matched, never the text.                                                                                                                                                                                                                                                                                                                                                                                                   |
| `refs`        | list ref names only                                                                                                                                                                                                                                                  | The response contains `refs` (an array of names without the `faramir://` prefix) and `exit_code`. It omits `output`. `faramir refs` prints one `faramir://` URI per line. With `--json` it prints the response. If the store is degraded, the list still includes all refs that loaded. In that case `exit_code` is `1` and `warning` gives the same counts as `status` under `degraded`.                                                                                                                           |
| `status`      | return JSON in `output`: `version`, `build`, `config`, the managed store under `secrets` (`patterns`, resolved `files`, `count`, load `errors`, `unresolved_patterns`, a `links` count, `degraded_links`), `degraded`, `ssh.configured`/`ssh.usable`, `sudo.enabled` | The response reports whether values exist but never reveals them. Store paths are not secret: `config` names the `0644` config file whose `[secret]` patterns give the directory. `files` shows which globs resolved, never file contents. The broker counts linked files without disclosing paths. `degraded` explains exit status `1`. For refs the redactor refused, it gives a count. `doctor` names them. For failed links, `degraded_links` gives the reason and the ref already listed by `faramir link ls`. |
| `refresh`     | re-read the managed store now                                                                                                                                                                                                                                        | Only root can request this. The response includes `refs`. `faramir vault` requests a refresh so redaction covers a rotated value before the command returns. The next regular check could take up to a second.                                                                                                                                                                                                                                                                                                      |
| `escalations` | list pending questions and report how an approved run ended                                                                                                                                                                                                          | Only root can request this. The response includes `questions` and, if the caller named a run that has ended, `finished`.                                                                                                                                                                                                                                                                                                                                                                                            |
| `answer`      | answer the question identified by `id` with `approved`                                                                                                                                                                                                               | Only root can answer.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `escalate`    | submit the PAM helper's escalation request                                                                                                                                                                                                                           | Only root can request this. The response includes `approved`, `outcome_code` and `reason`.                                                                                                                                                                                                                                                                                                                                                                                                                          |

The broker verifies root with `SO_PEERCRED` for the last four ops. The coding agent's account must never be able to approve its own requests or force decryption on every request. `status` and `refs` respond regardless of the state of the value set.

### run

```json
{
  "op": "run",
  "version": "…",
  "cmd": ["printenv", "ROUTER_PW"],
  "cwd": "/home/you/src/project",
  "env_refs": { "ROUTER_PW": "faramir://home/router/admin" },
  "timeout_sec": 600
}
```

| Field         | Required | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `version`     | yes      | Every request must include the sending binary's version. All three daemons reject a mismatch before checking the op. See [version](#version).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `cmd`         | yes      | Send a non-empty array of strings. The broker rejects a single string and explains how to fix the request. It never wraps the string in `sh -c`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `cwd`         | yes      | Use an absolute path to an existing directory. The broker resolves a relative `cmd[0]` against it. The CLI supplies its working directory and resolves a relative `-C` against it, so only direct socket clients can have a relative directory refused.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `env_refs`    | no       | Map `NAME` to `faramir://ref`. `NAME` must match `^[A-Za-z_][A-Za-z0-9_]*$` and must not be reserved. You cannot pass literal values.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `timeout_sec` | no       | Send a positive integer. The broker caps it at `[command] max_timeout_sec` and defaults to `[command] timeout_sec`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `stdin`       | no       | Encode the child's standard input as base64 in the request, up to 131072 bytes decoded. The broker monitors the connection for disconnects, so you cannot send input after the request. It rejects larger inputs to avoid running a command with partial data. Use `-i` to forward piped input through the CLI. Without `-i`, the CLI refuses a pipeline to avoid silently dropping input or consuming data the caller may still need in a loop. It accepts an empty anonymous pipe with no remaining writers because no more data can arrive. The CLI can inherit such a pipe when run as a subprocess. It always refuses a FIFO without the flag because another writer can reopen it. If you omit `stdin`, the child reads from `/dev/null` and sees EOF immediately. |

**Keep the write side open until you receive the response.** The broker reads the connection throughout the run. If a read fails, the broker treats the caller as disconnected, kills the run and records `abandoned`. A half-close looks like a disconnect, so closing the write side after sending the request kills the command as soon as it starts.

Incoming bytes indicate that the caller is still connected. The broker discards them, so a second request on the same connection gets no answer. Only a run needs this monitoring. It holds a `[command] concurrency` slot and could otherwise continue until its [timeout](configuration.md#what-a-flag-sets) expires.

The broker reserves the following `env_refs` names so an injected value cannot redirect the loader, the interpreter, sops or the agent relay. It accepts every other valid name:

```text
PATH  HOME  IFS  BASH_ENV  ENV  LD_PRELOAD  LD_LIBRARY_PATH
SOPS_AGE_KEY  SOPS_AGE_KEY_FILE  CREDENTIALS_DIRECTORY
SSH_AUTH_SOCK  SSH_AGENT_PID  SUDO_ASKPASS  FARAMIR_OPERATOR
```

**The broker sets `FARAMIR_OPERATOR`** for every command when `[server] agent_user` is configured. It identifies the operator whose host and home directory the command works on. The executor's uid is the same for every command, so it cannot identify the operator. Reserving the name prevents callers from specifying another account. On hosts that allow sudo, [the grant keeps it across sudo](escalation.md#what-a-brokered-command-keeps-across-sudo). Otherwise `env_reset` would drop it.

### redact, and streaming it

`{"op": "redact", "version": "…", "text": "…"}` returns a standard response with the scrubbed text in `output` and an `exit_code` of 0. No command runs. The op requires `text` and reads only one other field, `more`.

If the text exceeds the request limit, send chunks **over one connection**. Mark every chunk except the last with `{"more": true}`. Long lines in JSON documents, minified bundles and `base64 -w0` output can require splitting even within a value.

The broker uses one redactor per connection. It buffers a tail longer than the longest rendering of any value, so it can match a split secret when the rest arrives. Opening a connection per chunk would leave split values unredacted.

- `more` must be a boolean. If the broker cannot keep stream state, it rejects a request that promises more chunks with `bad_request`.
- The broker writes one audit record with totals for the entire stream when it ends, even if the peer abandons it.
- The first request must arrive within 30s. The stream may idle for up to `[command] max_timeout_sec` between chunks because `faramir redact -- command` sends chunks as the command produces output.

### escalations

Use `escalations` with the optional `wait_sec` to wait for a question on one connection instead of polling every second. The broker caps the wait at 60s. It returns at most one question. If another command asks to sudo while a question is pending, the broker refuses it without queuing it.

Each question includes `caller` (the account that requested the command, never the account it runs as), `received` (when `sudo` asked, in RFC 3339 format), `waiting_sec` and `expires_in_sec`.

To follow a run you approved, pass its log id in the optional `await_log_id` field. When the run ends, the response includes `finished` with `log_id`, `exit_code`, `duration_sec`, `waited_sec`, `timed_out`, `error` and, for a substitute exit code, `status_unknown`. The poll returns as soon as the run ends, even if time remains in `wait_sec`.

If the command never started, `exit_code` is `null` and `error` explains why. Zero would imply a clean exit. If the executor never reported a status, the response includes a substitute code and `status_unknown`.

The broker retains the last approved run's result after a watcher reads it. Two watchers can both see the result, but only if they name that run. A watcher with no approval to follow gets no result.

If you're already displaying a question, pass its id in the optional `showing_id` field. Instead of returning the question immediately, the poll waits until someone answers, the question expires or the run ends. This lets a watcher detect an answer from another watcher while the prompt is open.

For `escalate`, `procs` lists the ancestors of the requesting `sudo` process, most recent first. Supply a non-empty array of integer pids greater than 1. `0` and negative numbers refer to process groups in `kill`. Pid 1 belongs to `init`, which is never a brokered command.

The broker asks the [executor](#the-executor-socket) whether any of those pids belongs to a command it started for a live run. The executor checks the pid against a handle it obtained at fork time so a reused number cannot match. If no live run matches, the broker refuses the request without prompting anyone.

While a question is pending, the op blocks until someone answers, the question expires or the broker stops. `sudo` waits throughout as part of authentication.

`outcome_code` identifies the outcome in one word. `reason` explains it in a sentence. Clients can use the code to handle an explicit refusal differently from an unanswered question without parsing the message. `faramir logs` reads the same code from the audit record.

| Code               | Means                                                                                                                                   |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------- |
| `approved`         | A human approved this sudo or had already approved sudo for the same run.                                                               |
| `rejected`         | A human rejected the request.                                                                                                           |
| `expired`          | Nobody answered within `[sudo] timeout_sec`.                                                                                            |
| `not_quiescent`    | The broker overrode approval because it found another process under the executor's uid outside the run or could not complete the check. |
| `run_ended`        | The command exited before anyone answered.                                                                                              |
| `broker_stopped`   | The broker stopped or was already stopping when the request arrived.                                                                    |
| `other_command`    | Another brokered command was registered, so the broker could not ask for approval.                                                      |
| `unnamed_question` | The broker could not assign the question an id, so nobody could answer it.                                                              |
| `unowned_run`      | The executor could not match the requesting process to a live run.                                                                      |
| `no_grant`         | This host was installed without `--allow-sudo`.                                                                                         |

### Responses

```json
{
  "exit_code": 0,
  "output": "…redacted, ANSI-stripped, stdout+stderr merged…",
  "truncated": false,
  "redactions": [{ "token": "«SECRET:home/router/admin»", "count": 3 }],
  "log_id": "w5vq7dbf00002c",
  "timed_out": false,
  "duration_sec": 12.4,
  "invalid_bytes": 0
}
```

| Field                           | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `redactions`                    | The response gives counts without revealing values. A count of 0 when you expected a match indicates a configuration problem.                                                                                                                                                                                                                                                                                                                                                               |
| `log_id`                        | This identifies a record in `/var/log/faramir/audit.log`. The agent cannot read the log, but it can cite a record to the operator.                                                                                                                                                                                                                                                                                                                                                          |
| `invalid_bytes`                 | This counts invalid UTF-8 bytes replaced by `U+FFFD`. A non-zero count indicates binary output.                                                                                                                                                                                                                                                                                                                                                                                             |
| `waited_sec`                    | This measures how much of `duration_sec` the command spent waiting for its own escalation. It appears only when a `sudo` waited. The `run` record and `finished` include it too. `duration_sec` measures wall time from the broker's request to start the child through collection of the result, including the entire wait inside `sudo`. Reporting the wait separately lets you distinguish a slow answer from a slow command. The wait still counts towards `[command] max_timeout_sec`. |
| `escalation_code`, `escalation` | These fields appear only if a `sudo` inside the command was refused. `sudo` reports both rejection and expiry as authentication failures. Use the code to distinguish `rejected` from `expired`: retrying may help after an expiry. The broker uses the [escalate codes](#escalations) and writes both fields to the `run` record.                                                                                                                                                          |
| `truncated`                     | The output reached the size limit.                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `status_unknown`                | This appears only if the executor never reported an exit status. The broker preserves output but substitutes a non-zero `exit_code`, so `137` here does not indicate a signal kill. The `run` record includes this flag too. If the command failed to start, you get an `error` response instead: `exec_failed`, `not_found` or `not_executable`.                                                                                                                                           |
| `abandoned`                     | The broker killed the run before its timeout because the caller disconnected. This appears only in the audit record because no caller remains to receive a response. `timed_out` means the command took too long.                                                                                                                                                                                                                                                                           |

A `redact` response omits `timed_out` and `duration_sec`. On failure, the broker adds `error` and normally sets `exit_code` to null. An `audit_failed` response preserves the command's outcome and redacted output where known, but the CLI exits nonzero. The command may have run. Verify its effects before retrying.

```json
{
  "error": {
    "code": "not_found",
    "message": "ansible-playbook: not found on the broker's PATH (…)"
  }
}
```

| Code                     | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bad_request`            | The request is malformed or its `version` differs from the daemon's. Check for invalid or reserved environment variable names, malformed `faramir://` references and a `cwd` that is missing or isn't a directory.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `unknown_secret`         | The ref is missing from the managed store and links, its linked file failed to load, or the broker refused it at load time because it couldn't redact it.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `unknown_question`       | `answer` named a question that is no longer pending. Someone may have answered it or the command may have stopped waiting.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `busy`                   | The broker reached `[command] concurrency`, or a `refresh` timed out waiting for an existing reload. Retry the request.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `escalation_in_progress` | Another command is awaiting approval or holds an active escalation. The message names that command. **This refusal is terminal, so do not poll with retries.** The broker cannot run other commands during the escalation and did not run or queue yours. Run it again once the named command has finished. This applies only on hosts installed with `--allow-sudo`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `not_quiescent`          | The broker overrode approval because it found a process under the executor's uid outside the run, which could have used the escalation, or because it could not complete the check. The `sudo` fails. Run the command again once the host is quiet.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `no_audit`               | The broker could not write to the audit log, so it refused the command. This applies only to `run`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `audit_failed`           | The broker could not write the audit completion record. The response preserves the command's output and outcome where known, but the CLI reports failure. Verify the command's effects before retrying.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `blocked`                | **Do not retry.** The same command will remain blocked. It would print a blocked or linked file, run a blocked command, name one of faramir's own directories or operate on the installation itself. The message identifies the match and its list (blocks or links). For a path it gives the ref. For a command entry it explains how to remove the block. For faramir's own directories, which are outside both lists, it refers you to the operator. A command entry blocks execution. A blocked or linked path normally restricts only commands that read the file. Other operations are allowed unless the path was added with `--strict`, which refuses [every command that names it](configuration.md#refusing-every-mention-of-an-entry). No command may name faramir's own directories for any reason or run faramir's own commands by any route. These broker rules differ from the guard's: see [the brokered route](configuration.md#the-brokered-route). They apply only to `run`. |
| `no_secrets`             | The redactor is missing managed values. A matching managed file failed to load, two managed files define a ref with different values, the keeper never answered and no value set was loaded, or a linked ref conflicts with a managed one. The broker refuses both `run` and `redact` in these cases. `status` and `refs` always respond. If a pattern matches no files, the broker expects no values from it and continues serving requests. If a `[[secret.link]]` entry simply fails to load, the broker knows which ref is missing. It refuses only that ref with `unknown_secret` and continues serving the rest.                                                                                                                                                                                                                                                                                                                                                                          |
| `not_found`              | The program is missing at the path in `cmd[0]` or from `[command.env] PATH`. Like the shell, `faramir run` exits with 127.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `not_executable`         | `cmd[0]` exists but the kernel cannot execute it. It may be a directory, a device, a file without execute permission or a file with no interpreter or recognisable magic bytes. The corresponding shell exit code is 126.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `exec_failed`            | The program failed to start for another reason. The executor may be unable to enter the working directory (except for a [brokered sudo](escalation.md#where-a-brokered-sudo-runs) starting in `/`), the argument list may be too long or an argument may contain an invalid byte.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `internal`               | The broker failed to render the response. The request was valid.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `forbidden`              | The peer's uid or gid lacks permission, or a non-root peer requested one of the four root-only ops.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `too_large`              | The request exceeded the 256 KiB limit, which is a [constant rather than a key](configuration.md#what-is-not-a-key-at-all).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `timeout`                | No request arrived within 30s, or a redact stream was idle longer than `[command] max_timeout_sec`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |

There is no command allowlist, so there is no `denied` code. Messages identify the failure and where to fix it so the agent can correct it in one turn. For example, if a program is missing from `[command.env] PATH`, the message names that setting.

## The keeper socket

In addition to socket permissions, the keeper checks the peer's uid against `[keeper] allowed_user`. It cannot use a group check because the only available group includes the agent. The keeper supports two ops and **never returns the age key**. Returning it would defeat the purpose of running a separate service.

```json
{"op": "get_values", "version": "…"}
{"values": {"home/router/admin": "…"},
 "state": [{"path": "/etc/faramir/secrets/x.sops.yml",
            "mtime_unix_nano": 1743160000000000000, "size": 812}],
 "errors": [], "unresolved_patterns": [], "shadowed_refs": {}}
```

`get_values` always returns the full set of managed values it could load. The redactor needs the whole set because a managed host can print a credential even if no command injected it. The keeper samples `state` before decrypting and returns those fingerprints with the values. That way the next check detects any edits made during decryption. Sampling after decryption could instead mark old values as current and miss the edit.

```json
{"op": "get_state", "version": "…"}
{"state": [{"path": "…", "mtime_unix_nano": 1743160000000000000, "size": 812}],
 "errors": [], "unresolved_patterns": []}
```

Requests trigger `get_state` checks [at most once a second](redaction.md#the-value-set-is-everything-the-keeper-manages). The keeper expands the managed store's globs on each check, so new files appear without a restart. Directory permissions (`2750 root:faramir-keeper`) prevent the broker from checking the files itself. The keeper can do this without the key or a call to sops.

- If the keeper cannot stat or decrypt a file, it lists the failure in `errors` and still returns the other results. It strips key material from the messages before sending them over the socket.
- `unresolved_patterns` lists entries that matched no file. This is normal on a first install before anyone has written to the secrets directory. An existing file that fails to open is different: the redactor cannot tell which values are missing. The daemon keeps running in both cases. An unreadable file fails both `faramir broker --check` and `faramir doctor`. For an unmatched entry, `--check` logs it and `doctor` warns, failing only if the directory could not be searched.
- `shadowed_refs` appears only on `get_values`. It lists refs that different managed files define with different values. Only one of those values reaches the redactor, so the broker refuses `run` and `redact` with `no_secrets` and `doctor` reports a failure under `shadowed refs`.
- The keeper closes the connection without responding to oversized or malformed requests. The one exception is a JSON `null` payload, which gets `bad_request`.

```json
{
  "error": {
    "code": "unsupported",
    "message": "unsupported op \"get_age_key\"; the keeper serves 'get_values' and 'get_state' only"
  }
}
```

## The executor socket

To run a command, the broker sends one request with a single file descriptor as ancillary data:

```json
{"version": "…",
 "argv": ["/usr/bin/printenv", "ROUTER_PW"],
 "cwd": "/home/you/src/project",
 "env": {"ROUTER_PW": "…"},
 "run_id": "3f8c…",
 "timeout_sec": 600,
 "kill_grace_sec": 5}

{"exit_code": 0, "timed_out": false}
```

If the caller supplied `stdin`, the broker forwards it under the same name, encoded as base64.

The descriptor is the **slave** end of a PTY the broker created. The broker keeps the master and reads the child's output directly for redaction and auditing. Once the child has the slave, the broker and executor must each close their copy or the master will never reach EOF.

The broker resolves `argv[0]` to an absolute path. The executor passes `argv` and `cwd` to the child as received.

When the [brokered sudo rewrite](escalation.md#where-a-brokered-sudo-runs) applies, the broker sends `/` as `cwd`. Unless sudo starts a login shell, the broker also inserts `-D` and the caller's directory after `argv[0]`. Options that rule out the rewrite leave the caller's directory and arguments intact.

The executor checks the program only if it fails to start. It then identifies the cause and returns `not_executable` or `exec_failed` instead of reporting a run with no status. The executor's uid cannot access the age key, audit log or SSH key. Socket permissions also prevent that uid from connecting to this socket. If a signal kills the child, the exit code is `128+signal`.

The broker assigns `run_id` so the executor can associate a `sudo` request with the command the operator saw. On hosts without an escalation grant, the id is empty. The executor cannot attribute requests to that run, so nothing in it can sudo.

Two more ops share the socket. Specifying `"op": "exec"` or omitting `op` selects the command request above.

```json
{"op": "quiescent", "version": "…"}

{"quiescent": false, "detail": "1 process(es) are running as the executor outside any brokered command (4821 (sleep))"}
```

Before an escalation takes effect, the executor checks for processes running under its uid outside the daemon and its confined runs. The broker cannot see those processes because its unit sets `ProtectProc=invisible`. Any such process or any failure to complete the check prevents escalation.

```json
{"op": "owner", "version": "…", "procs": [4821, 4820, 4815]}

{"run_id": "3f8c…", "detail": "pid 4815 is the command this run was forked as, and is still running"}
```

When a command requests [escalation](#escalations), the broker sends the process ancestry the PAM helper collected in `procs`. Only the executor can identify the run because it forked the child and the broker never sees the child's pid at fork time. If no run owns any listed process, the executor returns an empty `run_id` and explains why in `detail`. The broker treats every failure as an empty `run_id`.

A pid alone cannot prove ownership because the kernel can reuse it once the process is reaped. The executor cannot reliably check the start time either. When a brokered command executes `sudo`, its `/proc` entry becomes root-owned and `ProtectProc=invisible` hides it from the executor's uid.

Instead, `clone3` returns a pidfd before exec. It identifies the specific process. Sending signal `0` through the pidfd checks whether that process is still alive. If so, the kernel cannot yet have reused its pid. A kernel without `CLONE_PIDFD` leaves the run unowned, so nothing inside it can sudo.

The executor returns `bad_request` for an unknown op and names it in the message. It rejects a broker from another release earlier, during the [version](#version) check.

The executor enforces the timeout because it controls the run's cgroup. **The broker cancels a run by closing the connection.** The executor kills and drains the entire cgroup, including any `setsid` child that left the process group. This also prevents orphaned processes from retaining credentials in their environment if the broker dies mid-command.
