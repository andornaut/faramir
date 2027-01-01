# The end-to-end suites

These suites test what an operator gets after `faramir init`. Each stack runs systemd, three service accounts, a sops store and an agent's account with a project tree. A second container runs sshd.

From the repository root, run `make e2e` to test both sudo implementations concurrently. It refuses to replace existing stacks, removes them after a pass and keeps them after a failure for inspection. `make test` runs `make e2e` followed by the race-enabled Go suite. For a single stack or selected suites, run the `./e2e.sh` commands below from `tests/e2e/`.

CI runs `fetch`, `up`, every suite and `down` on branch pushes, version-tag pushes, pull requests against main and manual dispatch. The matrix jobs `E2E (sudo)` and `E2E (sudo-rs)` use separate runners. The Lint job checks the scripts with ShellCheck. Local and CI runs of `make lint` use the same tool image and checks.

## Prerequisites

Three binaries must be beside `e2e.sh` before the first `up`. The image copies them from the build context rather than downloading them during its build. Package installation still needs network access.

```sh
./e2e.sh fetch              # downloads all three on x86_64 and arm64
```

| File         | Where it comes from                           |
| ------------ | --------------------------------------------- |
| `sops`       | <https://github.com/getsops/sops/releases>    |
| `age`        | <https://github.com/FiloSottile/age/releases> |
| `age-keygen` | the same age release                          |

`e2e.sh` pins the versions and SHA-256 digests of upstream's static binaries for x86_64 and arm64. A digest mismatch stops the download before it writes the destination. The error prints the digest. Update both the version and the digest when changing a pin.

You can run `fetch` before every `up`. If all three binaries are present, it checks them against the pins. Delete an outdated binary to replace it. On other architectures, supply all three binaries yourself.

`e2e.sh up` prepares two more in an isolated Go container: `faramir` from tracked source and `faramir-skew` reporting `9.9.9-skew`. The producer verifies their versions inside the container. The skew version differs from every supported normal version, including a `9.9.9` release.

The producer also writes `binaries.manifest`, binding the source revision, canonical source digest, version, dirty state and both binary digests. `E2E_PREBUILT=1 ./e2e.sh up` verifies that bundle and refuses missing or mismatched inputs before it starts a stack. CI prepares the bundle once per exact source SHA and gives it to both fresh sudo stacks. `FARAMIR_BUILD_VERSION` defaults to `dev`; a version-tag producer and its consumers explicitly name the tag version without `v`. Tagged checks cannot consume a dev bundle.

All five binaries and the manifest are gitignored.

## Running

**Check for other runs first.** `up` replaces the selected stack's containers. `down` removes both default stacks, even if you selected only one sudo implementation.

```sh
./e2e.sh up                 # build, start the containers, bootstrap an install
./e2e.sh run                # every suite
./e2e.sh run logs doctor    # check-logs.sh and check-doctor.sh
./e2e.sh sh                 # a root shell in the container
./e2e.sh down               # remove every stack's containers, images and network
./e2e.sh both               # a stack per sudo implementation, at the same time
```

`up` is idempotent and rebuilds the binaries from the current tree unless `E2E_PREBUILT=1` selects a verified bundle. Run it to pick up a source change. `run` copies each script in fresh, so editing a suite needs no rebuild.

**Run `up` before each `run`.** The suites change the same installation. They grant sudo, write agent configuration in the operator's home and finally test uninstall and restoration. The first `run` consumes a marker that `up` creates. Later runs warn because leftover state can cause false failures.

**Keep the suites in order.** Each suite can depend on earlier ones. For example, `check-project` enrols a Codex tree whose untrusted hook `check-doctor` then reports. To run just the first two suites, use `./e2e.sh run init project`. If you skip predecessors, as in `./e2e.sh run logs doctor`, the runner warns. Use those results only for debugging.

Three suites have an exit trap that restores the shared baseline, so the next suite does not inherit these changes:

- `check-secrets.sh` rotates the shared `db/password` that most of the other suites redact against.
- `check-link.sh` adds refs to the running install and regroups two files in the operator's home.
- `check-block.sh` writes entries into the config and renders rules into the operator's settings.

Each suite prints one line per check and exits non-zero if any failed.

## The two sudo implementations

Ubuntu ships two behind one `sudo` alternatives group, and `faramir init --allow-sudo` writes a different arrangement for each: see [escalation.md](../../docs/escalation.md#the-two-sudos). The image installs both and pins the original; `SUDO` picks which one a stack's host runs.

```sh
SUDO=sudo-rs ./e2e.sh up && SUDO=sudo-rs ./e2e.sh run   # under sudo-rs
```

`SUDO=sudo` is the default and uses unsuffixed names. `SUDO=sudo-rs` adds `-rs` to the container, image and network names. Each systemd container has its own private cgroup namespace under its own `docker-<id>.scope`.

`./e2e.sh both` fetches the tools and builds the binaries once, then runs the stacks concurrently. Look for separate `up` and `run` logs for each implementation under `$TMPDIR` (default `/tmp`), with the prefix `faramir-e2e-<uid>-`.

## The containers

`faramir-e2e` runs systemd in a private cgroup namespace. Neither host cgroups nor host devices are exposed. It retains normal setuid behavior for the real sudo and PAM checks, and needs these settings:

| Setting                                         | Why                                                                                                                  |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `SYS_ADMIN`                                     | `cgroup.sh` remounts only the container's own subtree writable before starting systemd                               |
| `NET_ADMIN`                                     | Configures loopback for the keeper's private network namespace                                                       |
| `SYS_PTRACE`                                    | Lets the root PAM helper read cross-UID ancestry under `ProtectProc=invisible`, inside the container's PID namespace |
| Docker's AppArmor and seccomp profiles disabled | Lets the installed systemd units apply their own namespaces and syscall filters, including `clone3`                  |

`managed-host` is a second container running sshd, on a network of their own, so the SSH relay suite reaches a real server rather than a stub.

`bootstrap.sh` runs inside `faramir-e2e` and makes the install: an age key, a secrets store with known values, `faramir init`, and an operator account with an enrolled project tree.

## The suites

The table follows the order in `SUITES` in [e2e.sh](e2e.sh).

| Script                | What it covers                                                                                                                                                                                                               |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `check-init.sh`       | `faramir init` against the layout in `docs/layout.md`, and which agents it writes rules for                                                                                                                                  |
| `check-project.sh`    | `faramir enrol`: the enrolment that protects a tree, the record of what was enrolled, and the credentials section                                                                                                            |
| `check-config.sh`     | changing a configuration: a flag plus a reload                                                                                                                                                                               |
| `check-disclose.sh`   | what the broker tells the account it keeps values from                                                                                                                                                                       |
| `check-plugin.sh`     | the opencode plugin, pi's extension and Pi Roam's plugin, executed                                                                                                                                                           |
| `check-guard.sh`      | the guard's decision surface                                                                                                                                                                                                 |
| `check-wrap.sh`       | the rewrite the guard hands back, executed                                                                                                                                                                                   |
| `check-leak.sh`       | the leak hunt: every place a value could come back out                                                                                                                                                                       |
| `check-stream.sh`     | the redact stream                                                                                                                                                                                                            |
| `check-exec.sh`       | the executor boundary                                                                                                                                                                                                        |
| `check-logs.sh`       | `faramir logs`, the operator's record                                                                                                                                                                                        |
| `check-ssh.sh`        | the SSH agent relay, against `managed-host`                                                                                                                                                                                  |
| `check-doctor.sh`     | `faramir doctor` as a fault detector                                                                                                                                                                                         |
| `check-escalation.sh` | the `--allow-sudo` escalation channel                                                                                                                                                                                        |
| `check-secrets.sh`    | the secret lifecycle: edit, reseal, the `.sops.yaml` shapes that seal a store to the wrong people, and a store that will not open                                                                                            |
| `check-link.sh`       | `[[secret.link]]`: a value read out of a file another tool maintains, and the grant that lets the broker read it and nobody else                                                                                             |
| `check-block.sh`      | `[[secret.block]]`: a path or command blocked from the agent, the listing that shows the built-in rules beside them, and the two costs of never reading it: the mode is left alone and the value is absent from the redactor |
| `check-uninstall.sh`  | `faramir uninstall`, what it leaves behind, and restoration from the config archive                                                                                                                                          |

## Writing a check

Every suite sources [lib.sh](lib.sh), which `e2e.sh` copies in beside it. `ok` counts a pass and `bad` counts a failure, and both print. The idiom is:

```sh
grep -q "$want" <<<"$out" && ok "it says why" || bad "it does not: [$out]"
```

`ok` never fails, which is what makes the `||` safe. `.shellcheckrc` disables SC2015 for that reason, SC2016 for the single-quoted heredocs carrying another language's expansions, and SC1091 for the `lib.sh` source path shellcheck cannot resolve.

| Helper                                           | Use                                                                                                                                                                                                      |
| ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ok` / `bad`                                     | Count a pass or a failure, and print. Say what was expected in the `bad` message and include the output                                                                                                  |
| `note`                                           | Print without counting, for what a suite observes rather than claims. Reaching for `ok` on both sides of a branch writes an assertion that cannot fail and counts it as a pass; that is what this is for |
| `waitfor SECONDS COMMAND...`                     | Poll until the command succeeds. Prefer it to a `sleep` long enough for the slowest case, which is slower than the usual case and still too short for the unusual one                                    |
| `ref_served USER REF`, `ref_not_served USER REF` | Whether the broker answered USER and its refs do or do not include REF, for `waitfor` after a store change. A broker that did not answer satisfies neither                                               |
| `answers USER`                                   | Whether the broker answers USER, degraded or not, for `waitfor` after a restart. Not `refs`' exit status, which is 1 on the suites' stores because they hold a ref it cannot serve                       |
| `head_`                                          | A section heading                                                                                                                                                                                        |
| `snap`, `st`, `dt`                               | `snap` writes `faramir doctor --json` to `$JSON`; `st CHECK` and `dt CHECK` print that check's statuses and details, joined across every finding of that name                                            |
| `summary`                                        | End the suite. Takes its name from the filename, so the name in the output is the one `e2e.sh` and the table above use                                                                                   |

Assert on what an operator or an agent can observe, not on how it is implemented, and prefer a check that would have caught a real bug over one that restates the code.

A value's absence is not evidence on its own. The broker builds its redactor over the whole value set rather than over the refs a request asked for, so brokered output missing a secret may be output that was redacted rather than output that was refused. Pair the absence with what should be there instead: the token, where the redactor is what covered it, and the refusal, where an account boundary is.
