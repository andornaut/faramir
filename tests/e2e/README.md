# The end-to-end suites

Functional tests that drive a real `faramir` install: systemd units, three uids, a sops store, and an agent's account working in a project tree. `go test` covers the code; these cover what an operator gets after `faramir init`.

CI runs them on branch pushes, version-tag pushes, pull requests against main and manual dispatch: `fetch`, `up`, `run` over every suite, then `down`. A matrix gives each sudo implementation a separate runner, with jobs named `E2E (sudo)` and `E2E (sudo-rs)`. Each stack has a private-cgroup systemd container and an sshd host. Locally `make e2e` runs both stacks concurrently on one host. The Lint job checks these scripts with ShellCheck.

Run them by hand as well, against a tree you are about to release or while changing a suite, which is what the rest of this page is for.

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

`fetch` takes upstream's own builds, which are static, so the image needs no libc to match. Both the version and the sha256 are pinned in `e2e.sh`: these are what the suites decrypt and generate keys with, so a run that says a release is fit to ship says it about a tool named there. A digest that does not match is refused before the destination is written. Bumping a version means changing its digest too, which the refusal prints.

When all three are present, `fetch` checks them against the pins rather than downloading them again, so it is safe before every `up`; delete a file to replace it. It pins x86_64 and arm64 digests. On other architectures, supply the three binaries by hand.

`e2e.sh up` prepares two more in an isolated Go container: `faramir` from tracked source and `faramir-skew` reporting `9.9.9-skew`. The producer verifies their versions inside the container. The skew version differs from every supported normal version, including a `9.9.9` release.

The producer also writes `binaries.manifest`, binding the source revision, canonical source digest, version, dirty state and both binary digests. `E2E_PREBUILT=1 ./e2e.sh up` consumes that bundle after verification. CI prepares it once per exact source SHA and gives the same bundle to both fresh sudo stacks. `FARAMIR_BUILD_VERSION` defaults to `dev`; a version-tag producer and its consumers explicitly name the tag version without `v`. Tagged checks cannot consume a dev bundle.

All five binaries and the manifest are gitignored. `up` verifies a prebuilt bundle before it starts a stack and refuses missing or mismatched inputs.

## Running

```sh
./e2e.sh up                 # build, start the containers, bootstrap an install
./e2e.sh run                # every suite
./e2e.sh run logs doctor    # check-logs.sh and check-doctor.sh
./e2e.sh sh                 # a root shell in the container
./e2e.sh down               # remove every stack's containers, images and network
./e2e.sh both               # a stack per sudo implementation, at the same time
```

## The two sudo implementations

Ubuntu ships two behind one `sudo` alternatives group, and `faramir init --allow-sudo` writes a different arrangement for each: see [escalation.md](../../docs/escalation.md#the-two-sudos). The image installs both and pins the original; `SUDO` picks which one a stack's host runs.

```sh
SUDO=sudo-rs ./e2e.sh up && SUDO=sudo-rs ./e2e.sh run   # under sudo-rs
```

By default, every container, image and network name takes a suffix from `SUDO`, so the two stacks share nothing and can be up together. `./e2e.sh both` is that pair run concurrently, two logs per arrangement (`up` and `run`) and per uid under `$TMPDIR`. Each container's systemd roots under its own `docker-<id>.scope`, so the cgroup trees do not meet and each has a private cgroup namespace.

`SUDO` is `sudo` or `sudo-rs`, the implementations' own names rather than labels for them, so what a CI job is called, what you type and what the docs say are one word. Unset is `sudo`, which is what the image pins, and it takes the unsuffixed names.

`make e2e` from the repository root fetches inputs and runs `both`, refusing to replace existing stacks. It removes the stacks after a pass and keeps them after a failure for inspection. `make test` adds the race-enabled Go suite. Local `make lint` and CI's `make lint` use the same tool image and checks.

`up` is idempotent and rebuilds the binaries from the current tree unless `E2E_PREBUILT=1` selects a verified bundle. Run it to pick up a source change. `run` copies each script in fresh, so editing a suite needs no rebuild.

**`run` is single-shot.** The suites share one install and mutate it: a sudo grant is installed, agent configuration is written into the operator's home, and the last suite exercises uninstall and restoration. A second `run` without an `up` measures those leftovers and reports failures that are not regressions. `up` stamps a marker that `run` consumes, so a run against an already-used box warns and says what the failures below may be. `up` is the clean baseline.

**Naming suites is the same hazard from the other side.** Each leaves what the later ones examine (`check-project` enrols a Codex tree whose untrusted hook `check-doctor` then reports), so a set that is not a prefix of the run order is measured against a box its predecessors never set up. `run` warns about that too, and `./e2e.sh run logs doctor` above is one: useful while changing those two suites, and not a verdict on the build.

`check-secrets.sh`, `check-link.sh` and `check-block.sh` are the exceptions. The first rotates the shared `db/password` that most of the other suites redact against; the second adds refs to the running install and regroups two files in the operator's home; the third writes entries into the config and renders rules into the operator's settings. Each has an exit trap for restoring the shared baseline rather than leaving those changes for the next suite.

Each suite prints one line per check and exits non-zero if any failed.

## The containers

`faramir-e2e` runs systemd in a private cgroup namespace. `cgroup.sh` remounts only the container's own subtree writable with `SYS_ADMIN` before starting systemd; neither host cgroups nor host devices are exposed. `NET_ADMIN` configures loopback for the keeper's private network namespace. `SYS_PTRACE` lets the root PAM helper read cross-UID ancestry under `ProtectProc=invisible`, inside the container's PID namespace. Docker's AppArmor and seccomp profiles are disabled for this container so the installed systemd units can apply their own namespaces and syscall filters, including `clone3`. The container retains normal setuid behavior for the real sudo and PAM checks. `managed-host` is a second container running sshd, on a network of their own, so the SSH relay suite reaches a real server rather than a stub.

`bootstrap.sh` runs inside `faramir-e2e` and makes the install: an age key, a secrets store with known values, `faramir init`, and an operator account with an enrolled project tree.

## The suites

In run order, which is what the prefix rule above is about: a set named to `run` that is not a prefix of this table runs against a box its predecessors never set up.

| Script                | What it covers                                                                                                                                                                                                               |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `check-init.sh`       | `faramir init` against the layout in `docs/layout.md`, and which agents it writes rules for                                                                                                                                  |
| `check-project.sh`    | `faramir enrol`: the enrolment that protects a tree, the record of what was enrolled, and the credentials section                                                                                                            |
| `check-config.sh`     | changing a configuration: a flag plus a reload                                                                                                                                                                               |
| `check-disclose.sh`   | what the broker tells the account it keeps values from                                                                                                                                                                       |
| `check-plugin.sh`     | the opencode and Kilo Code plugins, pi's extension and Pi Roam's plugin, executed                                                                                                                                            |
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
