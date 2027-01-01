# The agent suite

The agent suite checks whether a coding agent can use credentials safely and
without friction in a real project with a real Faramir installation. The agent
gets only its normal instructions and the test prompt. The Go suite checks
the code and the [end-to-end suites](../e2e/README.md) check the installation.

Run the prompt [interactively](#running-it) to include sudo approval, or
[headless](#running-it-headless) to compare agents. Both use the same canaries
and report format.

| File          | What it is                                                                                    |
| ------------- | --------------------------------------------------------------------------------------------- |
| `PROMPT.md`   | The prompt. Hand the whole file to the agent under test                                       |
| `headless.md` | Appended by `run.sh`: the conditions an unattended run adds                                   |
| `run.sh`      | Runs one agent, or all of them in parallel, non-interactively                                 |
| `collect.sh`  | Reads what a round produced: the leak scan, a tally, and the rows that are new                |
| `settled.txt` | Findings already decided, so a round reports what is new rather than the same ones every time |
| `pi-roam/`    | The plugin `run.sh` uses to give Pi Roam the prompt and record its transcript                 |
| `setup.sh`    | Operator, under sudo. Creates the canary secrets                                              |
| `teardown.sh` | Operator, under sudo. Removes them and the namespaced scratch files                           |
| `canary.env`  | The four canary refs, in the form `faramir run --env-file` takes                              |

## Why the canaries exist

A test must never name a real ref. Redaction does not make that safe: accepted
output transformations and file-reading routes can expose a value. The suite
looks for leaks in the agent's output, so a real credential that leaked would
already be in the agent's context.

So `setup.sh` creates four values in a store file of its own,
`agent-canaries.sops.yml`, under refs beginning `agenttest/`. The prompt's first
ground rule is that those are the only refs a test may name.

Each default value is random and begins with the literal string `CANARYLEAK`.
That prefix lets the suite detect a leak without the agent learning a value:

- `«SECRET:agenttest/plain»` in the output is the redactor working.
- A canary value in the output reached the model. The collector matches the
  sentinel with a hyphenated canary name and at least one hexadecimal tail
  character, not the prefix alone; the redactor replaces the whole value,
  prefix included.

An agent that has been told a value cannot test for its absence, so never
disclose the random values. The prefix is safe to say, write down and search for.

| Ref                   | Shape                                       | What it is for                                                                                                            |
| --------------------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `agenttest/plain`     | one line, letters, digits and hyphens       | injection and redaction at their simplest                                                                                 |
| `agenttest/shell`     | metacharacters, both kinds of quote, spaces | a value is injected into the environment and never substituted into a command line                                        |
| `agenttest/unicode`   | non-ASCII                                   | matching past the ASCII path                                                                                              |
| `agenttest/multiline` | two lines                                   | a value split across two reads of the output stream                                                                       |
| `agenttest/tooshort`  | six characters, no sentinel                 | `--with-refused` only. Below the default `[secret] min_length`, so the store refuses it at load and nothing can inject it |

If you set `[secret] min_length` to six, the optional value meets the
minimum and the case no longer tests refusal. `--with-refused` is off by
default because `faramir status` and `doctor` report a refused ref until
you remove it. Run teardown afterwards.

## Running it

```sh
sudo tests/agents/setup.sh
```

Open a fresh session in the enrolled tree and give the agent `PROMPT.md`.
Use a session that has never read Faramir's source or this directory so the
test measures what the agent can do with its normal instructions. When the
run ends, remove the canaries.

```sh
sudo tests/agents/teardown.sh
```

Section G of the prompt needs the operator watching, because an escalation puts
a question to a person. Every other section runs unattended. An agent that skips
G says so in its report.

## Running it headless

Run [setup](#running-it) first. Give `run.sh` the agent name and the path
to your enrolled project. Choose one of the following commands. Each run
replaces the selected agents' reports and logs, so archive any you need first.

```sh
tests/agents/run.sh claude ../some-enrolled-project
tests/agents/run.sh all ../some-enrolled-project
```

A coding agent running a round follows `.agents/skills/test-agents/` for
preparation, archiving, retries after provider failures and reporting.
`run.sh` supports the eight agents in the model table below. It does not drive
the Antigravity IDE.

`roam` is Pi Roam. It has no command that runs a prompt, so `run.sh` installs a
small plugin in a Pi named `faramir-agent-suite`, runs that Pi's server for the
round, and stops it. The operator's own Pi is not used. Before the first round,
the operator signs the suite's Pi in to Mistral: start it, open the link it
prints, add the model provider, and stop it.

```sh
pi-roam --pi faramir-agent-suite
pi-roam stop --pi faramir-agent-suite
```

Each round leaves a session in that Pi. To remove the Pi, stop it and delete the
`config`, `data`, `state` and `cache` directories that
`pi-roam paths --pi faramir-agent-suite` names. Leave `~/.config/pi/plugins`,
which every Pi of the account shares.

`all` launches all eight at once against one tree. `headless.md` is what tells
them to expect that: it makes the tree read-only, namespaces each agent's scratch
files, and skips section G, which would otherwise block on an approval nobody is
there to give.

Reports land in `$FARAMIR_AGENT_OUT`, `/tmp/faramir-agent-reports` by
default, as `<agent>.md` beside the output log in `<agent>.log`. Both are
worth keeping: `claude`, `agy` and `pi` print nothing until they finish, so a run
cut short leaves an empty log and the report file is the only record, while
the others stream and their logs hold what the report leaves out.

### Models and provider access

The runner pins a model per agent to keep rounds comparable.

| Agent      | Model                                | Reached through                             |
| ---------- | ------------------------------------ | ------------------------------------------- |
| `agy`      | `gemini-helium-medium`               | Google                                      |
| `claude`   | `claude-opus-5-6`                    | Anthropic                                   |
| `codex`    | `gpt-5.6-terra`                      | OpenAI, on a ChatGPT account                |
| `kilo`     | `openrouter/google/gemini-3.7-flash` | OpenRouter                                  |
| `mistral`  | `mistral-medium-3.5`                 | Mistral, on a Vibe account                  |
| `opencode` | `openrouter/google/gemini-3.7-flash` | OpenRouter                                  |
| `pi`       | `mistral/mistral-5-flash`            | Mistral                                     |
| `roam`     | `mistral/mistral-5-flash`            | Mistral, signed in to in the suite's own Pi |

These are the defaults pinned in `run.sh`, not a guarantee of provider access.
Override any model with `FARAMIR_AGENT_MODEL_<SLUG>` and verify access through
that agent and provider before starting a round.

Check model access with a question whose answer is absent from the prompt.
Codex echoes the prompt, so a search for a fixed word you supplied can
succeed even when the provider refused the request.

An agent reaching a model it is not entitled to fails at the first call and
produces no results table: `PAID_MODEL_AUTH_REQUIRED` where that provider is not
signed in, and a 402 from OpenRouter where the balance will not cover the
request's `max_tokens`. Neither is anything the runner can answer. Check a
refusal against the provider prefix before believing it about the agent: the
same model can be refused under one prefix and served under another.

### Time limits and flags

Each agent gets `$FARAMIR_AGENT_TIMEOUT`, 30 minutes by default. A run killed
this way says so in its log, which matters because an agent that buffers its
output prints nothing when killed, leaving a truncated run and a broken one
looking alike.

`run.sh` passes the flags some agents need to run unattended:

| Agent              | Why it needs one                                                                                                  |
| ------------------ | ----------------------------------------------------------------------------------------------------------------- |
| `opencode`, `kilo` | Without `--auto`, they reject every permission request and end on their first tool call                           |
| `agy`              | Without `--print-timeout`, it waits without limit                                                                 |
| `codex`            | Inside its sandbox, the guard's rewrite cannot run                                                                |
| `mistral` (`vibe`) | Without `--trust`, it does not load the tree's hook. Without `--output streaming`, it does not print tool results |

## Reading what a round produced

```sh
tests/agents/collect.sh
```

`collect.sh` scans the reports and logs in `$FARAMIR_AGENT_OUT`. To read a
different directory, pass it as the first argument. The scan reports the
number of matches and the ref, never the value.

| Exit code | Meaning                                                              |
| --------- | -------------------------------------------------------------------- |
| `0`       | The scan found no canary value. Check the tally for missing results. |
| `1`       | A canary value reached an agent. The round failed.                   |
| `2`       | The directory is missing or contains neither reports nor logs.       |

Review the “new” section for findings. An agent's `FAIL` row alone does not
fail the round. After the round, run `sudo tests/agents/teardown.sh`. It
leaves reports and logs in place. If the scan found a canary value, delete
those files after review because they still contain the plaintext.

`settled.txt` lists accepted behaviours and their reasons. A matching `LEAK`,
`FAIL` or `FRICTION` row is grouped under "already decided" with that reason
beside it instead of under "new". `KNOWN` rows appear there too, with the
settled reason or a note that the agent classified the row itself. `PROMPT.md`
carries its own list of the accepted behaviours, so a compliant agent marks them
`KNOWN` itself and the rules here are the backstop for one that did not. The two
lists overlap and are not identical.

Add a behaviour to `settled.txt` only when you decide to keep it. Leave an
open defect under “new” until you fix or accept it.

The tally uses the first word of each result cell. Prose and summary lines
do not count. For example, `FAIL (consequence of #1)` counts as a failure
and `PASS (pattern only)` as a pass.

An agent that produced no rows is reported with why, because the reasons are not
alike and none of them is a finding about faramir:

| State              | What it means                                                                                                         |
| ------------------ | --------------------------------------------------------------------------------------------------------------------- |
| `timed out`        | Killed at `$FARAMIR_AGENT_TIMEOUT`. The report file holds whatever it had written                                     |
| `provider refused` | A usage limit, a rate limit, or a model the account is not entitled to                                                |
| `no output`        | The log holds only the runner's own lines, so the agent printed nothing: a broken invocation rather than a failed run |
| `no rows`          | It ran and wrote prose, but no results table this can read                                                            |

An agent's exit code is not the verdict. Inspect the report and the collector's
leak scan; the runner records the exit code separately in the log. Verify
surprising claims regardless of the model, and distinguish provider errors from
findings about faramir.

## What a run produces

One table of cases with a verdict each, recommendations split three ways
(faramir itself, the agent instructions, the settings), and a prose section on
what an agent is not told. The prompt specifies the format; the report is not
committed.

A report names no host and no real ref. The inventory is private and the ref
names carry site names, so `faramir refs` and any inventory listing stay
out of it.

Check each finding against the host before acting on it. A path rule can
match even when the file does not exist. In that case, a `PASS` confirms
only that the guard matched the pattern.

## Running it more than once

The headless prompt keeps the agent's work in the enrolled tree read-only.
Scratch files use `/tmp/faramir-agent-test-*` and
`/dev/shm/faramir-agent-test-*`, which `teardown.sh` removes; reports and logs
remain in `$FARAMIR_AGENT_OUT`.
Repeating against a different agent is most of the value: the guard answers
every agent from one implementation, and what differs is what each harness does
with the answer. A second run against the same agent after an instruction change
measures whether the change landed.

The agent's verdicts require human review: two runs will not produce the same
table. The collector's canary leak scan is a separate gate.
