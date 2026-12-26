# Coding agents

Supported agents use the same guard and output-redaction wrapper. The routing scope, command tool, reply format and configuration paths vary by agent. One program, `faramir guard`, answers in all of these formats.

The [README](../README.md#supported-agents) lists the supported agents and what enrolling each costs. [design.md](design.md#how-the-rewrite-works) explains how the rewrite works. [layout.md](layout.md) lists which file each agent reads.

## What each agent gets

**Yes** means faramir supports it. **No**
means the agent cannot do it. **N/A** means the agent does not need it.

| Feature                                                                                                              | agy                 | Antigravity IDE     | Claude Code                          | Codex                                | Kilo Code           | Mistral Vibe                         | opencode            | pi                  | Pi Roam             |
| -------------------------------------------------------------------------------------------------------------------- | ------------------- | ------------------- | ------------------------------------ | ------------------------------------ | ------------------- | ------------------------------------ | ------------------- | ------------------- | ------------------- |
| Command output routed for redaction                                                                                  | Yes                 | Yes                 | Enrolled trees                       | Enrolled trees                       | Yes                 | Enrolled trusted trees               | Yes                 | Yes                 | Yes                 |
| Deny list refuses a command                                                                                          | Yes                 | Yes                 | Yes                                  | Yes                                  | Yes                 | Yes                                  | Yes                 | Yes                 | Yes                 |
| A backgrounded command streams through the wrapper rather than buffering; `faramir run` prints when its command ends | Yes                 | Yes                 | Yes                                  | Yes                                  | Yes                 | Yes                                  | Yes                 | Yes                 | Yes                 |
| File tools refused                                                                                                   | Yes                 | Yes                 | Yes                                  | Yes                                  | Yes                 | Yes                                  | Yes                 | Yes                 | Yes                 |
| &nbsp;&nbsp;by a rule file the agent enforces                                                                        | Yes                 | No                  | Yes                                  | No                                   | No                  | No                                   | No                  | No                  | No                  |
| &nbsp;&nbsp;by faramir itself                                                                                        | Yes                 | Yes                 | Yes                                  | Yes                                  | Yes                 | Yes                                  | Yes                 | Yes                 | Yes                 |
| Credentials section in the file it reads                                                                             | Yes                 | Yes                 | Yes                                  | Yes                                  | Yes                 | Yes                                  | Yes                 | Yes                 | Yes                 |
| Enrolment costs a permission prompt                                                                                  | N/A                 | N/A                 | Bash                                 | Bash                                 | N/A                 | N/A                                  | N/A                 | N/A                 | N/A                 |
| Configuration written into a tree                                                                                    | Shared instructions | Shared instructions | Shared instructions and routing hook | Shared instructions and routing hook | Shared instructions | Shared instructions and routing hook | Shared instructions | Shared instructions | Shared instructions |
| Runs a hook only once told to trust it                                                                               | No                  | No                  | No                                   | Yes                                  | N/A                 | Project only                         | N/A                 | N/A                 | No                  |

Unless a cell says otherwise, everything in the table is account-wide:
`faramir init` installs the guard into a home, and it applies in every
directory the agent works in. An enrolment adds the credentials section and
shares the tree with the executor's account.

Four rows need explanation.

**Deny list refuses a command.** Applies everywhere, for every agent. This is
what a `[[secret.block]]` entry is for: it describes the host, and the agent
may work in any directory on it.

**Command output routed for redaction.** Applies account-wide on most agents.
Claude Code, Codex, and Mistral Vibe route only in enrolled trees. Claude Code
and Codex take the
hook's decision as the permission decision, so a hook that rewrites a command
must also approve it, and that approval covers every command the deny list does
not name. Antigravity's hook returns a decision too and it approves nothing
there, so returning one is not what costs; being taken as the approval is. Claude Code refuses the permission rule that would approve the rewrite
instead, with "'source' evaluates arguments as shell code". So on those two
agents routing suppresses the Bash permission prompt, and the operator accepts
that per tree, by enrolling it. Account-wide, they run `faramir guard
--deny-only`, which refuses what the list names and says nothing about any
other command, so the agent's own permission flow is unchanged.

The wrapper runs in the regular user's shell and sends output to `faramir
redact`. It does not change the command's uid or inject credentials. Use
`faramir run` when the command needs the broker's credential or execution access.

**File tools refused.** Faramir refuses them for every agent, through a hook,
a plugin or an extension installed in a home. All of these ask `faramir
guard`, which checks the same list by the shape of the tool call, not by tool
name.

Where an agent has a rule file of its own, faramir writes the same paths there
as well. Which agents have one:

| Agent                        | Rule file                                                                                |
| ---------------------------- | ---------------------------------------------------------------------------------------- |
| Claude Code, Antigravity CLI | Yes, and it refuses the paths                                                            |
| Antigravity IDE, pi, Pi Roam | None                                                                                     |
| Codex                        | None. Its `.rules` files are an exec policy: they decide commands and cannot name a path |
| Mistral Vibe                 | Faramir uses its pre-tool hook                                                           |
| opencode, Kilo Code          | Yes, but a `deny` entry is a prompt to the operator, and an autonomous run approves it   |

Where both a rule file and the hook exist, both apply. The duplication is
deliberate. Claude Code enforces a deny rule in every permission mode,
`bypassPermissions` included, and so does the hook, but the two fail in
different ways: a hook that is turned off, unreadable or slow answers nothing,
and a rule refuses a path the hook never saw. The rule file also records in one
place what the operator asked for.

A Claude Code path rule takes two leading slashes. One anchors the pattern at
the settings source, so `Read(/home/op/.age)` in `~/.claude/settings.json` asks
about `~/.claude/home/op/.age` and refuses nothing.

The hook is registered for every tool, not for the shell alone. An empty reply
leaves a call unchanged, so answering for a tool that runs no command has no
effect, and matching every tool is what makes the file
tools reach the deny list. `faramir doctor` reports a Claude Code registration
that matches less than every tool: a registration matching `Bash` only never
sends the file tools to the guard.

**Runs a hook only once told to trust it.** Codex skips new or changed
untrusted hooks and prints a startup warning directing you to `/hooks`. Open
Codex in each affected project, open `/hooks`, then review and trust the hooks.
Re-review changed definitions. `faramir init` and
`faramir enrol` say so until Codex trusts every hook they wrote. Mistral Vibe
requires trusting the project before it loads its routing hook.

## Which agents an install configures

`--agent` defaults to `auto`: configure the agents that are already present,
and nothing else. The two commands look in different places, because agents
keep project and account configuration apart. opencode, for example, keeps
`opencode.json` beside a project and `.config/opencode` under a home.

| Command         | Where `auto` looks                                                      |
| --------------- | ----------------------------------------------------------------------- |
| `faramir init`  | the operator's home                                                     |
| `faramir enrol` | the tree, and the home for an agent that keeps nothing beside a project |

Codex is one such agent: the only thing a tree carries for it is the hook an
enrolment writes, so looking in the tree would only find Codex where it was
already enrolled. `auto` reads `~/.codex` instead. Pi Roam is the other: a
project's `.pi` is Pi's as well, so `auto` looks for Pi Roam's install and server
data under `~/.local/share/pi`, and for faramir's own plugin. The enrolment record is
separate: it counts only what the tree carries, so a tree does not record an
agent it never had.

Naming an agent configures it whether or not it is installed, which is how a
tree is prepared for an agent before the agent is there. A name composes with
`auto`, so `--agent auto --agent pi` means "whatever is installed, plus pi".
Detection only ever adds. An unknown name is an error, not a skip.

## The rules, and the prose that explains them

Beside the rules, faramir writes a section of prose saying what they refuse
and why. A model given a refusal and no explanation tries another route:
another tool, an interpreter, a base64 pipe.

There are two such sections:

- **The account-wide one**, in the file each agent reads for every project. In
  a tree that has never been enrolled, this is the only thing faramir says. It
  describes `faramir run`, which reaches the broker from any directory, and,
  where `--allow-sudo` was installed, how to escalate.
- **The tree's own**, written by `enrol`. It adds the faramir subcommands the
  agent may run, and rules on where a value may go and on the broker's own
  files.

Both sections explain how commands use secret values without exposing them to
the agent: `faramir run` provides broker-managed credentials and configured SSH
access to fleet hosts unavailable to the regular account. When sudo is enabled,
both also require operator-requested commands and explicit approval. Commands
that need none of these run normally, including Git fetch and push using existing
authentication. Enrolment alone does not require explicit wrapping. Secret
protections, deny rules and automatic routing hooks still apply.

Every project uses `AGENTS.md`. Enrolment writes one managed section per
physical instruction file, combining the shared credential policy and the notes
for all enabled harnesses. Adding a harness retains previously enrolled harnesses
that are still enabled. Re-enrolling another harness does not restore removed
project routing configurations unless their harness is selected again.
Global-only harnesses remain enrolled without a project routing file. Global
instruction paths remain specific to each harness.

Use Claude Code 2.1.281 or later with the built-in project-instructions plugin
enabled and Project instructions set to `claude-md-or-agents-md` (the default)
or `claude-md-and-agents-md`. Its default selection requires removing project-level
`CLAUDE.md`, `.claude/CLAUDE.md` and `CLAUDE.local.md` in the working directory
and its ancestors. Its global `~/.claude/CLAUDE.md` remains loaded alongside the
project file. See [Claude Code memory](https://code.claude.com/docs/en/memory#agentsmd).

### One list, rendered per agent

The guard and broker build their rules from the shared
[internal/denyrules](../internal/denyrules) catalogue.
[internal/agentcfg/protectedpaths.go](../internal/agentcfg/protectedpaths.go)
supplies the installed paths and renders the agents' native path rules and the
guard's pattern file. Both enforcement tiers compile catalogue rules with the
same matcher.

The protected paths are the directories this install occupies,
taken from the layout, plus the file each
`[[secret.link]]` entry reads and every `[[secret.block]]` entry the operator
declared.

Rules are rendered from the selected configuration file. See
[finding the install](operating.md#finding-the-install) for configuration
selection.

Pi, Codex, Mistral Vibe, and the Antigravity IDE rely on the guard for file
refusals. On opencode and Kilo Code a `deny` rule is a prompt that an
autonomous run approves. So faramir applies the same list for every agent
itself, by the shape of the tool call rather than by tool name: a call
carrying a path is checked whatever the tool is called. No agent carries a
copy of the list. The hook, the plugin and the extension all ask `faramir
guard`, which checks the path both as a read and as a write, so one
implementation answers for every agent.

### What a rule matches

A declared path covers itself and everything under it. It is refused in every
spelling a shell expands to it: `~/`, `$HOME/` and `${HOME}/`. A path under a
home whose tail contains a `/` or starts with a dot is also refused by that
tail alone, so `cd $HOME && cat .ssh/id_rsa` is refused like the absolute
form. The tail is matched wherever it appears, so the same tail under another
root is refused too: on a host with several homes, `/home/other/.ssh/id_rsa`
is refused by this account's entry, and the refusal names that entry rather
than the file the command touched. That is intended. The same looseness
catches a path built from a variable, such as `$PWD/.ssh/id_rsa`, because a
rule has no working directory to tell the two apart. A space in a path is
matched both quoted and backslash-escaped. See
[configuration.md](configuration.md#blocked-paths).

Declared command rules match executable positions, preserving literal argument
boundaries. Quoting `docker login` as one argument does not make it the two
command words `docker` and `login`. Separators inside an argument do not start
another command. Actual shell substitutions and scripts passed with a shell's
`-c` option are inspected too, as are the arguments of `eval`, the command a
`find -exec` runs, a command string given to a runner such as `su -c` and a
heredoc or here-string a shell reads. A command too long or too deeply nested
to read to its end is refused. Unparseable
input, other heredoc bodies and uncertain shell options retain conservative
text matching. Operator command rules use the same positions, except that a
heredoc body no shell reads is not matched. Path rules still inspect the
command's text, including literal arguments.

A path this install names is a literal, so the guard tries the spellings that
name the same file: as the tool gave it, with `~` expanded, and with dot
segments and doubled separators removed. A relative path is resolved against
the directory the payload names, where the host sends one. Otherwise, only the
plugin and extension hosts use the guard's own working directory. They run
inside the agent's own process, so the guard's working directory is the one
the call meant. A hook host runs the guard as a separate program and does not
define its working directory, so a hook host that names no directory has a
relative path checked as written. Pi Roam's plugin runs in a worker process and
sends the conversation's folder.

The path is checked both as a read and as a write. A file tool does both, and
the two are separate rules: the plugin, the extension and the hook an
enrolment installs are refused as the target of a write, and they are the only
thing that refuses those agents' file tools. Codex's hook file is also a
tree's own file, so one spelling covers `~/.codex/hooks.json` and a project's
`.codex/hooks.json`.

Where an agent has a rule file of its own, that agent does the matching. Which
spellings it catches is the agent's answer, not faramir's.

### A file two agents share

A file two agents both read is written once. The account-wide section is the
same for every agent, so what it claims holds for both. Antigravity's two
halves are the case:
`~/.gemini/GEMINI.md` and `~/.gemini/config/hooks.json` are each written once
for the family, whichever half `--agent` named.

A rules file faramir creates carries the frontmatter that makes it always-on.
That frontmatter decides whether the model is shown the file at all.

## opencode, Kilo Code and pi

These three have no hook that runs a program. Instead, a plugin inside the
agent's own process blocks a call or changes one by mutating its arguments. The
plugin asks the guard and applies the answer:

```json
{"decision": "deny", "reason": "<what the model is told>"}
{"decision": "rewrite", "tool_input": {"command": "source .../wrap.sh '<command>'"}}
```

A rewrite carries back every field of the original tool input with only
`command` replaced. No output means the call is left alone.

Every other answer fails closed: a guard that cannot be run, a non-zero exit,
an answer that is not JSON, a rewrite naming no command, or a decision the
plugin does not recognise. The last covers version skew, which is why
`faramir init` [comes before enrolling one of
these](operating.md#rules-a-command-does-not-state).

opencode and Kilo Code load a JavaScript plugin, which blocks by throwing. Pi
loads a TypeScript extension, which blocks by returning `{ block: true, reason
}`. All three are installed in a home and loaded for every project. Each
applies a decision the guard made; none decides anything itself.

## Pi Roam

Pi Roam runs Pi's agents in a server. It does not load Pi's extensions or read
`~/.pi/agent/AGENTS.md`, so covering Pi does not cover it: name `pi-roam`, or let
`auto` find it. `faramir init` installs a plugin in
`/usr/local/libexec/faramir/pi-roam/faramir/`, and the device policy
`/etc/pi/pi.d/faramir.json`, which requires it. Root owns both.

The policy applies to every Pi Roam server on the machine, whatever account or
`--dir` it runs with, from its next start (`pi-roam restart`):

| The plugin                   | What Pi Roam does                                            |
| ---------------------------- | ------------------------------------------------------------ |
| Loads                        | Runs it in every session                                     |
| Fails to build or load       | Starts the server, but no session's worker, so no agent runs |
| Is missing                   | Refuses to start, naming the policy file                     |
| Is turned off by the account | Refuses the switch                                           |

`faramir doctor` compares both with what `init` writes. Pi Roam takes
`plugins.sources` from one policy file only, so `init` refuses, and `doctor`
reports, another file that sets it. To require plugins of your own, list their
folder and `/usr/local/libexec/faramir/pi-roam` in a file in `/etc/pi/pi.d` that
sorts after `faramir.json`.

The plugin asks the guard before each tool call, in the format above, and passes
each result through `faramir redact` before the model or a script reads it:

| Tool                       | Before the call                                                     | Result   |
| -------------------------- | ------------------------------------------------------------------- | -------- |
| `bash` on this machine     | Refused or rewritten to run under the wrapper                       | Redacted |
| `bash` on another machine  | Refused, not rewritten: the wrapper is not there                    | Redacted |
| File tools                 | Refused by path                                                     | Redacted |
| Terminals                  | Refused by the text typed, an unfinished line included              | Redacted |
| MCP servers                | Refused by path, or by an argument named `command`; never rewritten | Redacted |
| Tools called from a script | As above, each call on its own                                      | Redacted |

A guard that does not answer blocks the call, and a result that cannot be
redacted is withheld. The message says whether to try again: a guard that was
killed or timed out may answer next time, and one that is missing or failed will
not. A withheld result says that the call has already run. An agent cannot turn the plugin off through Pi Roam's
plugin tool or `pi-roam plugin off`.

What it does not cover:

- **A terminal in the browser** shows its output as it is. Only what an agent
  reads from it is redacted.
- **A value split across two terminal reads** is two pieces of text, and neither
  is recognised.
- **A call whose worker crashed repeatedly** ends without running plugin hooks. The
  wrapper has already redacted a local command's output, but partial output from
  other tools is kept as it was.
- **A server that was running before `init`** is not guarded until it restarts.

## Claude Code

**The deny list replaces the Bash permission prompt.** Claude Code matches its
permission rules against the rewritten command, and the wrapper is sourced, so
three things follow:

- **A sourced command cannot be allow-listed.** Claude Code refuses one whatever
  rules exist, saying `'source' evaluates arguments as shell code`. Only the
  hook's own allow runs it.
- **A rule keyed on the program name no longer fires.** The list of wrappers
  Claude Code strips before matching (`timeout`, `nice`, `nohup` and a few
  more) is built in and not configurable, so `Bash(npm test *)` does not match
  a wrapped `npm test`. The one rule shape that could match a wrapper approves
  every command inside it, which is the blanket approval written out longer.
- **The built-in read-only set is lost with it.** A wrapped `ls` is not `ls`, so
  it needs approval like anything else.

**The paths a command names are checked before the hook's decision counts.**
A `Read()` rule covering the wrapper refuses every Bash call in an enrolled
tree, and an `Edit()` rule covering it makes every call ask, since whether a
`source` writes the file it names cannot be told from the text; that ask reaches
you at a default-mode terminal and on a device attached over Remote Control in
any mode. `/usr/local/libexec/faramir` therefore carries no rule in Claude
Code's settings. Root owns the directory and its files, so the agent's uid
cannot write there whatever the rules say, and the guard refuses a command that
names it either way. Deny beats allow in Claude Code and its matcher has no
negation, so no rule can take a narrower exception back.

Returning `ask` does reach a prompt, and an operator willing to answer one per
command could have it. What it cannot have is a way to stop: "don't ask again"
saves a rule that can never match, the prompt shows the rewritten text rather
than what was typed, and an unattended run stops at the first command.

Hooks fire in every Claude Code permission mode and a `deny` is enforced in
each, `--dangerously-skip-permissions` included. What enrolment removes from
the permission flow depends on the mode:

| Mode                | Cost                                                                                       |
| ------------------- | ------------------------------------------------------------------------------------------ |
| `default`           | Bash would have prompted and now does not. This is what the warning is about.              |
| `acceptEdits`       | Auto-accepts `Write` and `Edit`, leaves Bash prompting. Same cost as default.              |
| `auto`              | Bash goes to a classifier rather than to a prompt, so no prompt is removed. See below.     |
| `plan`              | Edits stay blocked either way. Commands go to the classifier where auto mode is available. |
| `dontAsk`           | Everything unlisted is denied, so the hook's allow is what runs a command at all.          |
| `bypassPermissions` | Bash never prompted, so approving it removes nothing. Enrolment is purely additive.        |

Whether the hook's `allow` preempts the classifier's review in `auto` mode is
unverified. Assume enrolment may remove that review as well as the prompt.

## Codex

Codex uses Claude Code's hook contract: the payload names the tool and puts
its input beside it, a decision goes back under `hookSpecificOutput`, and a
rewrite is `updatedInput`, which replaces the call's arguments. So the
enrolment has the same shape, for the same reason. The account gets a
deny-only hook in `~/.codex/hooks.json`, which Codex reads wherever it works;
an enrolled tree gets the routing hook in its own `.codex/hooks.json`. Both
files load and both hooks run, the account's first. The only overhead is a
second pass over the deny list.

Three things differ.

**There is no rule file.** Codex's `.rules` files are an exec policy: they
decide commands and cannot name a path, so nothing an install writes can say
"not this file". The hook is the only thing that refuses Codex a path, which
is why it matches every tool rather than `Bash`.

**Files are written through `apply_patch`, whose input is a patch rather than
a command.** The tool applies the patch itself, so there is nothing to route.
The files it writes are named in the envelope's `Add File`, `Update File`,
`Delete File` and `Move to` headers, and those are what the deny list is
checked against. The patch body is never scanned as a command line: otherwise
a patch that adds documentation quoting `rm /etc/faramir/config.toml` would be
refused for what the documentation says. It is never rewritten either: run
through the wrapper, the result would be a patch that no longer applies.

An `apply_patch` call with no patch in the field the guard reads is refused.
This check is the only thing that refuses Codex a path, so an envelope the
guard cannot read would otherwise leave every write unexamined.

The tool can also be invoked from a shell, and the documented form puts the
envelope in a heredoc. The body is split into commands like any other, and a
patch header is not a command: `*** Add File: <path>` names a path and nothing
else. Naming a declared path is what the rule refuses, so a header naming one
is refused wherever it appears in a command the guard reads. A command that
runs the patch tool has its headers read the same way the tool's own call
does.

Reads need none of this. Codex reads a file by running one of the shell's own
readers, so the guard covers every read it makes.

**A hook has to be trusted before it runs.** Codex skips new or changed
untrusted hooks and prints a startup warning directing you to `/hooks`. Open
Codex in each affected project, open `/hooks`, then review and trust the hooks.
Trust applies to the exact hook definition, so re-review changed definitions.
Both `faramir init` and `faramir enrol` say so while any hook they wrote is
untrusted, the account-wide half and each enrolled tree being trusted
separately, so a release that rewrites one of them brings the reminder back.
`faramir doctor` fails on a hook that is still untrusted; Codex also reports it
at startup. See [Codex hook trust](https://learn.chatgpt.com/docs/hooks#review-and-trust-hooks).

After enrolment or a hook-definition change, start a fresh Codex session in
the project and check `/hooks`. `doctor` compares files and recorded trust on
disk; a passing check does not prove an already-running thread loaded the hook.

> [!IMPORTANT]
> **Codex must run without its own sandbox** (`codex --dangerously-bypass-approvals-and-sandbox`). Sandboxed, it cannot reach the broker socket: `read-only` and `workspace-write` both deny the `AF_UNIX` connect and deny writes to `XDG_RUNTIME_DIR`, and `network_access` governs `AF_INET` only and does not lift it. The wrapper fails closed, so every command's output is withheld rather than redacted.

Enrolling removes the same permission prompt it removes on Claude Code, and
only where Codex runs with approvals on: the hook that rewrites a command must
approve it, and that approval covers every command the deny list does not
name. With approvals bypassed there is no prompt, so enrolling removes
nothing.

## Mistral Vibe

Select `--agent mistral` on `faramir init` and `faramir enrol` to install
support explicitly. Faramir installs and checks the account-wide deny-only
hook and credentials section in Vibe's default home, `~/.vibe`. A custom
`VIBE_HOME` changes where Vibe reads those files. Enrolment adds the routing
hook under the project's `.vibe` directory and updates the shared project
instructions.

Start a fresh Vibe session in the enrolled directory, review the project
configuration, and trust the directory. Use `/hooks` to verify that both
Faramir hooks are loaded. The project hook routes foreground and background
commands through the wrapper, and Vibe applies its own approval policy. The
account hook checks tool calls even in unenrolled directories. Faramir refuses
stdin sent to a running process and environment overrides on background
process launches. Set environment variables inside the checked command.

Faramir preserves other hook entries, including session lifecycle hooks.
Both Faramir hooks use Vibe's strict pre-tool mode, which denies the tool call
when the guard fails. See [Vibe's hook reference](https://docs.mistral.ai/vibe/code/cli/hooks).

## Antigravity

Two agents, one contract. The CLI (`agy`) and the IDE share one hook contract
and one permission syntax, so one tree enrolment serves both: the same
`PreToolUse` registration and the same prose. Naming either writes the same
files, so enrolling one does not report the other as unconfigured.

The hook returns `overwrite` beside its decision: a shallow merge into the
tool call's own arguments, and the merged form is what runs. So `run_command`
is rewritten to `source .../wrap.sh --stream-state '<command>'`, as Claude
Code's `Bash` is rewritten to `source .../wrap.sh '<command>'`, and the output
comes back redacted. No other tool carries a command, and the guard rewrites
no other tool.

Every `run_command` is rewritten to `--stream-state`, which redacts live while
the command runs in the host's persistent shell. `run_command` carries a wait
after which the host runs the command asynchronously and polls it, so a long
build shows its output as it runs, and an `export` still survives the call. A
trailing `&` streams as it does everywhere.

The registration matches every tool rather than naming `run_command`, so a
payload the guard cannot read is refused rather than passed, whatever tool it
arrived on.

The hook returns the rewrite under `overwrite` with `decision: allow`, and the
decision is what makes the overwrite count: one that arrives without a decision
is not applied, and the call is denied outright ("tool call denied by pre-tool
hook"). Antigravity applies the overwrite and then runs its own permission check
on the rewritten command, without taking that allow as an approval: a command no
rule permits is put to you, and the prompt names the wrapper invocation. So
enrolling suppresses no prompt, which is why the enrolment warns of none. What
it can cost is the plugin hosts' cost: the prompt offers to always allow
"commands that start with" the command's first word, so a rule that permitted a
command by its text no longer matches it once wrapped, and one saved from a
wrapped prompt is keyed on `source`. Measured on CLI 1.1.22.

The CLI's `read_file` and `write_file` rules are not matched against the paths
a `run_command` names, so a rule on the wrapper's directory neither refuses nor
questions the rewrite as it does in Claude Code. Measured on CLI 1.1.22; a
release that started matching them would refuse every wrapped command by
faramir's own rule, and `agentcfg.OmittedFrom` is where that would be answered.

The two halves differ in the rule file; the
[README](../README.md#supported-agents) says which half gets one. The CLI
reads `~/.gemini/antigravity-cli/settings.json` and gets deny rules there as
well as the hook. The IDE keeps its permission lists as internal state, so it
gets no rule file, and the hook is its only protection.

The hook goes into `~/.gemini/config/hooks.json`, which both halves read for
every workspace, so the guard applies before any enrolment. What an enrolment
writes into a tree is the credentials section. Both halves load a tree's
customizations only once that tree is a project they have opened, and the
enrolment says so.

### What a rule can name

The CLI's rules are `read_file(<path>)` and `write_file(<path>)`. A path names
the hierarchy under it: a rule on a directory refuses every file below it, at
any depth.

A trailing wildcard does not. `read_file(<dir>/*)` matches nothing, not even
the files directly in that directory, so a rule written that way looks
protective and refuses nothing. What faramir renders is paths from the layout:
the install's own directories, and the file each `[[secret.link]]` and
`[[secret.block]]` entry names, each covering what is under it. A path entry
carrying a wildcard is passed through as written, and one whose wildcard is
not leading matches nothing here. So a prefix entry ending in `*` renders a
rule this syntax cannot read. That loses nothing: this family's file tools are
refused by the hook rather than by these rules, on both halves, and the hook
is asked the same question every other agent's is. The rule is written anyway
so the file records what the operator declared, and so a release that adds
trailing wildcards to the syntax needs no change here.
