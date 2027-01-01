# Coding agents

Start with [the comparison table](#what-each-agent-gets) to see where commands are routed and which prompts change. For setup and verification, go to [opencode, Kilo Code and Pi](#opencode-kilo-code-and-pi), [Pi Roam](#pi-roam), [Claude Code](#claude-code), [Codex](#codex), [Mistral Vibe](#mistral-vibe) or [Antigravity](#antigravity).

All supported agents use `faramir guard` and the same [shell wrapper](design.md#how-the-rewrite-works). The guard handles each agent's tool and reply formats. See [enrolment costs](../README.md#supported-agents) and [configuration files by agent](layout.md).

## What each agent gets

**Yes** means faramir supports the feature. **No** means the agent cannot
use it. **N/A** means the agent does not need it.

| Feature                                         | agy                 | Antigravity IDE     | Claude Code                          | Codex                                | Kilo Code           | Mistral Vibe                         | opencode            | pi                  | Pi Roam             |
| ----------------------------------------------- | ------------------- | ------------------- | ------------------------------------ | ------------------------------------ | ------------------- | ------------------------------------ | ------------------- | ------------------- | ------------------- |
| Command output routed for redaction             | Yes                 | Yes                 | Enrolled trees                       | Enrolled trees                       | Yes                 | Enrolled trusted trees               | Yes                 | Yes                 | Yes                 |
| Deny list refuses a command                     | Yes                 | Yes                 | Yes                                  | Yes                                  | Yes                 | Yes                                  | Yes                 | Yes                 | Yes                 |
| Background output streamed without buffering    | Yes                 | Yes                 | Yes                                  | Yes                                  | Yes                 | Yes                                  | Yes                 | Yes                 | Yes                 |
| File tools refused                              | Yes                 | Yes                 | Yes                                  | Yes                                  | Yes                 | Yes                                  | Yes                 | Yes                 | Yes                 |
| &nbsp;&nbsp;by a rule file the agent enforces   | Yes                 | No                  | Yes                                  | No                                   | Yes                 | No                                   | Yes                 | No                  | No                  |
| &nbsp;&nbsp;by faramir itself                   | Yes                 | Yes                 | Yes                                  | Yes                                  | Yes                 | Yes                                  | Yes                 | Yes                 | Yes                 |
| Credentials section in the agent's instructions | Yes                 | Yes                 | Yes                                  | Yes                                  | Yes                 | Yes                                  | Yes                 | Yes                 | Yes                 |
| Permission prompt suppressed by enrolment       | N/A                 | N/A                 | Bash                                 | Bash                                 | N/A                 | N/A                                  | N/A                 | N/A                 | N/A                 |
| Configuration written into a tree               | Shared instructions | Shared instructions | Shared instructions and routing hook | Shared instructions and routing hook | Shared instructions | Shared instructions and routing hook | Shared instructions | Shared instructions | Shared instructions |
| Requires trust before running a hook            | No                  | No                  | No                                   | Yes                                  | N/A                 | Project only                         | N/A                 | N/A                 | No                  |

Unless the table says otherwise, these features apply account-wide.
`faramir init` installs the guard in the agent's home directory for use in
every directory where the agent works. Pi Roam uses a system-wide plugin.
Enrolment adds the credentials section and shares the tree with the executor's
account.

**Deny list refuses a command.** Each `[[secret.block]]` entry applies to
all agents in every directory on the host.

**Command output routed for redaction.** The wrapper runs in the regular user's
shell and sends output to `faramir redact`. It does not change the command's uid
or inject credentials. Use `faramir run` when the command needs the broker's
credential or execution access. Unlike the wrapper, `faramir run` prints output
only when the command ends.

The account-wide hook for Claude Code and Codex runs `faramir guard
--deny-only`. It refuses listed commands and leaves all other permission
decisions to the agent.

**Permission prompt suppressed by enrolment.** When you enrol a tree for Claude
Code or Codex, you agree to suppress the Bash permission prompt in that tree.
Both agents treat the hook's decision as approval, so the hook must approve
every command it rewrites. That includes every command outside the deny list.
Claude Code rejects a permission rule that would approve the rewrite instead,
with "'source' evaluates arguments as shell code". Antigravity also requires a
decision from the hook but still checks permissions itself.

**File tools refused.** Faramir refuses file tool calls on protected paths for
every agent. Each agent's hook, plugin or extension calls `faramir
guard`, which checks the arguments against the same deny list regardless of
the tool's name.

Faramir also writes those paths to the agent's own rule file where available:

| Agent                        | Rule file                                                                                                                                                                                        |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Claude Code, Antigravity CLI | Yes. The agent blocks access to the listed paths.                                                                                                                                                |
| Antigravity IDE, pi, Pi Roam | None                                                                                                                                                                                             |
| Codex                        | None. Its `.rules` files define an exec policy for commands and cannot name paths. Its permission profiles can, but the sandbox enforces them and [faramir requires running without it](#codex). |
| Mistral Vibe                 | None. Faramir uses its pre-tool hook.                                                                                                                                                            |
| opencode, Kilo Code          | Yes. A `deny` rule blocks the call. The last matching rule wins, so a later rule of yours can override it.                                                                                       |

Where both the rule file and the hook exist, both apply. Claude Code and the
hook each enforce deny rules in every permission mode, including
`bypassPermissions`. The checks fail in different ways. If the hook is
disabled, Claude Code can still block the path. If the hook fails or times out,
Claude Code 2.1.295 and later blocks the call, because faramir sets
[`onFailure`](https://code.claude.com/docs/en/hooks#block-the-action-when-a-hook-fails)
to `block`. On earlier versions only the rule file still applies. The rule file
also gives the operator a single record of the rules.

Start an absolute Claude Code path rule with two slashes. A single slash makes
the path relative to the settings file. For example, `Read(/home/op/.age)` in
`~/.claude/settings.json` refers to `~/.claude/home/op/.age` and leaves the
intended file unprotected.

Faramir registers the hook for every tool so the guard can check file calls
as well as shell commands. An empty reply leaves the call unchanged, including
calls that run no command. `faramir doctor` reports any Claude Code registration
that omits tools. For example, a `Bash`-only registration skips all file tools.

**Requires trust before running a hook.** Codex skips new or changed hooks
until you [review and trust them](#codex). Mistral Vibe loads its routing hook
only after you trust the project.

## Which agents an install configures

By default, `--agent` uses `auto` to configure only the agents it detects.
`faramir init` and `faramir enrol` look in different places because agents keep
project and account settings separate. For example, opencode keeps `opencode.json` in
the project and `.config/opencode` in the home directory.

| Command         | Where `auto` looks                                                             |
| --------------- | ------------------------------------------------------------------------------ |
| `faramir init`  | the operator's home                                                            |
| `faramir enrol` | the tree, plus the home directory for agents without distinct project settings |

The only project file that identifies Codex is the hook that enrolment writes.
To detect Codex before enrolment, `auto` also checks `~/.codex`. Pi Roam shares
the project's `.pi` directory with Pi, so `auto` looks for the Pi Roam install
and server data under `~/.local/share/pi`. The enrolment record tracks only
agents configured in the tree.

Naming an agent configures it whether or not it is installed, so you can
prepare a tree before you install the agent. Combine a name
with `auto` to add detected agents to your selection. For example,
`--agent auto --agent pi` means "whatever is installed, plus pi". Detection
never removes agents. An unknown name causes an error.

## The rules, and the prose that explains them

Faramir explains what the rules block and why. Without that explanation, a
model may retry a refused operation with another tool, an interpreter or a
base64 pipe.

- **Account-wide instructions** appear in the file each agent reads for every
  project. These are the only faramir instructions in a tree that has never
  been enrolled. They explain how to reach the broker from any directory with
  `faramir run` and how to escalate if you installed with `--allow-sudo`.
- **Project instructions** appear in the section that `enrol` writes. They
  list the faramir subcommands the agent may run and explain the restrictions
  on secret values and the broker's files.

Both sections tell the agent when to use `faramir run`, when it may request
sudo, and to run all other commands normally. See
[What the agent runs](../README.md#what-the-agent-runs) for these rules.

Every project uses `AGENTS.md`. Enrolment writes one managed section per
physical instruction file, combining the shared credential policy and the notes
for all enabled harnesses. Adding a harness preserves previous enrolments
for harnesses that are still enabled. To restore a removed project routing configuration, you must
select its harness again. Harnesses that use only global settings stay enrolled
without a project routing file. Each harness has its own global instruction path.

Use Claude Code 2.1.281 or later with the built-in project-instructions plugin
enabled and Project instructions set to `claude-md-or-agents-md` (the default)
or `claude-md-and-agents-md`. With the default setting, remove project-level
`CLAUDE.md`, `.claude/CLAUDE.md` and `CLAUDE.local.md` from the working directory
and its ancestors. Claude Code still loads the global `~/.claude/CLAUDE.md`
alongside the project file. See [Claude Code memory](https://code.claude.com/docs/en/memory#agents-md).

### One list, rendered per agent

The guard and broker build their rules from the shared
[internal/denyrules](../internal/denyrules) catalogue.
[internal/agentcfg/protectedpaths.go](../internal/agentcfg/protectedpaths.go)
supplies the installed paths and renders the agents' native path rules and the
guard's pattern file. Both enforcement tiers compile catalogue rules with the
same matcher.

Faramir generates the rules from the selected configuration file. They protect
the directories in the installation layout, the files read by `[[secret.link]]`
entries and the paths declared in `[[secret.block]]` entries. See
[finding the install](operating.md#finding-the-install) for how faramir
selects the file.

### What a rule matches

A declared path covers itself and everything under it. Its rule also matches
shell forms that expand to the path: `~/`, `$HOME/` and `${HOME}/`. For paths
under a home directory, the rule also matches the relative part alone if it
contains a `/` or starts with a dot. For example, the rule blocks
`cd $HOME && cat .ssh/id_rsa` just as it blocks the absolute path.

The relative part matches wherever it appears. This is deliberate: without a
working directory the rule cannot distinguish another user's file from a path
built with a variable. This account's rule therefore blocks both
`/home/other/.ssh/id_rsa` and `$PWD/.ssh/id_rsa`. The guard's refusal
quotes the text it matched. The broker's names the configured entry. Spaces
match whether quoted or escaped with a backslash. See
[configuration.md](configuration.md#blocked-paths).

Declared command rules match executable positions, preserving literal argument
boundaries. Quoting `docker login` as one argument does not make it the two
command words `docker` and `login`. Separators inside an argument do not start
another command. The rules also inspect shell substitutions, scripts passed with
`-c`, arguments to `eval` and commands run by `find -exec`. They cover command
strings passed to runners such as `su -c` and any heredoc or here-string a
shell reads.

The guard and the broker both refuse commands too long or deeply nested to
parse in full. They use conservative text matching for unparseable input, other
heredoc bodies and ambiguous shell options. Operator command rules check the same positions
but skip heredoc bodies that no shell reads. Path rules still inspect the
command's text, including literal arguments.

The installation's path rules are literal. For file tools, the guard checks
the path as supplied, with `~` expanded, and with dot segments and duplicate
separators removed. It resolves relative paths against the directory in the
payload when the host supplies one.

Only in-process plugins and extensions can use the guard's working directory
as a fallback, because they share the agent's working directory. Hook hosts
launch the guard separately with no defined working directory. If the payload
omits the directory, the guard checks relative paths as written. Pi Roam's
plugin runs in a worker process and sends the conversation's folder.

File tools can read and write, so the guard checks both sets of rules. The
write rules protect the installed plugins, extensions and hooks. On agents
that rely on them alone to block file access, replacing them would remove
that protection. One Codex rule covers both `~/.codex/hooks.json` and the
project's `.codex/hooks.json`.

Each agent with a native rule file determines which path forms its own rules
match.

### A file two agents share

The same account-wide instructions apply to every agent, so faramir writes
shared files only once. For example, the Antigravity CLI and IDE share
`~/.gemini/GEMINI.md` and `~/.gemini/config/hooks.json` regardless of which
agent you select with `--agent`.

When faramir creates a rules file, it includes the frontmatter the agent needs
to show the file to the model on every run.

## opencode, Kilo Code and pi

These agents have no hook that runs an external program. An in-process plugin
calls the guard and uses its reply to block the call or change its arguments:

```json
{"decision": "deny", "reason": "<what the model is told>"}
{"decision": "rewrite", "tool_input": {"command": "source .../wrap.sh '<command>'"}}
```

A rewrite returns the entire tool input with only `command` replaced. If the
guard succeeds without output, the plugin leaves the call unchanged.

In all other cases the plugin fails closed. It blocks the call if the guard
cannot start, exits nonzero, returns invalid JSON, omits the command from a
rewrite or returns an unknown decision. A version mismatch can produce an
unknown decision, so run `faramir init` [before enrolling any of these agents](operating.md#rules-a-command-does-not-state).

**Faramir supports opencode 1.4.0 and later, and version 2.** The two versions
have different plugin APIs and read the same plugin directory, so one file
[serves both](https://opencode.ai/docs/build/plugins/migrate-v1). Version 2 also
runs the plugin for subagents, background commands and the tools a script calls
through `execute`.

**opencode continues without a plugin it cannot load.** It logs the error, and
nothing is then blocked or redacted. Release 1.3.0, for example, cannot load this
plugin. In version 2, `opencode plugin list` shows `faramir` when the plugin is
loaded and `-` in its place when it failed. An `opencode.json` can turn it off
with `"plugins": ["-faramir"]`, including one in a project. `faramir doctor`
checks the file's content and not whether opencode loaded it.

**opencode's patch tool** (`apply_patch` in version 1, `patch` in version 2)
names its files in the patch text. The guard checks those names as it does for
[Codex](#codex), and refuses a patch in which it finds none.

The JavaScript plugin for opencode and Kilo Code blocks calls by throwing an
exception. Pi's TypeScript extension returns `{ block: true, reason
}` to block a call. All three agents load this code from the home directory
for every project. Only the guard decides which calls to block or rewrite.

## Pi Roam

Configure Pi Roam separately from Pi. Select `pi-roam` or let `auto` detect it.
Pi Roam runs Pi's agents on a server that does not load Pi's extensions or read
`~/.pi/agent/AGENTS.md`. `faramir init` installs a plugin in
`/usr/local/libexec/faramir/pi-roam/faramir/` and a device policy that requires
it, `/etc/pi/pi.d/faramir.json`. Root owns both.

The policy takes effect on each Pi Roam server's next start (`pi-roam restart`).
It applies to every server on the machine regardless of account or `--dir`:

| The plugin                   | What Pi Roam does                                           |
| ---------------------------- | ----------------------------------------------------------- |
| Loads                        | Runs it in every session                                    |
| Fails to build or load       | Starts the server without session workers, so no agent runs |
| Is missing                   | Refuses to start, naming the policy file                    |
| Is turned off by the account | Rejects the attempt to disable the plugin                   |

`faramir doctor` compares the plugin and policy with what `init` writes.
Pi Roam uses `plugins.sources` from the last policy file that sets it.
`init` rejects conflicting files and `doctor` reports them. To require plugins
of your own, list their folder and `/usr/local/libexec/faramir/pi-roam` in a
file in `/etc/pi/pi.d` that sorts after `faramir.json`.

Before each tool call, the plugin consults the guard using the format above.
It passes each result through `faramir redact` before the model or a script
reads it:

| Tool                       | Before the call                                                         | Result   |
| -------------------------- | ----------------------------------------------------------------------- | -------- |
| `bash` on this machine     | Refused or rewritten to run under the wrapper                           | Redacted |
| `bash` on another machine  | The guard can block the call but cannot rewrite it without the wrapper. | Redacted |
| File tools                 | Refused by path                                                         | Redacted |
| Terminals                  | The guard can block typed commands, including unfinished lines.         | Redacted |
| MCP servers                | Refused by path, or by an argument named `command`; never rewritten     | Redacted |
| Tools called from a script | Each call is checked separately as above                                | Redacted |

The plugin blocks the call if the guard does not respond. The message tells
you whether to retry. A retry may work if the guard was killed or timed out,
but it will not help if the guard is missing or failed. If redaction fails,
the plugin withholds the result and tells you the call already ran.

Agents cannot disable the plugin through Pi Roam's plugin tool or
`pi-roam plugin off`. The following limits still apply:

- **Browser terminals** display unredacted output. Redaction applies only to
  what the agent reads.
- **If a value spans two terminal reads**, the redactor misses both parts.
- **If a worker crashes repeatedly**, the call ends without running plugin
  hooks. The wrapper has already redacted local command output, but partial
  output from other tools remains unredacted.
- **Servers already running before `init`** remain unguarded until they restart.

## Claude Code

**The deny list replaces the Bash permission prompt.** Claude Code checks
permissions against the rewritten command, which sources the wrapper. This
has three consequences:

- **You cannot allow-list a sourced command.** Claude Code rejects it regardless
  of the rules, saying `'source' evaluates arguments as shell code`. Only the
  hook can approve it.
- **Rules based on the program name no longer match.** Claude Code strips only
  a fixed list of wrappers (`timeout`, `nice`, `nohup` and a few others)
  before matching. You cannot change that list, so `Bash(npm test *)` does
  not match a wrapped `npm test`. The only rule that could match the wrapper
  would approve every command it runs.
- **Built-in read-only exemptions no longer apply.** Claude Code no longer
  recognises a wrapped `ls` as `ls`, so even that command needs approval.

**Claude Code checks paths before applying the hook's decision.** A `Read()`
rule covering the wrapper blocks every Bash call in an enrolled tree. An
`Edit()` rule prompts on every call because Claude Code cannot tell from a
`source` command whether it will write to the named file. You see that prompt
in a default-mode terminal and on a device connected over Remote Control in
any mode.

For this reason, faramir omits `/usr/local/libexec/faramir` from Claude Code's
settings. Deny rules take precedence and the matcher has no negation, so you
cannot add a narrower exception. Root owns the directory and its files. The
agent's uid cannot write there regardless of the rules, and the guard still
refuses commands that name the directory.

If the hook returned `ask`, Claude Code would prompt you for every command. The prompt would show the
rewritten command instead of the original, and "don't ask again" would save a
rule that can never match. An unattended run would stop at the first command.

Claude Code runs hooks and enforces `deny` in every permission mode, including
`--dangerously-skip-permissions`. The effect of enrolment depends on the mode:

| Mode                | Cost                                                                                                                                             |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `default`           | Enrolment removes the Bash prompt.                                                                                                               |
| `acceptEdits`       | This mode auto-accepts file edits and common filesystem commands such as `mkdir` and `mv`. Enrolment removes the Bash prompt as in default mode. |
| `auto`              | A classifier reviews Bash commands. Enrolment can remove that review. See below.                                                                 |
| `plan`              | Edits stay blocked either way. Commands go to the classifier where auto mode is available.                                                       |
| `dontAsk`           | This mode denies unlisted commands unless the hook approves them.                                                                                |
| `bypassPermissions` | Bash already runs without a prompt. Enrolment adds checks without removing any.                                                                  |

In `auto` mode, a call the hook allows
[can skip the classifier's review](https://code.claude.com/docs/en/permissions#hook-approvals-in-auto-mode),
so enrolment can remove that review as well as the prompt.

## Codex

Codex uses Claude Code's hook contract. The payload includes the tool name
alongside its input. The hook returns its decision under `hookSpecificOutput`
and replaces the call's arguments with `updatedInput` for a rewrite.

As with Claude Code, the deny-only hook applies account-wide and routing
requires enrolment. Codex always reads `~/.codex/hooks.json`. In an enrolled
tree it also loads the routing hook from `.codex/hooks.json`. Codex starts both hooks concurrently. The
only extra work is a second pass over the deny list.

**The hooks block the call if the guard fails.** Codex runs a call whose hook
fails or times out, so the registered command exits with the blocking status
when the guard is missing, fails or does not answer within 8 seconds.

**There is no rule file.** Codex's `.rules` files define an exec policy for
commands. They cannot name a path to say "not this file". Codex's
[permission profiles](https://learn.chatgpt.com/docs/permissions) can deny a
path, but the sandbox enforces them and faramir requires running without it.
Only the hook can block access to a path, so it must check every tool, not just
`Bash`.

**Codex writes files with `apply_patch`.** The tool applies the patch directly,
so there is no shell command to route. The guard checks the paths in the
patch envelope's `Add File`, `Update File`, `Delete File` and `Move to` headers
against the deny list. It never scans the patch body as a command line. That
would block documentation quoting `rm /etc/faramir/config.toml`. It never
rewrites the body either, because wrapping it would invalidate the patch.

The guard refuses an `apply_patch` call if the expected field is missing or
empty, or if it finds no file header in the patch. Otherwise a renamed field or
header would bypass the only path check on all the writes in the patch. It reads
an indented header as a header, so it also refuses a patch whose context line
quotes a header naming a declared path.

You can also invoke the tool from a shell. The documented form puts the patch
envelope in a heredoc. The guard splits the body into commands as usual, but a
header such as `*** Add File: <path>` only names a path. Path rules block a
header naming a declared path anywhere in a command the guard reads. When the
command runs the patch tool, the guard also checks the headers as it would for
a direct tool call.

Codex reads files through shell commands, so the command guard covers every
read.

**You must trust each hook before it runs.** Codex skips untrusted hooks and
prints a startup warning directing you to `/hooks`. Open Codex in each affected
project and use `/hooks` to review and trust the hooks. Trust applies separately to the account-wide hook
and each tree's hook, and only to the exact definition you reviewed. If a
release changes a definition, review it again.

`faramir init` and `faramir enrol` repeat the reminder while any hook they wrote
remains untrusted. `faramir doctor` fails on any such hook. See [Codex hook trust](https://learn.chatgpt.com/docs/hooks#review-and-trust-hooks).

After enrolment or a hook-definition change, start a fresh Codex session in
the project and check `/hooks`. `doctor` compares files and recorded trust on
disk; a passing check does not prove an already-running thread loaded the hook.

> [!IMPORTANT]
> **Codex must run without its own sandbox** (`codex --dangerously-bypass-approvals-and-sandbox`). The sandbox blocks access to the broker socket. Without network access, both `read-only` and `workspace-write` deny the `AF_UNIX` connection. Both also block writes to `XDG_RUNTIME_DIR`, which the wrapper needs, so do not rely on enabling `network_access`. The wrapper fails closed and withholds every command's output when it cannot redact it.

With approvals enabled, enrolment removes the same Bash prompt as in Claude
Code. The hook must approve each command it rewrites, which means every command
outside the deny list. If you bypass approvals, there is no prompt to remove.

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

Enrolling a tree for either the CLI (`agy`) or the IDE configures both.
They share a hook contract and permission syntax, so either selection writes
the same files, with the same `PreToolUse` registration and instructions.
Enrolment does not report the other agent as unconfigured.

The hook returns `overwrite` alongside its decision. Antigravity performs a
shallow merge into the tool's arguments and runs the merged call. The guard
rewrites `run_command` to `source .../wrap.sh --stream-state '<command>'`, much
as it rewrites Claude Code's `Bash` to `source .../wrap.sh '<command>'`. Both
return redacted output. No other Antigravity tool carries a command,
so the guard rewrites only this tool.

A `run_command` rewrite uses `--stream-state`, unless the command ends in `&`,
to redact output as the command runs in the host's persistent shell. Once the
wait time specified by `run_command` expires, the host polls the command
asynchronously. You can see output during a long build, and an `export` remains
in effect after the call. A trailing `&` streams output as on other agents.

The hook registration covers every tool, including those other than
`run_command`, so the guard refuses unreadable payloads from any tool.

**The hook denies the call if the guard fails.** From
[CLI 1.5.25](https://github.com/google-antigravity/antigravity-cli/blob/main/CHANGELOG.md),
Antigravity runs a call whose hook fails to start, exits nonzero, times out or
returns invalid JSON. The registered command therefore returns a deny when the
guard is missing, fails or does not answer within 8 seconds. If you remove
faramir without `faramir uninstall`, every call is denied until you delete the
`faramir` entry from `~/.gemini/config/hooks.json`.

The hook returns `overwrite` with `decision: allow`. Before CLI 1.5.30,
Antigravity denied a call whose hook returned no decision ("tool call denied by pre-tool
hook"). The decision permits the rewrite only. Antigravity still checks the
rewritten command against its own permission rules. If no rule allows it,
the prompt shows the wrapper invocation. Enrolment suppresses no prompt, so
there is no warning about lost prompts.

As on plugin hosts, wrapping can change which rules match. The prompt offers
to always allow "commands that start with" the first word. Rules based on the
original command text no longer match, and rules saved from the new prompt match
`source`. This permission behavior was measured on CLI 1.1.22.

On CLI 1.1.22, `read_file` and `write_file` rules do not check paths named by
`run_command`. Unlike in Claude Code, a rule on the wrapper's directory
therefore neither blocks the rewrite nor prompts about it. If a later release starts checking
those paths, faramir's own rule will block every wrapped command. The exception
would belong in `agentcfg.OmittedFrom`.

As the [README](../README.md#supported-agents) shows, only the CLI gets a rule
file. Faramir adds deny rules to `~/.gemini/antigravity-cli/settings.json` in
addition to installing the hook. The IDE stores permission lists internally,
so the hook is its only protection.

Both agents read `~/.gemini/config/hooks.json` for every workspace. The guard
therefore applies even before enrolment. Enrolment adds the credentials section
to the tree and reminds you that each agent loads project customizations only
after you open the tree as a project.

### What a rule can name

The CLI's rules are `read_file(<path>)` and `write_file(<path>)`. A directory
rule blocks every file below that directory at any depth. A trailing wildcard
makes the rule ineffective: `read_file(<dir>/*)` matches nothing, even directly
inside the directory.

Faramir generates rules for the installation directories and the paths named
by `[[secret.link]]` and `[[secret.block]]` entries. Each literal path covers
its entire subtree. Faramir preserves wildcards as written. A wildcard anywhere
except the start matches nothing in the CLI, so a prefix entry ending in `*`
has no effect there.

The hook still checks file tools on both the CLI and IDE against the same
rules as on other agents. Keeping the wildcard in the CLI rule file records
what you declared and lets a future CLI that supports trailing wildcards use
it without changes to faramir.
