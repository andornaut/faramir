#!/bin/bash
# `faramir enrol`, the enrolment that makes a tree protected.
#
# The stakes are the reason this is a suite of its own. Every other command
# fails loudly; this one fails silently. If enrolment writes the wrong thing,
# the guard and the wrapper never run, and commands execute unredacted in a
# project the operator believes is covered. So the assertions are about what
# lands on disk AND about whether the thing it lands works.
#
# Every agent writes different files in different places, so each is enrolled
# into a tree of its own here.
#
# Run as root in the e2e container.
set -u
OP=op
HOME_OP=/home/op
SECRET='hunter2-correct-horse-battery'
. "$(dirname "$0")/lib.sh" || { echo "e2e: lib.sh is missing beside $0" >&2; exit 2; }

# tree makes an empty working tree owned by the operator, as a checkout would be.
tree() {
  local d=$1
  rm -rf "$d"
  install -d -o $OP -g $OP -m 0755 "$d"
  printf '%s\n' "$d"
}
enrol() { # dir, then --agent flags
  local d=$1; shift
  /usr/local/bin/faramir enrol "$@" "$d" 2>&1
}
# owned asserts a path exists and belongs to the operator, not to root:
# enrol runs as root over somebody else's checkout.
owned() { # path, label
  if [ ! -e "$1" ]; then bad "$2 was not written ($1)"; return; fi
  local who; who=$(stat -c '%U' "$1")
  if [ "$who" = "$OP" ]; then ok "$2 ($(stat -c '%a' "$1") $who)"
  else bad "$2 is owned by $who, not $OP: $1"; fi
}
absent() { [ -e "$1" ] && bad "$2 was written and should not be: $1" || ok "$2 is absent"; }

echo "enrolling as $OP; agents: claude codex agy antigravity opencode kilocode mistral"

# --------------------------------------------------------------------------
head_ "1. what an enrolment writes into a tree"

# Almost nothing, and that is the claim. The guard is installed for the account,
# so a tree gets the credentials section and, for agents with project hooks,
# the hook that routes what it runs.

D=$(tree /home/op/p-claude); enrol "$D" --agent claude >/tmp/p-claude.log 2>&1 \
  || bad "claude enrolment failed: $(tail -2 /tmp/p-claude.log)"
owned "$D/.claude/settings.local.json" "claude: the routing hook"
grep -q 'faramir guard' "$D/.claude/settings.local.json" \
  && ok "claude: it runs the guard" \
  || bad "the tree hook names no guard, so nothing routes what the agent runs"
grep -q -- '--deny-only' "$D/.claude/settings.local.json" \
  && bad "the tree hook is deny-only, so nothing in this tree is redacted" \
  || ok "claude: and it routes rather than only refusing"
# Claude and Codex share one project instruction file.
owned "$D/AGENTS.md" "claude: shared project instructions"
absent "$D/CLAUDE.md" "claude: alternate project instructions"
grep -q '^# Credentials' "$D/AGENTS.md" \
  && ok "claude: carrying the credentials section" \
  || bad "shared project instructions carry no credentials section"

# Codex takes the same trade, into a hook file of its own. Its account-wide
# half is deny-only for the same reason Claude Code's is.
D=$(tree /home/op/p-codex); enrol "$D" --agent codex >/tmp/p-codex.log 2>&1 \
  || bad "codex enrolment failed: $(tail -2 /tmp/p-codex.log)"
owned "$D/.codex/hooks.json" "codex: the routing hook"
grep -q -- '--host codex' "$D/.codex/hooks.json" \
  && ok "codex: it runs the guard in this agent's dialect" \
  || bad "the tree hook names no dialect, so the reply is in a shape Codex ignores"
grep -q -- '--deny-only' "$D/.codex/hooks.json" \
  && bad "the tree hook is deny-only, so nothing in this tree is redacted" \
  || ok "codex: and it routes rather than only refusing"
# AGENTS.md, which is the name this agent reads and CLAUDE.md is not. It is also
# the tree's own file here, so the section is written into it once.
owned "$D/AGENTS.md" "codex: its own instructions file"
grep -q '^# Credentials' "$D/AGENTS.md" \
  && ok "codex: carrying the credentials section" \
  || bad "AGENTS.md carries no credentials section, so the agent that reads it is told nothing"
# Hook trust and broker socket access require operator action.
grep -qF '/hooks' /tmp/p-codex.log && grep -q 'trust this hook' /tmp/p-codex.log \
  && ok "codex: the enrolment says the hook is inert until it is trusted" \
  || bad "nothing said the hook has to be trusted, so an operator believes an inert tree is covered"
grep -q 'without its own sandbox' /tmp/p-codex.log \
  && ok "codex: and that Codex must run without its own sandbox" \
  || bad "nothing said Codex must run unsandboxed, so every command's output is withheld with no reason given"

# Every other agent gets the prose and nothing else.
for a in antigravity agy opencode kilocode pi pi-roam; do
  D=$(tree "/home/op/p-$a"); enrol "$D" --agent "$a" >"/tmp/p-$a.log" 2>&1 \
    || bad "$a enrolment failed: $(tail -2 "/tmp/p-$a.log")"
  for stray in .agents/hooks.json .agents/mcp_config.json .mcp.json \
               .opencode/plugins/faramir.js opencode.json \
               .kilo/plugin/faramir.js kilo.json .pi/extensions/faramir.ts; do
    [ -e "$D/$stray" ] && bad "$a: $stray was written into a tree, where the guard is not"
  done
  ok "$a: the enrolment writes the tree no agent files"
done

# Antigravity shares the project file too.
D=/home/op/p-antigravity
owned "$D/AGENTS.md" "antigravity: shared project instructions"
absent "$D/.agents/rules/faramir.md" "antigravity: alternate project instructions"

# The account-wide files are `faramir init --agent`'s half of enrolment, not
# this command's: enrol writes the per-project hook, init writes the deny
# rules that hold wherever the agent works.
/usr/local/bin/faramir init --agent-user $OP --agent claude --agent codex --agent antigravity \
  --agent agy --agent opencode --agent kilocode --agent mistral >/tmp/p-init.log 2>&1
owned "$HOME_OP/.claude/settings.json" "claude: account-wide settings (from init)"
# The account file carries the deny-only half: the rules, and a hook that
# refuses what they name and approves nothing. Routing stays the tree's.
grep -q -- '--deny-only' "$HOME_OP/.claude/settings.json" \
  && ok "claude: the account-wide hook is deny-only" \
  || bad "the account-wide hook is missing or routes, which approves Bash on the whole account"
jq -e '.permissions.deny | length > 0' "$HOME_OP/.claude/settings.json" >/dev/null 2>&1 \
  && ok "claude: and the deny rules are beside it" \
  || bad "the account-wide settings carry no deny rules"
# Codex's account-wide half: one hook file, and no rule file beside it. Its own
# rule files are an exec policy, which decides commands and names no path, so
# the hook is the whole of what refuses this agent a file.
owned "$HOME_OP/.codex/hooks.json" "codex: account-wide hook (from init)"
grep -q -- '--deny-only' "$HOME_OP/.codex/hooks.json" \
  && ok "codex: the account-wide hook is deny-only" \
  || bad "the account-wide hook is missing or routes, which approves every command on the account"
owned "$HOME_OP/.codex/AGENTS.md" "codex: credentials section (from init)"
# The same two conditions, said by `init` as well: they hold on the account-wide
# hook exactly as they do in a tree.
grep -qF '/hooks' /tmp/p-init.log && grep -q 'trust this hook' /tmp/p-init.log \
  && ok "codex: init says so too, the account-wide hook being inert under the same conditions" \
  || bad "init wrote the account-wide hook without saying it has to be trusted"
owned "$HOME_OP/.gemini/GEMINI.md" "antigravity: credentials section (from init)"
# The CLI has a settings file and the IDE has none, which is the whole
# difference between the two targets.
owned "$HOME_OP/.gemini/antigravity-cli/settings.json" "agy: account-wide deny rules (from init)"
# The hook both halves read for every workspace, enrolled or not. It is what
# refuses the IDE's file tools, which have no rule file anywhere.
owned "$HOME_OP/.gemini/config/hooks.json" "antigravity: account-wide hook (from init)"
# The dialect is the family's name rather than either half's: one file, written
# once, whichever half the install named.
grep -q -- '--host antigravity' "$HOME_OP/.gemini/config/hooks.json" \
  && ok "antigravity: the account-wide hook runs the guard in the family's dialect" \
  || bad "the account-wide hook names no guard, so nothing refuses this agent's file tools"
# It carries the whole of it: a command routed and a path refused, in every
# workspace. Only Claude Code's account-wide hook is deny-only, routing costing
# a permission there and nowhere else.
grep -q -- '--deny-only' "$HOME_OP/.gemini/config/hooks.json" \
  && bad "the account-wide hook is deny-only, so nothing this agent runs is redacted" \
  || ok "antigravity: and it routes what the agent runs rather than only refusing"
grep -q 'read_file(/etc/faramir)' "$HOME_OP/.gemini/antigravity-cli/settings.json" \
  && ok "agy: the rules name this install's directories bare, which is what covers the tree under them" \
  || bad "agy: the deny rules do not refuse the config directory"
grep -q '/\*)' "$HOME_OP/.gemini/antigravity-cli/settings.json" \
  && bad "agy: a rule ends in a trailing wildcard, which matches nothing here" \
  || ok "agy: no rule is written in a shape the agent matches nothing with"
owned "$HOME_OP/.config/opencode/opencode.json" "opencode: account-wide deny rules (from init)"
owned "$HOME_OP/.config/kilo/kilo.json" "kilocode: account-wide deny rules (from init)"

# Nothing lands in root's home, which is where a command run under sudo would
# put an account-wide file if it took the caller's HOME rather than the
# operator's.
for stray in /root/.claude /root/.gemini /root/.config/opencode /root/.config/kilo; do
  absent "$stray" "$(basename "$stray") in root's home"
done

# --------------------------------------------------------------------------
head_ "2. every file it writes is valid to the tool that reads it"

for f in /home/op/p-claude/.claude/settings.local.json \
         /home/op/p-codex/.codex/hooks.json \
         $HOME_OP/.claude/settings.json \
         $HOME_OP/.codex/hooks.json \
         $HOME_OP/.gemini/antigravity-cli/settings.json \
         $HOME_OP/.gemini/config/hooks.json \
         $HOME_OP/.config/opencode/opencode.json \
         $HOME_OP/.config/kilo/kilo.json; do
  if jq -e . "$f" >/dev/null 2>&1; then ok "valid JSON: ${f#/home/op/}"
  else bad "not JSON: $f"; fi
done
# The plugins are JavaScript the agent loads in-process; a syntax error there is
# an agent that starts with no guard at all.
for js in $HOME_OP/.config/opencode/plugin/faramir.js $HOME_OP/.config/kilo/plugin/faramir.js; do
  if ! command -v node >/dev/null 2>&1; then
    note "no node in the image, so $(basename "$js") went unparsed"; continue
  fi
  # As a module: these are ESM in a .js, which the hosts' Bun runtime infers and
  # node decides from the nearest package.json, of which a project has none.
  cp "$js" /tmp/syntax-check.mjs
  if node --check /tmp/syntax-check.mjs >/dev/null 2>&1; then
    ok "parses as an ES module: ${js#/home/op/}"
  else
    bad "syntax error in $js: $(node --check /tmp/syntax-check.mjs 2>&1 | head -1)"
  fi
done
# And each names the binary that is actually installed.
for f in /home/op/p-claude/.claude/settings.local.json \
         /home/op/p-codex/.codex/hooks.json \
         $HOME_OP/.claude/settings.json \
         $HOME_OP/.codex/hooks.json \
         $HOME_OP/.gemini/config/hooks.json; do
  grep -q '/usr/local/bin/faramir' "$f" && ok "names the installed binary: ${f#/home/op/}" \
    || bad "does not name the binary: $f"
done

# --------------------------------------------------------------------------
head_ "3. the hook it registers actually runs and denies"
#
# The point of enrolment. A settings.local.json naming a hook that does not run is
# the silent failure this whole suite exists for, so the command in the file is
# extracted and executed.

hook=$(jq -r '.hooks.PreToolUse[0].hooks[0].command' /home/op/p-claude/.claude/settings.local.json 2>/dev/null)
if [ -n "$hook" ] && [ "$hook" != null ]; then
  ok "claude settings name a PreToolUse command: ${hook:0:48}"
  out=$(printf '{"tool_name":"Bash","tool_input":{"command":"cat /etc/faramir/age.key"}}' \
    | runuser -u $OP -- sh -c "cd /home/op/p-claude && $hook" 2>/dev/null)
  grep -q '"permissionDecision":"deny"' <<<"$out" \
    && ok "and running it denies reading the age key" \
    || bad "the registered hook did not deny: ${out:0:120}"
  out=$(printf '{"tool_name":"Bash","tool_input":{"command":"echo hello"}}' \
    | runuser -u $OP -- sh -c "cd /home/op/p-claude && $hook" 2>/dev/null)
  grep -q 'wrap.sh\|faramir' <<<"$out" \
    && ok "and rewrites an ordinary command through the wrapper" \
    || bad "an ordinary command was not rewritten: ${out:0:120}"
  # The other tool the host runs commands through, in the shape it arrives in:
  # it names a running shell and carries no command. What filled that buffer
  # went through the redactor when it started, so the hook has nothing to say;
  # denying it would leave a backgrounded command's output unreadable.
  out=$(printf '{"tool_name":"BashOutput","tool_input":{"bash_id":"bash_1"}}' \
    | runuser -u $OP -- sh -c "cd /home/op/p-claude && $hook" 2>/dev/null)
  [ -z "$(tr -d '[:space:]' <<<"$out")" ] \
    && ok "and says nothing about a read of a running command's output" \
    || bad "BashOutput was answered rather than left alone: ${out:0:120}"
else
  bad "no PreToolUse command in the claude settings"
fi

# The same, for the tree hook Codex reads. Its file tools are refused here and
# nowhere else, so what is exercised is the patch tool as well as the shell one.
hook=$(jq -r '.hooks.PreToolUse[0].hooks[0].command' /home/op/p-codex/.codex/hooks.json 2>/dev/null)
if [ -n "$hook" ] && [ "$hook" != null ]; then
  ok "codex hooks name a PreToolUse command: ${hook:0:48}"
  out=$(printf '{"tool_name":"Bash","tool_input":{"command":"cat /etc/faramir/age.key"}}' \
    | runuser -u $OP -- sh -c "cd /home/op/p-codex && $hook" 2>/dev/null)
  grep -q '"permissionDecision":"deny"' <<<"$out" \
    && ok "and running it denies reading the age key" \
    || bad "the registered hook did not deny: ${out:0:120}"
  out=$(printf '{"tool_name":"Bash","tool_input":{"command":"echo hello"}}' \
    | runuser -u $OP -- sh -c "cd /home/op/p-codex && $hook" 2>/dev/null)
  grep -q 'wrap.sh' <<<"$out" \
    && ok "and rewrites an ordinary command through the wrapper" \
    || bad "an ordinary command was not rewritten: ${out:0:120}"
  # apply_patch is the whole of how this agent writes a file, and its input is
  # the patch rather than a command.
  out=$(printf '{"tool_name":"apply_patch","cwd":"/home/op/p-codex","tool_input":{"command":"*** Begin Patch\\n*** Update File: /etc/faramir/age.key\\n*** End Patch"}}' \
    | runuser -u $OP -- sh -c "cd /home/op/p-codex && $hook" 2>/dev/null)
  grep -q '"permissionDecision":"deny"' <<<"$out" \
    && ok "and denies a patch that would replace the age key" \
    || bad "apply_patch escaped the deny list: ${out:0:120}"
  out=$(printf '{"tool_name":"apply_patch","cwd":"/home/op/p-codex","tool_input":{"command":"*** Begin Patch\\n*** Add File: notes.md\\n+hi\\n*** End Patch"}}' \
    | runuser -u $OP -- sh -c "cd /home/op/p-codex && $hook" 2>/dev/null)
  [ -z "$(tr -d '[:space:]' <<<"$out")" ] \
    && ok "and leaves an ordinary patch alone rather than rewriting it" \
    || bad "an ordinary patch was answered, so what applies is not what the model wrote: ${out:0:120}"
  # Codex runs a call whose hook fails, except on exit 2 with a reason.
  out=$(printf '{"tool_name":"Bash","tool_input":{"command":"echo hello"}}' \
    | runuser -u $OP -- sh -c "${hook//\/usr\/local\/bin\/faramir//nonexistent/faramir}" 2>&1 >/dev/null); code=$?
  [ $code -eq 2 ] && grep -q 'the guard did not answer' <<<"$out" \
    && ok "and blocks the call when the guard is missing" \
    || bad "the codex hook lets a call run with no guard (exit $code): ${out:0:120}"
else
  bad "no PreToolUse command in the codex hooks"
fi

# Antigravity runs a call whose hook fails, so its hook answers for a guard that
# is not there as well as for one that is.
hook=$(jq -r '.faramir.PreToolUse[0].hooks[0].command' "$HOME_OP/.gemini/config/hooks.json" 2>/dev/null)
if [ -n "$hook" ] && [ "$hook" != null ]; then
  agy_call='{"toolCall":{"name":"run_command","args":{"CommandLine":"echo hello","Cwd":"/home/op"}}}'
  out=$(runuser -u $OP -- sh -c "$hook" <<<"$agy_call" 2>/dev/null)
  jq -e '.decision == "allow" and (.overwrite.CommandLine | contains("wrap.sh"))' <<<"$out" >/dev/null 2>&1 \
    && ok "antigravity: the registered hook rewrites an ordinary command through the wrapper" \
    || bad "the registered antigravity hook did not rewrite the command: ${out:0:120}"
  out=$(runuser -u $OP -- sh -c "${hook//\/usr\/local\/bin\/faramir//nonexistent/faramir}" <<<"$agy_call" 2>/dev/null); code=$?
  [ $code -eq 0 ] && jq -e '.decision == "deny" and .reason != ""' <<<"$out" >/dev/null 2>&1 \
    && ok "antigravity: and denies the call when the guard is missing" \
    || bad "the antigravity hook lets a call run with no guard (exit $code): ${out:0:120}"
else
  bad "no PreToolUse command in the antigravity hooks"
fi

# The route the refusal names is a subcommand, not a server: nothing is
# registered for it, and it answers from any directory.
out=$(runuser -u $OP -- sh -c "cd /home/op/p-claude && timeout 10 /usr/local/bin/faramir refs" 2>&1 | head -2)
grep -q 'faramir://' <<<"$out" && ok "\`faramir refs\` answers in an enrolled tree" \
  || bad "the route named by every refusal does not answer: ${out:0:120}"
out=$(runuser -u $OP -- sh -c "cd /home/op && timeout 10 /usr/local/bin/faramir refs" 2>&1 | head -2)
grep -q 'faramir://' <<<"$out" && ok "and in a directory nobody enrolled" \
  || bad "the route does not answer outside an enrolled tree: ${out:0:120}"

# --------------------------------------------------------------------------
head_ "4. it merges into what the operator already had"
#
# Every shared file is merged rather than replaced. An enrolment that discarded
# an operator's own settings would be found the hard way, in a project whose
# other tooling stopped working.

D=$(tree /home/op/p-merge)
runuser -u $OP -- mkdir -p "$D/.claude"
runuser -u $OP -- tee "$D/.claude/settings.local.json" >/dev/null <<'JSON'
{"model": "opus", "env": {"MY_OWN": "keep me"}, "hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/bin/true"}]}]}}
JSON
enrol "$D" --agent claude >/tmp/p-merge.log 2>&1 || bad "merge enrolment failed"

jq -e '.model == "opus"' "$D/.claude/settings.local.json" >/dev/null \
  && ok "the operator's own scalar survived the merge" || bad "settings.local.json lost .model"
jq -e '.env.MY_OWN == "keep me"' "$D/.claude/settings.local.json" >/dev/null \
  && ok "and their own env entry" || bad "settings.local.json lost .env.MY_OWN"
jq -e '.hooks.PostToolUse[0].hooks[0].command == "/usr/bin/true"' "$D/.claude/settings.local.json" >/dev/null \
  && ok "and their own unrelated hook" || bad "settings.local.json lost the operator's PostToolUse hook"
jq -e '.hooks.PreToolUse != null' "$D/.claude/settings.local.json" >/dev/null \
  && ok "while faramir's PreToolUse hook was added beside it" || bad "the faramir hook was not added"

# A file the operator owns stays theirs after root has written to it.
owned "$D/.claude/settings.local.json" "the merged file is still the operator's"

# A file the merge cannot read is refused, and refused before the share: that
# walk cannot be undone, so a refusal arriving at the write would leave the
# client group holding a tree with no hook registered in it.
B=/home/op/p-unparsable
rm -rf $B; install -d -o $OP -g $OP $B
runuser -u $OP -- mkdir -p "$B/.claude"
runuser -u $OP -- tee "$B/.claude/settings.local.json" >/dev/null <<'JSON'
{ not json
JSON
out=$(enrol "$B" --agent claude 2>&1)
grep -q 'settings.local.json does not parse' <<<"$out" \
  && ok "an agent config that does not parse is refused" \
  || bad "an unparseable agent config was not named: ${out:0:120}"
mode=$(stat -c '%U:%G' "$B")
[ "$mode" = "$OP:$OP" ] && ok "and the tree was not shared on the way to refusing" \
  || bad "the tree is $mode after a refused enrolment: the share ran anyway"

# --------------------------------------------------------------------------
head_ "5. enrolling twice changes nothing"

D=/home/op/p-claude
# Settled first: the first run writes the asset's key order and the second
# re-serialises it sorted, so the pair to compare is the second and the third.
enrol "$D" --agent claude >/dev/null 2>&1
before=$(find "$D" -type f -exec sha256sum {} \; | sort)
inodes=$(find "$D" -type f -exec stat -c '%n %i' {} \; | sort)
enrol "$D" --agent claude >/tmp/p-again.log 2>&1 || bad "re-enrolment failed"
after=$(find "$D" -type f -exec sha256sum {} \; | sort)
[ "$before" = "$after" ] && ok "a settled tree keeps every file byte-identical" \
  || bad "re-enrolment changed content: $(diff <(echo "$before") <(echo "$after") | head -2 | tr '\n' ' ')"

# Identical content is not the same as untouched. writeFile documents an
# unchanged re-run as writing nothing, so the inode is what says whether it did.
now=$(find "$D" -type f -exec stat -c '%n %i' {} \; | sort)
[ "$inodes" = "$now" ] && ok "and rewrites none of them" \
  || bad "every file is rewritten on a no-op run (inodes move, bytes do not): $(diff <(echo "$inodes") <(echo "$now") | grep -c '^<') file(s)"
# Which is what the report tells the operator.
n=$(/usr/local/bin/faramir enrol --agent claude --json "$D" 2>/dev/null \
  | jq '[.steps[]|select(.changed)]|length')
[ "$n" -eq 0 ] && ok "and reports nothing changed" \
  || bad "a no-op enrolment reports $n step(s) changed, so an operator cannot tell a real run from this one"
# And the hook is registered once, not twice.
n=$(jq '[.hooks.PreToolUse[]?.hooks[]? | select(.command | test("faramir"))] | length' "$D/.claude/settings.local.json")
[ "$n" -eq 1 ] && ok "the faramir hook is registered once, not appended again" \
  || bad "$n faramir hooks after two enrolments"

# --------------------------------------------------------------------------
head_ "6. several agents in one tree"

D=$(tree /home/op/p-multi)
enrol "$D" --agent claude --agent antigravity --agent opencode --agent kilocode >/tmp/p-multi.log 2>&1 \
  || bad "multi-agent enrolment failed: $(tail -2 /tmp/p-multi.log)"
# One tree file between them, Claude Code's, and the prose the rest read.
[ -e "$D/.claude/settings.local.json" ] \
  && ok "  .claude/settings.local.json" \
  || bad "  .claude/settings.local.json was not written by the multi-agent enrolment"
absent "$D/.agents/rules/faramir.md" "multi-agent: alternate project instructions"
[ -e "$D/AGENTS.md" ] && ok "  AGENTS.md" || bad "  AGENTS.md was not written"

# --------------------------------------------------------------------------
head_ "7. the tree itself is shared with the executor"

D=/home/op/p-claude
mode=$(stat -c '%a %U:%G' "$D")
[ "$mode" = "2770 op:faramir-client" ] && ok "the tree is $mode: setgid, group-shared" \
  || bad "the tree is $mode, want 2770 op:faramir-client"
# The agent's own directory is sticky as well, so unlink there is the file's
# owner's: the settings naming the hook are 0640, which says nothing about being
# unlinked. The root is deliberately not, so a tool rewriting a file there by
# rename still works.
mode=$(stat -c '%a' "$D/.claude")
[ "$mode" = "3770" ] && ok "and the agent's own directory is $mode: sticky" \
  || bad ".claude is $mode, want 3770: a brokered command can unlink the hook settings"
# What that buys, asked of the account it is meant to stop.
if runuser -u faramir-exec -- rm -f "$D/.claude/settings.local.json" 2>/dev/null; then
  bad "the executor deleted the settings naming the hook"
else
  ok "and the executor cannot delete the settings naming the hook"
fi
# On a tree enrolled once, which is the state an operator leaves one in. The
# walk that sets the sticky bit runs before the enrolment writes anything, so a
# directory the enrolment creates is the case the tree above cannot show: it has
# been enrolled twice, and the second walk found the directory there.
F=/home/op/p-once
rm -rf $F; install -d -o $OP -g $OP $F
enrol "$F" --agent claude >/dev/null 2>&1
mode=$(stat -c '%a' "$F/.claude")
[ "$mode" = "3770" ] && ok "one enrolment is enough to make it sticky" \
  || bad ".claude is $mode after a single enrolment, want 3770: until a second run it can be unlinked"
if runuser -u faramir-exec -- rm -f "$F/.claude/settings.local.json" 2>/dev/null; then
  bad "the executor deleted the hook settings in a tree enrolled once"
else
  ok "and the executor cannot delete the hook settings there either"
fi
id -nG faramir-exec | grep -qw faramir-client && ok "and the executor is in that group" \
  || bad "the executor is not in the tree's group"
# Which is what lets a brokered command run there at all.
out=$(runuser -u $OP -- /usr/local/bin/faramir run --quiet -t 20 -C "$D" -- /bin/pwd 2>&1)
[ "$(tail -1 <<<"$out")" = "$D" ] && ok "so a brokered command runs in it" \
  || bad "a brokered command cannot enter the enrolled tree: ${out:0:110}"
# What enrolment buys is reach into a tree the executor could not otherwise
# enter. A 0755 checkout is world-traversable and needs no enrolment for that,
# so the claim is about a private one.
U=/home/op/p-private
rm -rf $U; install -d -o $OP -g $OP -m 0700 $U
out=$(runuser -u $OP -- /usr/local/bin/faramir run --quiet -t 20 -C "$U" -- /bin/pwd 2>&1)
grep -qiE 'permission denied|cannot|no such|refused|exec_failed|log_id' <<<"$out" \
  && ok "a private tree that was never enrolled is refused" \
  || bad "a brokered command entered an unenrolled private tree: ${out:0:110}"
enrol "$U" --agent claude >/dev/null 2>&1
out=$(runuser -u $OP -- /usr/local/bin/faramir run --quiet -t 20 -C "$U" -- /bin/pwd 2>&1)
[ "$(tail -1 <<<"$out")" = "$U" ] && ok "and enrolling it is what admits the executor" \
  || bad "enrolment did not open the private tree: ${out:0:110}"

# Every directory this install owns, asked of the real layout rather than a
# list in a test. The refusal is built from the config directory alone, so the
# three the accounts' names derive are the ones a caller that does not carry
# them drops: enrolling a daemon's own home hands it to the client group at 2770
# and regroups the .ssh inside it.
for own in /etc/faramir /etc/faramir/secrets /var/log/faramir \
           /usr/local/libexec/faramir /usr/local/bin \
           /var/lib/faramir-broker /var/lib/faramir-keeper /var/lib/faramir-exec; do
  mode=$(stat -c '%U:%G %a' "$own" 2>/dev/null)
  out=$(/usr/local/bin/faramir enrol --agent claude "$own" 2>&1)
  if grep -q "a faramir directory" <<<"$out"; then
    ok "  $own is refused"
  else
    bad "  $own was enrolled: ${out##*$'\n'}"
  fi
  [ "$(stat -c '%U:%G %a' "$own" 2>/dev/null)" = "$mode" ] || bad "  and $own was changed anyway"
done

# --------------------------------------------------------------------------
head_ "8. --dry-run writes nothing"

D=$(tree /home/op/p-dry)
out=$(enrol "$D" --agent claude --dry-run)
n=$(find "$D" -mindepth 1 | wc -l)
[ "$n" -eq 0 ] && ok "a dry run left the tree empty" || bad "a dry run wrote $n path(s)"
grep -qiE 'would|dry' <<<"$out" && ok "and reported what it would do" \
  || bad "a dry run said nothing useful: ${out:0:110}"
# In the tense of a run that has not happened. An operator reading "Enrolled
# /home/op/p-dry" scrolls past the line below it and believes the tree is
# enrolled, and the check it offers is one that would not work.
grep -q "^enrolled " <<<"$out" && bad "a dry run says it enrolled the tree" \
  || ok "and does not say it enrolled anything"
mode=$(stat -c '%a %U:%G' "$D")
[ "$mode" = "755 op:op" ] && ok "and did not reshare the tree" || bad "a dry run changed the tree to $mode"

# --------------------------------------------------------------------------
head_ "9. the values still do not leak from an enrolled tree"

out=$(runuser -u $OP -- /usr/local/bin/faramir run --quiet -t 20 -C /home/op/p-multi \
  --env PW=faramir://db/password -- /bin/sh -c 'echo $PW' 2>&1)
grep -qF "$SECRET" <<<"$out" && bad "the value came back in plaintext from an enrolled tree" \
  || ok "a value injected in a freshly enrolled tree comes back redacted"
grep -q '«SECRET:db/password»' <<<"$out" && ok "as its token" || bad "no token: ${out:0:110}"
# Nothing enrolment wrote carries a value.
if grep -rqF "$SECRET" /home/op/p-multi /home/op/.claude /home/op/.gemini /home/op/.config 2>/dev/null; then
  bad "a value is written into the enrolled configuration"
else
  ok "and no file enrolment wrote carries a value"
fi

# --------------------------------------------------------------------------
head_ "10. the record of what was enrolled"
#
# An enrolment writes into the tree and into the operator's home, and neither
# half names the other: a tree carries an agent's settings without saying which
# account they were written for, and a home carries deny rules without saying
# which trees rely on them. This file is the only thing that can tell `doctor`
# a tree depends on rules the home it is looking at shows no sign of.

REC=/etc/faramir/enrolled.json
# agentsOf and agentUserOf read one tree's entry. Empty when there is none,
# which is itself an assertion below.
agentsOf()    { jq -r --arg d "$1" '[.[]|select(.dir==$d)|.agents[]]|join(",")' $REC 2>/dev/null; }
agentUserOf() { jq -r --arg d "$1" '[.[]|select(.dir==$d)|.agent_user]|join(",")' $REC 2>/dev/null; }
entriesFor() { jq -r --arg d "$1" '[.[]|select(.dir==$d)]|length' $REC 2>/dev/null; }

mode=$(stat -c '%a %U:%G' $REC 2>/dev/null)
[ "$mode" = "600 root:root" ] && ok "the record is $mode: enrol writes it and doctor reads it, both as root" \
  || bad "the record is [$mode], want 600 root:root"
jq -e . $REC >/dev/null 2>&1 && ok "and parses as JSON" \
  || bad "the record does not parse: $(head -c 120 $REC 2>/dev/null)"

D=$(tree /home/op/p-record)
enrol "$D" --agent claude --agent antigravity >/dev/null 2>&1
[ "$(agentsOf "$D")" = "antigravity,claude" ] && ok "an enrolment records the agents it was made for" \
  || bad "recorded [$(agentsOf "$D")], want antigravity,claude"
[ "$(agentUserOf "$D")" = "$OP" ] && ok "and the account it was made for" \
  || bad "recorded agent_user [$(agentUserOf "$D")], want $OP"

# Keyed by directory, so a tree has one entry however often it is enrolled. Its
# agents are the ones this run named plus the ones an earlier run did that the
# tree still carries: enrolling one by name does not say the others have gone,
# what they read in the tree still being there for doctor to check.
enrol "$D" --agent opencode >/dev/null 2>&1
[ "$(agentsOf "$D")" = "antigravity,claude,opencode" ] \
  && ok "re-enrolling keeps the agents the tree still carries, and adds the new one" \
  || bad "the entry is [$(agentsOf "$D")], want antigravity,claude,opencode"
[ "$(entriesFor "$D")" = 1 ] && ok "and the tree appears once" \
  || bad "the tree has $(entriesFor "$D") entries"

# Bounded by what is in the tree, because the entry is not only read: an
# enrolled agent whose rules are missing is a doctor failure, so a name that
# accumulated and could never leave would fail the command for ever on an agent
# the operator had removed. Evidence gone is configuration gone.
rm -rf "$D/.claude"
enrol "$D" --agent opencode >/dev/null 2>&1
[ "$(agentsOf "$D")" = "antigravity,opencode" ] \
  && ok "and an agent whose configuration has left the tree drops out of the entry" \
  || bad "the entry is [$(agentsOf "$D")], want antigravity,opencode"

[ "$(jq -r '[.[].dir] == ([.[].dir]|sort)' $REC)" = true ] \
  && ok "the entries are sorted by tree, so a second run does not churn the file" \
  || bad "the entries are not sorted: $(jq -c '[.[].dir]' $REC)"

# The record is advisory and is written by more than one release, so a directory
# it names is not proof that enrolling it would be allowed now. An entry for one
# of faramir's own directories had every `init` writing an agent's settings back
# into it, after an operator had cleaned them out.
cp $REC /tmp/rec.bak
jq '. + [{"dir":"/var/lib/faramir-broker","agent_user":"'$OP'","agents":["claude"]}]' /tmp/rec.bak > $REC
out=$(/usr/local/bin/faramir init --agent-user $OP 2>&1)
grep -q "would refuse to enrol" <<<"$out" \
  && ok "a recorded tree an enrolment would refuse is skipped and named" \
  || bad "init wrote into a recorded tree it would not enrol: ${out:0:140}"
[ -e /var/lib/faramir-broker/.claude ] \
  && bad "init created .claude inside the broker's own home" \
  || ok "  and nothing was written into it"
# Told apart from a tree that has simply gone: re-running enrol there is
# the remedy for that one and is refused for this one.
grep -q "remove their entries" <<<"$out" \
  && ok "  with the remedy that fits, which is not to enrol it again" \
  || bad "  the warning offers the wrong remedy: ${out:0:140}"

# Four enrolments at once. Each reads the record, adds its own tree and writes
# the whole file back, so without a check one entry lands and the rest report a
# success that left nothing behind: a tree that is enrolled and unrecorded is
# one `faramir init` stops maintaining and `doctor` stops checking.
rm -f /tmp/conc.*.rc
for i in 1 2 3 4; do
  C=/home/op/p-conc$i; rm -rf $C; install -d -o $OP -g $OP $C
done
for i in 1 2 3 4; do
  ( /usr/local/bin/faramir enrol --agent claude \
      "/home/op/p-conc$i" >/dev/null 2>&1; echo $? > /tmp/conc.$i.rc ) &
done
wait
# Per tree, not by count: what must never happen is an enrolment that reported
# success and is not in the record, which is a tree `faramir init` stops
# maintaining and `doctor` stops checking with nothing said.
lost=0; recorded=0
for i in 1 2 3 4; do
  if jq -e --arg d "/home/op/p-conc$i" '[.[]|select(.dir==$d)]|length > 0' $REC >/dev/null 2>&1; then
    recorded=$((recorded + 1))
    continue
  fi
  [ "$(cat /tmp/conc.$i.rc)" = 0 ] && lost=$((lost + 1))
done
[ "$lost" -eq 0 ] \
  && ok "every concurrent enrolment that reported success is recorded ($recorded of four)" \
  || bad "$lost enrolment(s) reported success and are not in the record"
# The ones that lost say so rather than exiting 0: the tree is enrolled either
# way, and the exit code is the only thing that says it needs doing again.
out=$(/usr/local/bin/faramir enrol --agent claude /home/op/p-conc1 2>&1)
grep -q 'p-conc1' <<<"$out" && ok "  and a serial re-run of one of them works" \
  || bad "  a serial enrolment after the race failed: ${out:0:110}"
for i in 1 2 3 4; do rm -rf "/home/op/p-conc$i"; done
rm -f /tmp/conc.*.rc

# A record that cannot be read is not a record naming nothing.
printf '{ not json\n' > $REC
out=$(/usr/local/bin/faramir init --agent-user $OP --dry-run 2>&1)
grep -q "enrolment record unreadable" <<<"$out" \
  && ok "an unreadable record is reported as that" \
  || bad "an unreadable record was read as an empty one: $(grep -i 'enrolled trees' <<<"$out" | head -1)"
cp /tmp/rec.bak $REC; rm -f /tmp/rec.bak
/usr/local/bin/faramir init --agent-user $OP >/dev/null 2>&1

# Nothing to tell doctor about, and an entry with no agents would report as
# though there were. Codex is put aside for it: auto reads the home for that
# one, so a tree with nothing in it is still an enrolment while this home
# carries a Codex install. See section 11.
mv "$HOME_OP/.codex" "$HOME_OP/.codex.aside"
D=$(tree /home/op/p-noagent)
enrol "$D" >/dev/null 2>&1
mv "$HOME_OP/.codex.aside" "$HOME_OP/.codex"
[ -z "$(agentsOf "$D")" ] && ok "a tree enrolled for no agent leaves no entry" \
  || bad "an agentless enrolment was recorded as [$(agentsOf "$D")]"

# The half of it that matters: doctor asks this file, not the home.
D=$(tree /home/op/p-recorded); enrol "$D" --agent kilocode >/dev/null 2>&1
/usr/local/bin/faramir doctor --json >/tmp/p-doctor.json 2>/dev/null
rules() { jq -r '[.findings[]|select(.check=="agent rules")|.detail]|join(" | ")' /tmp/p-doctor.json; }
grep -q kilocode <<<"$(rules)" \
  && ok "doctor examines an agent because a tree was enrolled for it" \
  || bad "doctor says nothing about kilocode: $(rules | head -c 140)"

# Advisory and allowed to be stale: a tree can be moved or deleted with nothing
# to tell this file, so a reader reports the entry rather than treating it as a
# fault, and rather than dropping the record of it.
rm -rf "$D"
/usr/local/bin/faramir doctor --json >/tmp/p-doctor.json 2>/dev/null
grep -q "$D" <<<"$(rules)" && ok "a tree that has gone since is named rather than passed over" \
  || bad "doctor did not report the missing tree: $(rules | head -c 140)"
[ "$(entriesFor "$D")" = 1 ] && ok "and its entry survives, this file not being the authority on what exists" \
  || bad "the entry for a missing tree was removed"

# --------------------------------------------------------------------------
head_ "11. --agent auto, which the two commands ask of different places"
#
# The default on both. `init` asks the operator's home and `enrol` asks
# the tree, and naming an agent configures it whether or not it is there. So
# the two compose into the union, and there is no rule about which wins.
#
# Codex is the exception and is put aside for the cases below: a tree carries
# nothing of its own for it, so auto reads the home instead, and this home has
# carried a Codex install since the `init` in section 1. Moved rather than
# removed, and restored straight after, because the case that this run does
# find it is asserted below.
mv "$HOME_OP/.codex" "$HOME_OP/.codex.aside"

D=$(tree /home/op/p-auto-claude); install -d -o $OP -g $OP "$D/.claude"
enrol "$D" >/dev/null 2>&1
[ "$(agentsOf "$D")" = "claude" ] && ok "a tree carrying .claude enrols claude with no --agent given" \
  || bad "auto found [$(agentsOf "$D")] in a tree carrying .claude"

D=$(tree /home/op/p-auto-none)
out=$(enrol "$D")
[ -z "$(agentsOf "$D")" ] && ok "a tree carrying nothing enrols nothing" \
  || bad "auto found [$(agentsOf "$D")] in an empty tree"
grep -q 'no coding agent is configured' <<<"$out" \
  && ok "and says so rather than enrolling it silently" \
  || bad "an empty tree was enrolled with nothing said: ${out:0:120}"
grep -q 'agy, antigravity, claude, codex, kilocode, mistral, opencode, pi, pi-roam' <<<"$out" \
  && ok "  naming all eight it could be told to write for" \
  || bad "  the message does not name the eight: ${out:0:160}"

# Evidence, not proof: what is found is added to what was asked for.
D=$(tree /home/op/p-auto-plus); install -d -o $OP -g $OP "$D/.claude"
enrol "$D" --agent auto --agent pi >/dev/null 2>&1
[ "$(agentsOf "$D")" = "claude,pi" ] && ok "auto and a name compose: what was found, plus what was asked for" \
  || bad "--agent auto --agent pi gave [$(agentsOf "$D")], want claude,pi"

D=$(tree /home/op/p-named-absent)
enrol "$D" --agent pi >/dev/null 2>&1
[ "$(agentsOf "$D")" = "pi" ] && ok "and a name alone enrols an agent the tree shows no sign of" \
  || bad "naming pi in a bare tree gave [$(agentsOf "$D")]"

# And the exception, with the home put back. A tree carries nothing of Codex's
# own until an enrolment writes it, so a tree asked on its own could only ever
# find it already enrolled and would never enrol it a first time. The home is
# where the evidence of using it is, so that is what auto reads.
mv "$HOME_OP/.codex.aside" "$HOME_OP/.codex"
D=$(tree /home/op/p-auto-codex)
enrol "$D" >/dev/null 2>&1
[ "$(agentsOf "$D")" = "codex" ] \
  && ok "an empty tree enrols codex on a home that carries it, a tree carrying nothing of its own" \
  || bad "auto found [$(agentsOf "$D")] in an empty tree on a home carrying Codex"
owned "$D/.codex/hooks.json" "  and the routing hook is what it wrote"

# Refused rather than skipped, which would leave an operator believing an agent
# is covered.
D=$(tree /home/op/p-unknown)
out=$(enrol "$D" --agent nosuch); rc=$?
[ "$rc" -ne 0 ] && ok "an unknown --agent fails (exit $rc) rather than being passed over" \
  || bad "an unknown --agent exited 0"
grep -q 'unknown --agent' <<<"$out" && ok "and names the ones it does know" \
  || bad "the refusal explains nothing: ${out:0:120}"
[ -z "$(agentsOf "$D")" ] && ok "and nothing was enrolled" \
  || bad "a failed enrolment recorded [$(agentsOf "$D")]"

# --------------------------------------------------------------------------
head_ "12. the credentials section in the tree's instructions file"
#
# Documentation rather than enforcement: deleting the section changes nothing
# about what is reachable. What matters is that it is never written over
# somebody else's words, the file being prose an operator edits and asks agents
# to rewrite.

D=$(tree /home/op/p-instr)
enrol "$D" >/dev/null 2>&1
owned "$D/AGENTS.md" "the instructions file"
grep -q '^# Credentials' "$D/AGENTS.md" && ok "  carrying the credentials section" \
  || bad "  without the credentials section"
grep -q 'faramir run' "$D/AGENTS.md" && ok "  which names the command to use instead" \
  || bad "  it does not name \`faramir run\`"

sum=$(md5sum "$D/AGENTS.md" | cut -d' ' -f1)
enrol "$D" >/dev/null 2>&1
[ "$(md5sum "$D/AGENTS.md" | cut -d' ' -f1)" = "$sum" ] \
  && ok "a second enrolment leaves a section that is already current byte-identical" \
  || bad "the instructions file was rewritten on a second run"

D=$(tree /home/op/p-instr-own)
printf '# House rules\n\nAlways run the tests.\n' > "$D/AGENTS.md"
chown $OP:$OP "$D/AGENTS.md"
enrol "$D" >/dev/null 2>&1
grep -q 'Always run the tests' "$D/AGENTS.md" && ok "an existing file keeps what the operator wrote" \
  || bad "the operator's own instructions were replaced"
grep -q '^# Credentials' "$D/AGENTS.md" && ok "and gains the section after it" \
  || bad "the section was not added to an existing file"

# Naming faramir is not carrying its section. A tree whose instructions mention
# the tool for any other reason still receives one, and keeps what was there.
D=$(tree /home/op/p-instr-mentions)
printf '# My notes\n\nWe use faramir here somehow.\n' > "$D/AGENTS.md"
chown $OP:$OP "$D/AGENTS.md"
enrol "$D" >/dev/null 2>&1
grep -q 'We use faramir here somehow' "$D/AGENTS.md" \
  && ok "a file that only mentions faramir keeps what the operator wrote" \
  || bad "the operator's words were replaced: [$(head -c 140 "$D/AGENTS.md")]"
grep -q '<!-- BEGIN faramir: credentials -->' "$D/AGENTS.md" \
  && ok "  and still receives the section, between markers" \
  || bad "  a file naming faramir was passed over: [$(head -c 140 "$D/AGENTS.md")]"

# A credentials section of faramir's in words that are not these, with no
# markers around it: what a version whose snippet read differently wrote, or a
# copy something reworded. Which of those it is cannot be read off the file,
# appending would leave two sections contradicting each other, and neither is
# faramir's to rewrite. So it is named and left.
D=$(tree /home/op/p-instr-drift)
printf '# Credentials\n\nWe use faramir here somehow.\n' > "$D/AGENTS.md"
chown $OP:$OP "$D/AGENTS.md"
sum=$(md5sum "$D/AGENTS.md" | cut -d' ' -f1)
out=$(enrol "$D")
[ "$(md5sum "$D/AGENTS.md" | cut -d' ' -f1)" = "$sum" ] \
  && ok "a drifted section is left byte-identical" \
  || bad "a drifted instructions file was edited in place"
grep -q 'outdated credentials section without markers' <<<"$out" \
  && ok "and the drift is reported rather than reconciled" \
  || bad "the drift was not reported: ${out:0:140}"
grep -qF "$D/AGENTS.md: outdated credentials section" <<<"$out" \
  && ok "  with the refusal naming the file it did not write" \
  || bad "  the refusal does not name the file it left: ${out:0:140}"

# Other instruction files are left alone; the shared credentials section is canonical.
D=$(tree /home/op/p-instr-claude)
printf '# Notes\n' > "$D/CLAUDE.md"; chown $OP:$OP "$D/CLAUDE.md"
enrol "$D" --agent claude >/dev/null 2>&1
grep -q '^# Credentials' "$D/AGENTS.md" && ok "claude receives canonical project credentials" \
  || bad "the canonical credentials section is missing"
[ "$(cat "$D/CLAUDE.md")" = '# Notes' ] && ok "another instruction file is unchanged" \
  || bad "another instruction file was changed"

# Multiple harnesses share one managed section.
D=$(tree /home/op/p-instr-codex)
printf '# Notes\n' > "$D/CLAUDE.md"; chown $OP:$OP "$D/CLAUDE.md"
enrol "$D" --agent claude --agent codex >/dev/null 2>&1
[ "$(cat "$D/CLAUDE.md")" = '# Notes' ] && ok "multi-agent enrolment leaves another instruction file unchanged" \
  || bad "multi-agent enrolment changed another instruction file"
grep -q '^# Credentials' "$D/AGENTS.md" \
  && ok "all harnesses receive canonical project credentials" \
  || bad "the canonical credentials section is missing"
for harness in claude codex; do
  grep -q -- "- $harness" "$D/AGENTS.md" && ok "shared section includes $harness" \
    || bad "shared section omits $harness"
done

# A link to the canonical file is followed, not replaced.
D=$(tree /home/op/p-instr-linked)
printf '# Notes\n' > "$D/AGENTS.md"
runuser -u $OP -- ln -s AGENTS.md "$D/CLAUDE.md"
chown $OP:$OP "$D/AGENTS.md"
out=$(enrol "$D" --agent claude); rc=$?
[ $rc -eq 0 ] && ok "a CLAUDE.md linked at AGENTS.md is enrolled" \
  || bad "the linked pair was refused (exit $rc): ${out:0:200}"
n=$(grep -c '<!-- BEGIN faramir: credentials -->' "$D/AGENTS.md")
[ "$n" = 1 ] && ok "  with the section written once into the file both names" \
  || bad "  the file carries $n credentials sections, want 1"
[ -L "$D/CLAUDE.md" ] && ok "  and the operator's link is still a link" \
  || bad "  the link was replaced with a regular file"

# --------------------------------------------------------------------------
head_ "13. a tree nothing in the client group can enter"
#
# A home is 0700, so every directory between it and the tree has to let the
# client group through. Group execute on the tree grants nothing while a
# directory above it refuses the traversal, and an enrolment that finished
# anyway would leave a tree that says it is shared and is not.
#
# The directories above the tree are outside what enrolment owns, so this is a
# refusal that names them rather than a chmod. That is the whole of the case:
# what it must NOT do is open them.

B=/home/op/p-blocked
rm -rf $B
install -d -o $OP -g $OP -m 0700 $B
install -d -o $OP -g $OP -m 0755 $B/tree
out=$(enrol $B/tree); rc=$?
[ $rc -ne 0 ] && ok "enrolment is refused (exit $rc)" \
  || bad "a tree behind a 0700 directory was enrolled anyway"
grep -q 'cannot enter' <<<"$out" \
  && ok "and says the group cannot enter it" \
  || bad "the refusal does not say what blocks it: ${out:0:200}"
grep -q "$B (op, 0700)" <<<"$out" \
  && ok "naming the blocking directory and the mode it has" \
  || bad "the refusal does not name $B and its mode: ${out:0:200}"
grep -q "chgrp faramir-client $B" <<<"$out" \
  && ok "and printing the command that opens it" \
  || bad "the refusal prints no remedy: ${out:0:200}"
# The refusal is the whole of what happened: nothing above the tree moved.
[ "$(stat -c '%a %U:%G' $B)" = "700 op:op" ] \
  && ok "and the blocking directory is left exactly as it was" \
  || bad "the refusal altered $B: $(stat -c '%a %U:%G' $B)"
[ -e $B/tree/.claude ] \
  && bad "the tree was half-enrolled before the refusal" \
  || ok "and the tree was not half-enrolled"

# Opened as the refusal asked, which is the operator's job and not faramir's,
# the same command goes through.
chgrp faramir-client $B
chmod g=x $B
out=$(enrol $B/tree); rc=$?
[ $rc -eq 0 ] && ok "opened as instructed, the enrolment goes through" \
  || bad "the remedy did not work: ${out:0:200}"
[ "$(stat -c '%a %U:%G' $B/tree)" = "2770 op:faramir-client" ] \
  && ok "and the tree is shared" \
  || bad "the tree is $(stat -c '%a %U:%G' $B/tree), want 2770 op:faramir-client"
rm -rf $B

# --------------------------------------------------------------------------
head_ "Mistral Vibe installed hooks and unenrolment"

# The shared account provisioning above writes this alongside the other agents.
owned "$HOME_OP/.vibe/hooks.toml" "mistral: account hooks"
owned "$HOME_OP/.vibe/AGENTS.md" "mistral: account credentials"
grep -q '^# Credentials' "$HOME_OP/.vibe/AGENTS.md" \
  && ok "mistral: account instructions carry credentials guidance" \
  || bad "mistral: account instructions lack credentials guidance"

# Parse the installed TOML, then run the command it registers.
mistral_command() {
  python3 -c 'import sys,tomllib
hooks=tomllib.load(open(sys.argv[1], "rb"))["hooks"]
owned=[h for h in hooks if "--host mistral" in h.get("command", "")]
assert len(owned)==1, owned
hook=owned[0]
assert hook["type"]=="pre_tool" and hook["strict"] is True, hook
print(hook["command"])' "$1"
}
mistral_call() {
  local directory=$1 command=$2 payload=$3
  printf '%s\n' "$payload" | runuser -u "$OP" -- bash -c \
    'cd "$1" && eval "$2"' bash "$directory" "$command" 2>/dev/null
}
account_hook=$(mistral_command "$HOME_OP/.vibe/hooks.toml") \
  || bad "mistral: account TOML lacks one strict pre_tool guard"
grep -q -- '--deny-only' <<<"$account_hook" \
  && ok "mistral: account hook is deny-only" \
  || bad "mistral: account hook routes account-wide commands"

D=$(tree /home/op/p-mistral)
install -d -o "$OP" -g "$OP" "$D/.vibe"
cat > "$D/.vibe/hooks.toml" <<'MISTRAL_FOREIGN'
[[hooks]]
name = "coordination-kit-fixture"
type = "session_start"
command = "true"
MISTRAL_FOREIGN
chown "$OP:$OP" "$D/.vibe/hooks.toml"
enrol "$D" --agent mistral >/tmp/p-mistral.log 2>&1 \
  || bad "mistral project enrolment failed: $(tail -2 /tmp/p-mistral.log)"
owned "$D/.vibe/hooks.toml" "mistral: project routing hooks"
owned "$D/AGENTS.md" "mistral: shared project credentials"
grep -q '^# Credentials' "$D/AGENTS.md" \
  && ok "mistral: project instructions carry credentials guidance" \
  || bad "mistral: project instructions lack credentials guidance"
project_hook=$(mistral_command "$D/.vibe/hooks.toml") \
  || bad "mistral: project TOML lacks one strict pre_tool guard"
if grep -q -- '--deny-only' <<<"$project_hook"; then
  bad "mistral: project hook does not route"
else
  ok "mistral: project hook routes commands"
fi

for hook in "$account_hook" "$project_hook"; do
  for tool in file_system.bash file_system.read_file; do
    payload=$(jq -cn --arg tool "$tool" --arg cwd "$D" \
      '{hook_event_name:"pre_tool",tool_name:$tool,cwd:$cwd,tool_input:{command:"cat /etc/faramir/age.key",file_path:"/etc/faramir/age.key"}}')
    out=$(mistral_call "$D" "$hook" "$payload")
    jq -e '.decision == "deny" and (.reason | type == "string" and length > 0)' <<<"$out" >/dev/null 2>&1 \
      && ok "mistral: installed $tool hook denies the fixture blocked read" \
      || bad "mistral: installed $tool hook did not deny: ${out:0:160}"
  done
done
payload=$(jq -cn --arg cwd "$D" \
  '{hook_event_name:"pre_tool",tool_name:"file_system.edit",cwd:$cwd,tool_input:{file_path:".vibe/hooks.toml",old_string:"fixture-before",new_string:"fixture-after"}}')
out=$(mistral_call "$D" "$project_hook" "$payload")
jq -e '.decision == "deny" and (.reason | type == "string" and length > 0)' <<<"$out" >/dev/null 2>&1 \
  && ok "mistral: native edit cannot alter the project hook" \
  || bad "mistral: native edit of project hook was allowed: ${out:0:160}"
payload=$(jq -cn --arg cwd "$D" \
  '{hook_event_name:"pre_tool",tool_name:"file_system.bash",cwd:$cwd,tool_input:{command:"printf mistral-ready"}}')
out=$(mistral_call "$D" "$account_hook" "$payload")
[ -z "$out" ] && ok "mistral: deny-only hook emits no approval or rewrite for a harmless command" \
  || bad "mistral: deny-only hook answered harmless command: ${out:0:160}"
out=$(mistral_call "$D" "$project_hook" "$payload")
if rewritten=$(jq -er '.hook_specific_output.tool_input.command |
    select(contains("wrap.sh") and contains("printf mistral-ready"))' <<<"$out"); then
  ok "mistral: routing hook emits the native tool_input rewrite"
  payload=$(jq -cn --arg cwd "$D" --arg command "$rewritten" \
    '{hook_event_name:"pre_tool",tool_name:"file_system.bash",cwd:$cwd,tool_input:{command:$command}}')
  out=$(mistral_call "$D" "$account_hook" "$payload")
  [ -z "$out" ] && ok "mistral: account hook accepts the project rewrite" \
    || bad "mistral: account hook refused the project rewrite"
  install -d -o "$OP" -g "$OP" -m 0700 "$D/runtime"
  if out=$(runuser -u "$OP" -- env XDG_RUNTIME_DIR="$D/runtime" bash -c "$rewritten") &&
    [ "$out" = mistral-ready ]; then
    ok "mistral: rewritten command runs through the installed redactor"
  else
    bad "mistral: rewritten command did not return the expected output"
  fi
else
  bad "mistral: native rewrite missing"
fi

/usr/local/bin/faramir unenrol "$D" >/tmp/p-mistral-unenrol.log 2>&1 \
  || bad "mistral unenrolment failed: $(tail -2 /tmp/p-mistral-unenrol.log)"
python3 -c 'import sys,tomllib
hooks=tomllib.load(open(sys.argv[1], "rb"))["hooks"]
assert hooks==[{"name":"coordination-kit-fixture","type":"session_start","command":"true"}], hooks' \
  "$D/.vibe/hooks.toml" \
  && ok "mistral: unenrolment removes owned hooks and preserves the foreign hook unchanged" \
  || bad "mistral: unenrolment removed foreign hooks or retained owned hooks"
if [ -e "$D/AGENTS.md" ] && grep -q '^# Credentials' "$D/AGENTS.md"; then
  bad "mistral: unenrolment retained project credentials guidance"
else
  ok "mistral: unenrolment removes project credentials guidance"
fi

summary
