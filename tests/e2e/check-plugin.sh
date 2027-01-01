#!/bin/bash
# The opencode and Kilo Code plugins, executed.
#
# Three supported agents do not use a hook that runs a program. They
# load JavaScript or TypeScript into their own process, and that file is the
# whole enforcement path: it calls `faramir guard`, applies what comes back, and
# refuses when it cannot. The project suite proved the file is
# written; this one proves it works.
#
# The failure it exists for is silent. A plugin that throws where it should
# rewrite stops the agent working, which somebody notices; a plugin that returns
# where it should throw runs the command unredacted in a project the operator
# believes is enrolled, and nobody notices at all.
#
# Every case drives the real hook with the real binary and a live broker behind
# it. The stub matrix is here too (a guard that exits non-zero, answers with
# something that is not JSON, or returns a decision it does not understand),
# driven through the enrolled file rather than a template rendered against a
# stand-in: what each host does with an answer it cannot use is the host's own
# contract, and only the installed plugin under a real agent shows it.
#
# Run as root in the e2e container.
set -u
HARNESS=/root/plugin-harness.mjs
SECRET='hunter2-correct-horse-battery'
PROJECT=/home/op/project
# The plugin and the extension are installed for the account, not the tree.
HOME_OP=/home/op
. "$(dirname "$0")/lib.sh" || { echo "e2e: lib.sh is missing beside $0" >&2; exit 2; }

command -v node >/dev/null || { echo "node is not in this image; this suite cannot run"; exit 1; }

# run drives one case against one plugin, with the guard the case needs.
# asModule is the plugin under test with the extension node needs. The hosts
# run Bun, which reads ESM out of a .js on sight; node decides from the nearest
# package.json and there is none in a project, so it would refuse the file the
# host loads happily. The bytes are unchanged: only the name tells node what it
# is already looking at.
asModule() {
  local copy
  copy=/tmp/under-test-$(basename "$(dirname "$1")").mjs
  cp "$1" "$copy"
  printf '%s' "$copy"
}

# API is the plugin API the host calls the file through: server for opencode
# version 1 and Kilo Code, setup for opencode version 2.
API=server
run() { # plugin-path, case
  local plugin; plugin=$(asModule "$1")
  local name=$2
  local out
  # stdout only, and the verdict line out of it: node warns on stderr that a .js
  # holding ESM is reparsed, which is its own business and not a verdict.
  out=$(cd "$PROJECT" && timeout 30 node "$HARNESS" "$plugin" "$API" "$name" 2>/dev/null \
        | grep -E '^(PASS|FAIL) ' | head -1)
  case "$out" in
    PASS*) ok "${out#PASS }" ;;
    FAIL*) bad "${out#FAIL }" ;;
    *)     bad "$name produced no verdict: $(head -c 110 <<<"$out")" ;;
  esac
}

# The plugin runs the installed path and reads no environment variable that could
# redirect it, which is the whole point of naming the path. So a guard that
# answers badly is that binary replaced for one case and put back.
REAL=/usr/local/bin/faramir
ASIDE=/usr/local/bin/faramir.aside

# On the way out as well as between cases: the later suites run against this box,
# and every one of them needs the binary where it was.
restore_binary() {
  local rc=$?
  [ -e "$ASIDE" ] && mv -f "$ASIDE" "$REAL"
  return "$rc"
}
trap restore_binary EXIT

# Every stub drains stdin before it answers, as the real guard does. A guard
# that exits without reading the payload leaves the plugin's write to it
# unfinished, and node reports that as an error on a child that ran and exited
# 0. The plugin decides on the exit status alone, so that no longer changes what
# it does, but a case about what the guard said is measured against a stub that
# received it. The one case that is about the unfinished write uses rawStub.
withStub() { # shell-body, plugin-path, case
  rawStub "cat >/dev/null
$1" "$2" "$3"
}

# rawStub is withStub without the drain, for the one case about a guard that
# answers before it has read its payload.
rawStub() { # shell-body, plugin-path, case
  local body=$1 plugin=$2 name=$3
  mv "$REAL" "$ASIDE"
  printf '#!/bin/sh\n%s\n' "$body" > "$REAL"
  chmod 0755 "$REAL"
  run "$plugin" "$name"
  rm -f "$REAL"
  mv "$ASIDE" "$REAL"
}

for host in opencode:server opencode:setup kilocode:server; do
  agent=${host%:*} API=${host#*:}
  case $agent in
    opencode) plugin=$HOME_OP/.config/opencode/plugin/faramir.js ;;
    kilocode) plugin=$HOME_OP/.config/kilo/plugin/faramir.js ;;
  esac

  head_ "$agent, through $API"
  if [ ! -f "$plugin" ]; then
    /usr/local/bin/faramir enrol --agent "$agent" "$PROJECT" >/dev/null 2>&1
  fi
  if [ ! -f "$plugin" ]; then
    bad "$agent: enrolment wrote no plugin at $plugin"
    continue
  fi
  ok "$agent: the enrolled plugin is at ${plugin#"$PROJECT"/}"

  # What it must leave alone.
  run "$plugin" other-tool-untouched
  # And what it must refuse without asking the guard, the host's own permission
  # map being a prompt rather than a refusal on both of these agents.
  run "$plugin" other-tool-refused-key-material
  run "$plugin" other-tool-refused-by-shape
  run "$plugin" relative-path-resolved-in-the-session
  run "$plugin" known-shell-without-command-throws
  run "$plugin" unlisted-tool-with-command-guarded

  # What it must change, and what it must refuse.
  run "$plugin" ordinary-rewritten
  run "$plugin" rewrite-assigns-every-field
  run "$plugin" denied-throws

  # The guard unable to run at all, which is the one fail-closed path the
  # installed path can still be made to take: move the binary aside.
  mv "$REAL" "$ASIDE"
  run "$plugin" guard-missing-throws
  mv "$ASIDE" "$REAL"

  # The guard running and answering badly. Every one of these must fail closed
  # but the silent one, which is how the guard says it has nothing to change.
  withStub 'exit 3' "$plugin" guard-nonzero-throws
  withStub 'printf %s "not json"' "$plugin" guard-garbage-throws
  # The one stub that deliberately does not drain stdin, which is the whole
  # case: it answers and exits while the payload is still being written.
  rawStub 'printf %s "{\"decision\":\"deny\",\"reason\":\"refused-by-the-stub\"}"' \
    "$plugin" guard-answering-without-reading-is-obeyed
  withStub 'printf %s ""' "$plugin" guard-silent-allows
  withStub 'printf %s "{\"decision\":\"maybe\"}"' "$plugin" unknown-decision-throws
  # A rewrite is the one answer that changes the call, so an incomplete one has
  # to stop it: assigning nothing would run the command as the model wrote it.
  withStub 'printf %s "{\"decision\":\"rewrite\"}"' "$plugin" rewrite-without-command-throws
done

# --------------------------------------------------------------------------
head_ "pi"
#
# pi's extension answers differently in both directions, so it gets a driver of
# its own. The matrix lives in the Go tests, which run in CI with a stand-in
# guard; what is checked here is the enrolled file against the real binary.

PI_EXT=$HOME_OP/.pi/agent/extensions/faramir.ts
# `init` rather than `enrol`: the extension goes into the account's home,
# which pi loads for every project, so a tree enrolment writes nothing for it.
[ -f "$PI_EXT" ] || /usr/local/bin/faramir init --agent-user op --agent pi >/dev/null 2>&1
if [ ! -f "$PI_EXT" ]; then
  bad "pi: \`faramir init --agent pi\` wrote no extension at $PI_EXT"
else
  ok "pi: the installed extension is at $PI_EXT"
  # The shipped bytes: the extension is a .ts carrying no type annotations, so
  # node runs it as it is. 0644 because these probes run as the operator.
  cp "$PI_EXT" /tmp/pi-under-test.mjs; chmod 0644 /tmp/pi-under-test.mjs
  cat > /tmp/pi-drive.mjs <<'PIEOF'
const m = await import("/tmp/pi-under-test.mjs")
const handlers = {}
m.default({ on: (n, f) => { handlers[n] = f }, registerTool: () => {} })
const event = { toolName: process.env.TOOL, input: JSON.parse(process.env.INPUT) }
const verdict = await handlers["tool_call"](event, {})
console.log(JSON.stringify({ blocked: !!(verdict && verdict.block), reason: verdict && verdict.reason, input: event.input }))
PIEOF
  chmod 0644 /tmp/pi-drive.mjs
  pidrive() { TOOL="$1" INPUT="$2" node /tmp/pi-drive.mjs 2>/dev/null; }

  # pi registers no tools: the route is the binary, which needs registering
  # nowhere. What the extension must still do is refuse a command and rewrite the
  # rest, which the cases above cover. That it registers nothing is asserted
  # here, a tool left behind being one the guard's refusals do not name.
  cat > /tmp/pi-tools.mjs <<'TOOLEOF'
const m = await import("/tmp/pi-under-test.mjs")
const tools = []
m.default({ on: () => {}, registerTool: (t) => tools.push(t) })
console.log(JSON.stringify({ names: tools.map((t) => t.name) }))
TOOLEOF
  chmod 0644 /tmp/pi-tools.mjs
  tools=$(runuser -u op -- env PROJECT="$PROJECT" node /tmp/pi-tools.mjs 2>/dev/null)
  [ "$(jq -r '.names | length' <<<"$tools" 2>/dev/null)" = "0" ] \
    && ok "pi: the extension registers no tools, the route being the binary" \
    || bad "pi registers $(jq -rc .names <<<"$tools" 2>/dev/null), which no refusal names"

  out=$(pidrive bash '{"command":"cat /etc/faramir/age.key"}')
  [ "$(jq -r .blocked <<<"$out")" = true ] && ok "pi: reading the age key is blocked" \
    || bad "pi: the age key was not blocked: ${out:0:90}"
  jq -r .reason <<<"$out" | grep -qi 'faramir\|credential' && ok "pi: and the reason reaches the model" \
    || bad "pi: no usable reason: $(jq -r .reason <<<"$out" | head -c 70)"

  out=$(pidrive bash '{"command":"echo hello","description":"look"}')
  [ "$(jq -r .blocked <<<"$out")" = false ] && ok "pi: an ordinary command is not blocked" \
    || bad "pi: an ordinary command was blocked: ${out:0:90}"
  jq -r .input.command <<<"$out" | grep -q 'wrap.sh\|faramir' && ok "pi: and event.input was rewritten in place" \
    || bad "pi: not rewritten: $(jq -r .input.command <<<"$out" | head -c 70)"
  [ "$(jq -r .input.description <<<"$out")" = look ] && ok "pi: with every other field kept" \
    || bad "pi: the rewrite dropped a field"

  # And what it hands back runs, and redacts.
  cmd=$(pidrive bash '{"command":"echo hunter2-correct-horse-battery"}' | jq -r .input.command)
  out=$(runuser -u op -- env XDG_RUNTIME_DIR="/run/user/$(id -u op)" bash -c "cd $PROJECT && $cmd" 2>&1)
  grep -qF "$SECRET" <<<"$out" && bad "pi: running the rewrite printed the value" \
    || ok "pi: running the rewrite does not print the value"
  grep -q '«SECRET:db/password»' <<<"$out" && ok "pi: it comes back as its token" \
    || bad "pi: no token: $(head -c 90 <<<"$out")"

  # A file tool naming a relative path. The extension starts the guard from the
  # tree pi is working in, so the guard resolves one against that directory:
  # asked as written it names nothing this install refuses, and the store beside
  # the tree would be read under its relative name.
  out=$(cd /etc && pidrive read '{"path":"faramir/age.key"}')
  [ "$(jq -r .blocked <<<"$out")" = true ] \
    && ok "pi: a relative path into this install is blocked" \
    || bad "pi: a relative path was not blocked: ${out:0:90}"
  out=$(cd /tmp && pidrive read '{"path":"faramir/age.key"}')
  [ "$(jq -r .blocked <<<"$out")" = false ] \
    && ok "pi: and the same name under an unrelated directory is not" \
    || bad "pi: a path outside this install was blocked: ${out:0:90}"

  # The extension is the whole of what refuses this host's file tools, so a file
  # tool must not be able to edit it away. The deny list refuses it to a write
  # command, which is why the guard is asked both ways.
  out=$(pidrive write "{\"filePath\":\"$PI_EXT\",\"content\":\"x\"}")
  [ "$(jq -r .blocked <<<"$out")" = true ] \
    && ok "pi: writing to the extension itself is blocked" \
    || bad "pi: the extension is writable through a file tool: ${out:0:90}"
fi

# --------------------------------------------------------------------------
head_ "Pi Roam"
#
# The installed guard.ts against the real binary and broker. The Go tests hold
# the matrix with a stand-in, and worker.ts needs Pi Roam itself.

ROAM=/usr/local/libexec/faramir/pi-roam/faramir
ROAM_POLICY=/etc/pi/pi.d/faramir.json
/usr/local/bin/faramir init --agent-user op --agent pi-roam >/tmp/roam-init.log 2>&1
missing=""
for f in README.md guard.ts plugin.json plugin.ts worker.ts; do [ -f "$ROAM/$f" ] || missing="$missing $f"; done
if [ -n "$missing" ]; then
  bad "pi-roam: init did not write$missing: $(tail -2 /tmp/roam-init.log)"
else
  ok "pi-roam: the plugin is installed at $ROAM"
  grep -q 'pi-roam restart' /tmp/roam-init.log && ok "pi-roam: init says how a running server loads it" \
    || bad "pi-roam: init did not say the server has to load it"
  if ! out=$(/usr/local/bin/faramir init --agent-user op --agent pi-roam 2>&1); then
    bad "pi-roam: the second init failed: $(tail -2 <<<"$out")"
  elif grep -q 'pi-roam restart' <<<"$out"; then
    bad "pi-roam: a run that changed nothing said it again"
  else
    ok "pi-roam: and only when it wrote something"
  fi
  # Pi Roam refuses a plugin folder that others, or a shared group, may write to.
  loose=$(find "${ROAM%/*}" "${ROAM_POLICY%/*/*}" \( ! -user root -o ! -group root -o -perm /022 \) 2>&1)
  [ -z "$loose" ] && ok "pi-roam: Pi Roam can trust the folder" || bad "pi-roam: loose ownership or mode: $loose"
  [ "$(jq -r '.plugins.sources[0]' $ROAM_POLICY)" = "${ROAM%/*}" ] && ok "pi-roam: the device policy requires it" \
    || bad "pi-roam: $ROAM_POLICY does not name the plugin's folder"
  runuser -u op -- test -r "$ROAM/guard.ts" -a -r $ROAM_POLICY && ok "pi-roam: the account can read both" \
    || bad "pi-roam: the account cannot read the plugin or its policy"
  echo '{"plugins":{"sources":["/srv/other"]}}' >/etc/pi/pi.json
  if out=$(/usr/local/bin/faramir init --agent-user op --agent pi-roam 2>&1); then
    bad "pi-roam: init accepted a policy file that replaces the plugin list"
  elif grep -q '/etc/pi/pi.json: sets plugins.sources' <<<"$out"; then
    ok "pi-roam: init refuses a policy file that replaces the plugin list"
  else
    bad "pi-roam: init failed without naming the policy file: $(tail -2 <<<"$out")"
  fi
  rm /etc/pi/pi.json
  grep -q 'faramir run' "$HOME_OP/.config/pi/AGENTS.md" && ok "pi-roam: the credentials section is in place" \
    || bad "pi-roam: no credentials section in ~/.config/pi/AGENTS.md"

  cp "$ROAM/guard.ts" /tmp/roam-under-test.mjs
  cat > /tmp/roam-drive.mjs <<'ROAMEOF'
const { beforeTool, afterTool } = await import("/tmp/roam-under-test.mjs")
const { TOOL, INPUT, CWD, RESULT } = process.env
console.log(JSON.stringify((RESULT
  ? await afterTool(JSON.parse(RESULT))
  : await beforeTool({ name: TOOL, arguments: JSON.parse(INPUT) }, { cwd: CWD, remote: false })) ?? {}))
ROAMEOF
  chmod 0644 /tmp/roam-under-test.mjs /tmp/roam-drive.mjs
  roam() { runuser -u op -- env HOME="$HOME_OP" TOOL="$1" INPUT="$2" CWD="${3:-$PROJECT}" RESULT="${4:-}" node /tmp/roam-drive.mjs 2>&1; }
  roamBlocks() { roam "$2" "$3" "${4:-}" | jq -e '.block' >/dev/null 2>&1 && ok "pi-roam: $1 is blocked" || bad "pi-roam: $1 was not blocked"; }
  roamBlocks "reading the age key" bash '{"command":"cat /etc/faramir/age.key"}'
  roamBlocks "a file tool naming it" read '{"path":"/etc/faramir/age.key"}'
  roamBlocks "a relative path to it" read '{"path":"faramir/age.key"}' /etc
  roamBlocks "typing it into a terminal" pi__terminals__tools__send '{"window":1,"keys":["cat /etc/faramir/age.key","Enter"]}'
  roamBlocks "an MCP server's command" mcp__rig__run_command '{"command":"cat /etc/faramir/age.key"}'
  roamBlocks "writing to the policy" write "{\"path\":\"$ROAM_POLICY\",\"content\":\"{}\"}"
  roamBlocks "writing to the plugin" write "{\"path\":\"$ROAM/guard.ts\",\"content\":\"x\"}"
  out=$(roam read '{"path":"faramir/age.key"}' /tmp)
  [ "$out" = '{}' ] && ok "pi-roam: the same name under another directory is not" || bad "pi-roam: refused elsewhere: ${out:0:90}"
  roam bash '{"command":"echo hello"}' | jq -r .arguments.command | grep -q wrap.sh \
    && ok "pi-roam: an ordinary command is rewritten" || bad "pi-roam: an ordinary command was not rewritten"
  out=$(roam x '{}' / "$(jq -nc --arg s "$SECRET" '{output:[{type:"text",text:$s}],structuredOutput:{a:[$s]}}')")
  if grep -qF "$SECRET" <<<"$out"; then bad "pi-roam: a result kept the value"
  elif [ "$(grep -o '«SECRET:db/password»' <<<"$out" | wc -l)" = 2 ]; then ok "pi-roam: a result comes back as tokens"
  else bad "pi-roam: no tokens in the result: ${out:0:90}"; fi
fi

# --------------------------------------------------------------------------
head_ "what the rewrite actually runs"
#
# The plugin hands the host a command string and the host runs it. So the
# rewrite has to be something a shell can run, and running it has to redact:
# everything up to here has only checked what the plugin returned.
#
# `printenv PW` would be denied rather than rewritten, the deny list naming it,
# so the command here is one the guard passes through.

PLUGIN_UNDER_TEST=$(asModule "$HOME_OP/.config/opencode/plugin/faramir.js")
export PLUGIN_UNDER_TEST
for API in server setup; do
export API
rewritten=$(cd $PROJECT && node --input-type=module -e '
const { server, setup } = (await import(process.env.PLUGIN_UNDER_TEST)).default
const directory = process.cwd()
const input = { command: "echo hunter2-correct-horse-battery" }
const event = { tool: "shell", input }
if (process.env.API === "setup") {
  let before
  await setup({ location: { directory }, tool: { hook: async (_, fn) => { before = fn } } })
  await before(event)
} else {
  const hooks = await server({ directory })
  await hooks["tool.execute.before"]({ tool: "bash" }, { args: input })
}
process.stdout.write(event.input.command)
' 2>/dev/null)
[ -n "$rewritten" ] && ok "$API: the plugin produced a command to run" || bad "$API: no rewritten command"

# The command prints a managed value. What the host runs is the rewrite, so
# the redaction has to happen there rather than in anything faramir invoked.
# bash, not sh: the rewrite sources the wrapper, and the hosts run the shell
# tool through bash.
# XDG_RUNTIME_DIR because the wrapper captures output into a private directory
# of the caller's own, and runuser supplies no session environment.
out=$(runuser -u op -- env XDG_RUNTIME_DIR="/run/user/$(id -u op)" \
  bash -c "cd $PROJECT && $rewritten" 2>&1)
if grep -qF 'hunter2-correct-horse-battery' <<<"$out"; then
  bad "$API: running the rewrite printed the value in plaintext"
else
  ok "$API: running the rewrite does not print the value"
fi
grep -q '«SECRET:db/password»' <<<"$out" && ok "$API: it comes back as its token" \
  || bad "$API: no token in the rewritten command's output: $(head -c 100 <<<"$out")"
done

# --------------------------------------------------------------------------
summary
