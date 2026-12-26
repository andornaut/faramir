# shellcheck shell=bash
# Run one command with its output redacted. Sourced, never executed:
#
#   source /usr/local/libexec/faramir/wrap.sh '<command>'
#
# The guard rewrites every Bash tool call into that line. Three things decide
# the shape; see docs/design.md.
#
# Sourced, because the agent's shell persists between tool calls: a child would
# lose every "cd", "export" and shell function the command sets. One simple
# command, so the guard's idempotence check is a prefix test and the rewritten
# text stays legible to whatever reads it next. Redacted after the command
# finishes, a pipeline putting it in a subshell and process substitution racing
# the shell.
#
# Every failure fails closed: output that could not be redacted is never
# shown.
#
# The redactor is the installed path, never one the environment names: this
# runs in the agent's shell, where an exported override would decide what
# redacts, and one naming `cat` would pass everything through and exit 0.

# A backgrounded command takes the streaming path instead:
#
#   source /usr/local/libexec/faramir/wrap.sh --stream '<command>'
#
# Its output arrives over the command's life, so the capture-then-redact path
# below would buffer a long-running one (a dev server, a build) until it exited,
# which is never. `faramir redact` is itself a stream and fails closed on its
# own: with the broker down it withholds the output and exits non-zero. The
# status is the command's own, or 1 when it succeeded and the redaction did not,
# the rule the other two paths apply. A subshell so the command's own settings do
# not touch the caller's shell: a backgrounded command has no shell state to
# persist, unlike the sourced path below.
if [ "${1:-}" = "--stream" ]; then
  ( { eval "${2:-}"; } 2>&1 | /usr/local/bin/faramir redact
    __fps=("${PIPESTATUS[@]}")
    [ "${__fps[0]}" -eq 0 ] && [ "${__fps[1]}" -ne 0 ] && exit 1
    exit "${__fps[0]}" )
  # The subshell's status, expanded into the eval before unset runs, then made
  # the last command so it is what this sourced fragment returns. return, not
  # exit: this is sourced, and the streaming form may be backgrounded into the
  # caller's own shell.
  __frc=$?
  eval "unset __frc; ( exit $__frc )"
  return
fi

# A host whose shell persists between calls and whose runner takes a long
# command async and polls it takes a third path:
#
#   source /usr/local/libexec/faramir/wrap.sh --stream-state '<command>'
#
# The same live redaction as --stream, with the eval kept in this shell, so a
# "cd" or an "export" survives the call. The redactor sits behind a process
# substitution set up with exec, which makes its pid and status this shell's to
# read: a redaction that failed must not read as a clean success. SIGPIPE is
# ignored for the duration, a builtin writing to a dead redactor would kill the
# host's persistent shell, and the caller's own disposition is put back after.
# The fd is closed inside the eval group, so a child holds the stream open only
# through its own stdout or stderr, exactly as the --stream pipe is held.
if [ "${1:-}" = "--stream-state" ]; then
  __fpt=$(trap -p PIPE)
  trap '' PIPE
  if exec {__ffd}> >(/usr/local/bin/faramir redact); then
    __fpid=$!
    { :; eval "${2:-}"
    } >&"$__ffd" 2>&1 {__ffd}>&-
    __frc=$?
    exec {__ffd}>&-
    # Waited for, so everything the redactor emitted is out before this
    # returns, and its failure surfaces: output that could not be redacted was
    # never printed, and the status says so.
    if ! wait "$__fpid" 2>/dev/null && [ "$__frc" -eq 0 ]; then
      __frc=1
    fi
  else
    echo "faramir: command not run: the redactor could not be started" >&2
    __frc=1
  fi
  trap - PIPE
  eval "${__fpt:-}"
  eval "unset __fpt __ffd __fpid __frc; ( exit $__frc )"
  return
fi

# The capture files hold unredacted output, so they go in a directory no other
# account can enter, and nowhere else. XDG_RUNTIME_DIR is that directory: a
# tmpfs the login session owns at 0700. There is deliberately no /dev/shm
# fallback, which is 1777: "private" there is something to be argued rather than
# asserted, and a directory another account can write is one where the name of a
# file that does not exist yet is a name it can create first.
#
# Required, not preferred. Without it the command does not run at all, which is
# the same answer as a redactor that will not start: XDG_RUNTIME_DIR is unset
# under sudo and in cron, so an agent running there gets a refusal it can read
# rather than output nothing checked.
# The test is that no other account holds a bit on it, not that it is exactly
# 0700: what matters is that nobody else can enter it or create a name in it.
__frd=${XDG_RUNTIME_DIR:-}
__frm=$(stat -c %a "$__frd" 2>/dev/null || echo 777)
if [ -n "$__frd" ] && [ -d "$__frd" ] && [ -O "$__frd" ] &&
  [ $((8#$__frm & 8#77)) -eq 0 ]; then
  # Two files from mktemp rather than one plus a derived "<name>.out": a name
  # nothing has created is not a file this owns, whoever else can reach it.
  __frf=$(mktemp "$__frd/faramir.XXXXXX" 2>/dev/null)
  __fro=$(mktemp "$__frd/faramir.XXXXXX" 2>/dev/null)
fi

if [ -z "${__frf:-}" ] || [ -z "${__fro:-}" ]; then
  # Nothing private to capture into, so the command does not run: it would print
  # whatever it found straight through.
  rm -f "${__frf:-}" "${__fro:-}"
  echo "faramir: command not run: no private directory for its output" \
    "(XDG_RUNTIME_DIR is unset, not yours, or readable by another account)" >&2
  __frc=1
else
  # "exit" in the command ends this shell at the eval below, before the rm at the
  # end of this branch, and the capture file holds output that has not been
  # redacted yet. An EXIT trap is what bash still runs on that path.
  #
  # This is sourced, so the trap is the caller's shell's: the one it had is saved
  # and put back once the files are gone. On the exit path ours runs and the
  # caller's does not, bash keeping one handler per signal rather than chaining.
  __frt=$(trap -p EXIT)
  trap 'rm -f "$__frf" "$__fro"' EXIT

  # ":;" keeps a comment-only command from forming an empty group.
  # >| because mktemp already made both files: under a caller's set -C a plain >
  # refuses them, and every command after it would fail.
  { :; eval "$1"
  } >|"$__frf" 2>&1
  __frc=$?

  # A second file rather than stdout, so a redaction that fails part way
  # through cannot have printed what it did not redact.
  if /usr/local/bin/faramir redact <"$__frf" >|"$__fro"; then
    cat "$__fro"
  else
    # The command ran, so what it set in this shell is intact; only the output
    # is withheld. A missing or too-old faramir lands here too. 69 and 75 are a
    # broker that did not answer and one that was busy.
    case $? in
      69 | 75) echo "faramir: output withheld: the broker did not answer, which may be temporary." \
        "The command has already run: repeat it only if running it twice is safe" >&2 ;;
      *) echo "faramir: output withheld: it could not be redacted." \
        "The command has already run: tell the operator" >&2 ;;
    esac
    # A withheld output must not read as a clean success.
    [ "$__frc" -eq 0 ] && __frc=1
  fi
  rm -f "$__frf" "$__fro"
  trap - EXIT
  eval "${__frt:-}"
fi

# Restores the status the caller reads, and clears the variables: this runs in
# the caller's shell. The status is expanded into the eval string before unset
# runs.
eval "unset __frd __frm __frt __frf __fro __frc; ( exit $__frc )"
