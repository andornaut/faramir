// Package guard is a PreToolUse hook, run as `faramir guard`: it denies Bash
// commands that would put a secret in the context, and rewrites the rest to run
// under the redactor. Reads the hook payload on stdin, writes a decision on
// stdout. It is not the security boundary; see docs/design.md.
package guard

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/andornaut/faramir/internal/denyrules"
	"github.com/andornaut/faramir/internal/version"
)

// Keep the evidence for a refusal with the decision. Reporting it should
// neither reload the patterns nor parse the shell input a second time.
type commandMatch struct {
	pattern string
	segment string
	text    string
}

type segmentSpellings struct {
	original string
	cleaned  string
}

// File checks only need the pattern that refused a synthetic read or write.
func decide(command string) (string, bool) {
	match, denied := matchCommand(command)
	return match.pattern, denied
}

func matchCommand(command string) (commandMatch, bool) {
	// A backslash before a newline joins two lines, so the word after it is
	// not at the start of a command.
	joined := strings.ReplaceAll(command, "\\\n", "")
	stripped := stripFaramirCalls(joined)
	parts := denyrules.Segments(stripped)
	segments := make([]segmentSpellings, len(parts))
	for i, part := range parts {
		segments[i] = segmentSpellings{original: part, cleaned: denyrules.NormalizePaths(part)}
	}

	// First matching rule wins across all segments. Parse shell grammar
	// only if a rule about a command that runs is reached.
	var commands *denyrules.Commands
	for _, p := range loadPatterns() {
		var match commandMatch
		if declared, operator := commandRule(p.source), operatorRule(p.source); declared || operator {
			if commands == nil {
				// The whole line, faramir's own calls included, as the broker
				// reads an argv: a rule matched from the start of a command
				// does not read a call's arguments, and a call under su is
				// refused for being faramir.
				commands = denyrules.ShellCommands(joined)
				if commands.Exceeded() {
					return commandMatch{pattern: unchecked}, true
				}
			}
			// An operator command is refused only where it would run. A declared
			// command is also refused in a heredoc no shell is known to read.
			if operator {
				match.segment, match.text = commands.MatchRun(p.re)
			} else {
				match.segment, match.text = commands.Match(p.re)
			}
		} else {
			match = p.matchSegments(segments)
		}
		if match.segment == "" {
			continue
		}
		match.pattern = p.source
		if len(segments) < 2 {
			match.segment = ""
		}
		return match, true
	}
	return commandMatch{}, false
}

// withoutCommand is a tool's input less the field its command arrives under.
func withoutCommand(h *host, input map[string]any) map[string]any {
	if _, carried := input[h.commandField()].(string); !carried {
		return input
	}
	rest := maps.Clone(input)
	delete(rest, h.commandField())
	return rest
}

// unchecked stands in for the pattern where the command was too long or too
// deeply nested to read to its end. A slow answer is no answer: a hook that
// outlasts its host's timeout may be taken as allowing the call.
const unchecked = "unchecked"

func commandRule(pattern string) bool {
	return strings.HasPrefix(pattern, denyrules.KindMarker(denyrules.KindCommand))
}

func operatorRule(pattern string) bool {
	return strings.HasPrefix(pattern, denyrules.KindMarker(denyrules.KindOperator))
}

// Report the first refused segment, even when only its normalized path
// matched. Quote matched text only from a spelling the caller supplied.
func (p compiled) matchSegments(segments []segmentSpellings) commandMatch {
	var match commandMatch
	for _, segment := range segments {
		if text, ok := p.find(segment.original); ok {
			if match.segment == "" {
				match.segment = segment.original
			}
			if text != "" {
				match.text = text
				return match
			}
		} else if match.segment == "" && segment.cleaned != segment.original {
			if _, ok := p.find(segment.cleaned); ok {
				match.segment = segment.original
			}
		}
	}
	return match
}

// The guard's own wrapper invocation must not cause a refusal.
func (p compiled) find(line string) (string, bool) {
	loc := p.re.FindStringIndex(line)
	if loc == nil {
		return "", false
	}
	if unwrapped := withoutWrapper(line); unwrapped != line && !p.re.MatchString(unwrapped) {
		return "", false
	}
	return line[loc[0]:loc[1]], true
}

// Run is the `faramir guard` subcommand.
func Run(args []string) int {
	// Parsed before stdin is read, so running this by hand does not hang on a
	// payload.
	fs := flag.NewFlagSet("guard", flag.ContinueOnError)
	hostName := fs.String("host", "", "the agent whose hook dialect to speak")
	// The account-wide half. It refuses a file tool naming key material and
	// leaves a command alone: routing one would work in any tree, so what holds
	// it to enrolled ones is the operator having said which those are.
	// Claude Code is the one host where a rewrite has to be approved: it refuses
	// a sourced command outright ("'source' evaluates arguments as shell code"),
	// and an allow rule naming the wrapper does not change that. So the
	// allow that makes routing work is also an allow for every command the list
	// does not name, which is a trade an operator makes per tree rather than for
	// a whole account.
	//
	// Registered account-wide it answers only about what the list refuses, and
	// says nothing about anything else. A silent answer leaves the host's own
	// permission flow exactly as it was.
	denyOnly := fs.Bool("deny-only", false,
		"refuse what the deny list names and approve nothing, for an account-wide registration")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Println("faramir " + version.Version)
		return 0
	}
	// Also before stdin: an unknown host is a misregistration, and every command
	// would otherwise be answered in a dialect the agent ignores.
	activeHost, err := lookupHost(*hostName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir guard: %v\n", err)
		return 2
	}

	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		// The same answer an unreadable payload gets below: stdin that cannot be
		// read at all is no less an unguardable payload than one that arrived and
		// would not parse.
		return emit(activeHost.deny(unreadablePayload))
	}
	decode := activeHost.decode
	if decode == nil {
		decode = decodeToolInput
	}
	p, err := decode(data)
	if err != nil {
		// Fails closed, the way faramir's own plugin does on the same input. A
		// payload this cannot read is the host's shape having changed, and on the
		// hook that guards every Bash call the alternative is returning quietly
		// and leaving every command in every enrolled tree unredacted. Refusing
		// says so in the transcript, where somebody reads it.
		return emit(activeHost.deny(unreadablePayload))
	}
	return decideCall(activeHost, p, *denyOnly)
}

// decideCall answers a call this host's decoder could read: the refusals that
// are about its files first, then what is left for a command.
func decideCall(activeHost *host, p *payload, denyOnly bool) int {
	// The directory a relative path in this call is relative to: the host's own
	// word for it where the payload carries one, and otherwise this process's,
	// which is the agent's only where the host started the guard from there. An
	// error leaves it empty, which asks the path as written.
	//
	// Load-bearing for the patch branch below rather than a convenience. Codex
	// emits a header path either absolute or relative, observed both ways at one
	// version (see TestTheCodexContractMatchesACapturedPayload), and a relative
	// one asked as written matches no rule spelled absolutely. So a patch naming
	// `../.config/faramir/<file>` from a tree beside the config is what this
	// resolution catches and nothing else would.
	cwd := p.Cwd
	if cwd == "" && activeHost.runsInAgentCwd {
		cwd, _ = os.Getwd()
	}
	if activeHost.inspectInput != nil {
		if reason := activeHost.inspectInput(p, cwd); reason != "" {
			return emit(activeHost.deny(reason))
		}
	}
	// Before the tool gate and before the command is read: a patch envelope is
	// not a command, so scanning it as one would refuse a patch for the text
	// inside it and routing one through the wrapper would produce a patch that no
	// longer applies. What it is asked instead is the files its headers name.
	if activeHost.patchTool != "" && p.ToolName == activeHost.patchTool {
		// An envelope that is not where this expects it is refused like one that
		// names no file. This is the one tool the agent writes files with, and the
		// only thing refusing it a path is this branch. The sibling branches fail
		// closed on a payload they cannot read; so does this one.
		if reason := patchDenial(cwd, p.ToolInput.Command); reason != "" {
			return emit(activeHost.deny(reason))
		}
		return 0
	}
	// No early answer here: the field is not proof of which tool this is, so the
	// call's other arguments, a command among them, are still examined below.
	if envelope, ok := p.RawInput[activeHost.patchField].(string); ok && activeHost.patchField != "" {
		if reason := patchDenial(cwd, envelope); reason != "" {
			return emit(activeHost.deny(reason))
		}
	}
	// Before the tool gate: a file tool is one this host runs no commands
	// through, so gating on the name first would leave every read unexamined on
	// the host that has nothing else to refuse one.
	command := commandOf(p)
	// A shell tool's command is left to the command rules below, and its other
	// fields with it. Any other tool is asked about even beside a command
	// field: an editor tool carries a verb there and the file under another key.
	if activeHost.refusesPaths && (command == "" || !slices.Contains(activeHost.shellTools, p.ToolName)) {
		if path, pattern, denied := refusedPath(cwd, withoutCommand(activeHost, p.RawInput)); denied {
			// The kind's own message, not the pattern: the list is asked about a
			// read of this path, so what answered is a reader-verb alternation that
			// describes how the question was put rather than why the file is
			// refused. What the kind carries is the list the entry is in and the
			// removal that lifts it, which is the same answer a shell gets.
			return emit(activeHost.deny(fileAdviceFor(pattern, path)))
		}
	}
	return decideCommand(activeHost, p, cwd, command, denyOnly)
}

// decideCommand refuses a command the deny list names and rewrites any other
// to run under the redactor.
func decideCommand(activeHost *host, p *payload, cwd, command string, denyOnly bool) int {
	if !activeHost.handles(p.ToolName) {
		return 0
	}
	if command == "" {
		// A plugin host is asked about every tool call, so a call with no command
		// is the ordinary case: a read, an edit, anything that runs nothing. Its
		// own SHELL_TOOLS check is what fails closed there, before this is called.
		if activeHost.anyShellTool {
			return 0
		}
		// A tool the host names but does not run commands through: Claude Code's
		// BashOutput, which reads a running command's buffer. It starts nothing,
		// and what filled that buffer went through the redactor when it was
		// started, so carrying no command is what it always looks like.
		if !activeHost.wraps(p.ToolName) {
			return 0
		}
		// A hook host answers only for the tools it runs commands through, so
		// reaching here means the one it wraps arrived carrying no command. Same
		// reasoning as the unreadable payload in Run: the shape changed, and
		// returning quietly leaves the tree unredacted.
		return emit(activeHost.deny(noCommandString))
	}

	if match, denied := matchCommand(command); denied {
		return emit(activeHost.deny(match.denial()))
	}

	// The same question decideCall's patch branch asks, of a command that runs the
	// patch tool itself: the documented way to invoke it from a shell is with the
	// envelope in a heredoc, and the list above reads a heredoc body as commands,
	// quoted delimiter or not, so it has already seen each header line as written
	// and refused one that names a declared path. What it does not reach is a
	// header path in another spelling, relative to cwd or under "~", which is
	// resolved and asked about again here.
	if path, pattern, denied := refusedPatchCommand(activeHost, cwd, command); denied {
		return emit(activeHost.deny(fileAdviceFor(pattern, path)))
	}

	// Everything the list names has been refused by here, which is the whole of
	// what an account-wide registration does: approving the rest is what it
	// exists not to do, and a silent answer leaves the host's own permission
	// flow as it was.
	if denyOnly {
		return 0
	}

	// A deny list only covers what someone thought to name, so everything else is
	// rewritten to run under the redactor rather than refused. Exit status and
	// both streams are preserved; known values come back as tokens.
	wrapped, ok := wrap(activeHost, command, p)
	if !ok {
		return 0
	}
	// Every field back with only the command changed, or the command alone where
	// the host merges what it is handed into the call's own arguments.
	updated := map[string]any{}
	if !activeHost.mergesInput {
		maps.Copy(updated, p.RawInput)
	}
	updated[activeHost.commandField()] = wrapped

	// The rewrite approves as well as rewrites, because a sourced command cannot
	// be allow-listed: Claude Code refuses one whatever rules exist, saying
	// "'source' evaluates arguments as shell code". Returning "ask" instead would
	// reach a prompt, but on every command, the wrapper having taken the inner
	// command out of reach of a rule keyed on the program name and out of the
	// built-in read-only set, and "don't ask again" saves a rule that can never
	// match. For Bash, the deny list above replaces the permission prompt.
	return emit(activeHost.rewrite(updated))
}

// The two refusals that are about this hook rather than about the command. Both
// name what to do, because both reach the model rather than the operator: an
// agent that is told to stop and why can say so, where one that meets a silent
// refusal retries.
const (
	unreadablePayload = "Blocked: faramir's guard could not parse this tool call. The command did not run." +
		"\n  Ask the operator to check the hook's input format."
	noCommandString = "Blocked: this shell tool call carries no command." +
		"\n  Ask the operator to check the hook's input format."
	unreadablePatch = "Blocked: faramir's guard could not parse this patch or check its target files." +
		"\n  Ask the operator to check the patch tool's input format."
)

// emit writes the answer. An answer that could not be written exits 2, the
// hooks' blocking status, like the other failures above: exiting 0 with nothing
// on stdout reads as "allow, unchanged", which would pass a denied or unwrapped
// command through.
func emit(document map[string]any) int {
	out, err := json.Marshal(document)
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir guard: %v\n", err)
		return 2
	}
	if _, err := os.Stdout.Write(append(out, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "faramir guard: %v\n", err)
		return 2
	}
	return 0
}
