package doctor

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/andornaut/faramir/internal/agentcfg"
	"github.com/andornaut/faramir/internal/denyrules"
	"github.com/andornaut/faramir/internal/hostlayout"
	"github.com/andornaut/faramir/internal/steps"
)

// diagnoseDenyPatterns checks the shipped deny list was rendered for this
// install: a list naming a directory nothing uses refuses reads of a secrets
// directory that is not there and passes every read of the one that is.
// uncompilable is the rules the hook would skip, in the file's own order. The
// hook compiles each with the same case-insensitive prefix, so this asks the
// question the way the hook answers it rather than a near version of it.
func uncompilable(rules []string) []string {
	var out []string
	for _, rule := range rules {
		if _, err := denyrules.Compile(rule); err != nil {
			out = append(out, rule)
		}
	}
	return out
}

func diagnoseDenyPatterns(report *Report, opts Options) {
	reportDenyPatterns(report, opts, hostlayout.Installed.DenyPatternsFile())
}

// reportDenyPatterns is the check against a path already chosen, so a test can
// put a rendered file somewhere it may write.
func reportDenyPatterns(report *Report, opts Options, path string) {
	body, err := os.ReadFile(path)
	if err != nil {
		report.addf(steps.LabelDenyPatterns, StatusFailed, "%s unreadable; the hook "+
			"refuses no declared entry\n%v", path, err)
		return
	}
	// Interpolated quoted, so the comparison is against that form.
	if !strings.Contains(string(body), regexp.QuoteMeta(opts.configDir())) {
		report.addf(steps.LabelDenyPatterns, StatusFailed, "%s does not name %s; "+
			"run `sudo faramir init`", path, opts.configDir())
		return
	}
	// Every declared command, which nothing else asks about. The blocked paths
	// check compares entries against the agents' own rule files, and a command
	// entry is in none of them: the guard's file is the whole of where one is
	// enforced, so a command missing from it is an entry doing nothing at all.
	//
	// The rendered rule rather than the words, which is what the file carries.
	var missing []string
	for _, entry := range agentcfg.ConfiguredBlocked(opts.configFile()) {
		if entry.Command == "" {
			continue
		}
		if !strings.Contains(string(body), agentcfg.BlockedCommandRule(entry.Command)) {
			missing = append(missing, entry.Command)
		}
	}
	if len(missing) > 0 {
		report.addf(steps.LabelDenyPatterns, StatusFailed, "%s lacks %d declared "+
			"command(s); run `sudo faramir init`\n%s", path, len(missing),
			strings.Join(missing, "\n"))
		return
	}
	// And the rest of it, against a re-render from this install's own layout.
	// The file is generated, so what it should hold is computable, and the
	// alternative is a check that asks only whether one path appears in it: the
	// render-on-add hole survived exactly that far.
	//
	// Rule lines alone, comments and blanks dropped, so a reflowed comment is not
	// reported as drift. A rule the host is missing refuses less than this
	// install asks for and fails; one it has spare refuses more, which is untidy
	// rather than unguarded, and warns.
	want := ruleLines(renderedDenyPatterns(opts.configFile()))
	if len(want) == 0 {
		report.addf(steps.LabelDenyPatterns, StatusOK, "%s names every declared "+
			"command (full render not compared)", path)
		return
	}
	have := ruleLines(string(body))
	// Before the comparison, because a re-render compares the file to itself and
	// so agrees with a rule that no longer works. The hook skips a pattern that
	// will not compile rather than failing every command over it, which is the
	// right answer there and leaves the loss silent: what should have been three
	// rules is however many of them compiled.
	if broken := uncompilable(have); len(broken) > 0 {
		report.addf(steps.LabelDenyPatterns, StatusFailed, "%d of %d rule(s) in %s "+
			"will not compile, so each refuses nothing; find the entries with "+
			"`faramir block ls --declared`\n%s", len(broken), len(have), path, firstFew(broken))
		return
	}
	absent, spare := diffRuleLines(want, have)
	switch {
	case len(absent) > 0:
		report.addf(steps.LabelDenyPatterns, StatusFailed, "%s lacks %d of %d "+
			"rule(s); run `sudo faramir init`\n%s",
			path, len(absent), len(want), firstFew(absent))
	case len(spare) > 0:
		report.addf(steps.LabelDenyPatterns, StatusWarn, "%s has %d extra rule(s); "+
			"run `sudo faramir init`\n%s", path, len(spare), firstFew(spare))
	default:
		report.addf(steps.LabelDenyPatterns, StatusOK, "%s, %d rule(s)", path, len(want))
	}
}

// renderedDenyPatterns is what this install would write, or "" where it cannot
// be rendered. Empty rather than an error: the checks above have already said
// whether the file is there, and a re-render that fails is this command's
// problem rather than the host's.
func renderedDenyPatterns(configFile string) string {
	body, err := agentcfg.RenderDenyPatterns(agentcfg.RuleLayout(configFile))
	if err != nil {
		return ""
	}
	return string(body)
}

// ruleLines is the patterns in a rendered file: what the guard compiles, which
// is every line that is neither blank nor a comment.
func ruleLines(body string) []string {
	var out []string
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

// diffRuleLines is what one list holds that the other does not, both ways.
func diffRuleLines(want, have []string) (absent, spare []string) {
	inHave := make(map[string]bool, len(have))
	for _, rule := range have {
		inHave[rule] = true
	}
	inWant := make(map[string]bool, len(want))
	for _, rule := range want {
		inWant[rule] = true
		if !inHave[rule] {
			absent = append(absent, rule)
		}
	}
	for _, rule := range have {
		if !inWant[rule] {
			spare = append(spare, rule)
		}
	}
	return absent, spare
}

// firstFew names a few rules and says how many were left out. A rule is a
// regular expression and some are long, so a finding that printed every one
// would be a finding nobody reads.
func firstFew(rules []string) string {
	const show = 2
	if len(rules) <= show {
		return strings.Join(rules, "\n")
	}
	return fmt.Sprintf("%s\nand %d more", strings.Join(rules[:show], "\n"),
		len(rules)-show)
}
