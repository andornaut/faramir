package main

// `faramir doctor`: what it asks of a host, and how the answers are laid out
// for a reader. It acts on files rather than through the broker, but it asks a
// running one where the install is; see brokerclient.AskStatus.

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/andornaut/faramir/internal/brokerclient"
	"github.com/andornaut/faramir/internal/doctor"
	"github.com/andornaut/faramir/internal/termsafe"
	"github.com/andornaut/faramir/internal/termui"
)

type doctorFlags struct {
	asJSON bool
	when   string
}

func newDoctorCmd() *cobra.Command {
	var f doctorFlags
	c := &cobra.Command{
		Use:     "doctor [flags]",
		Short:   "Check the installation and report problems",
		GroupID: groupOperator,
		Args:    noArgs,
		RunE:    func(c *cobra.Command, args []string) error { return codeErr(runDoctor(f)) },
	}
	fl := c.Flags()
	// No account or group flags, --agent-user included: doctor reports on an
	// install, and the accounts and groups that install uses are among the
	// things it reads from the units, the config and the secrets directory
	// rather than ones it is told.
	fl.BoolVar(&f.asJSON, "json", false, "print the findings as JSON")
	addColorFlag(c, &f.when)
	return c
}

func runDoctor(f doctorFlags) int {

	paint, bad := termui.PaletteFor("doctor", f.when)
	if bad != 0 {
		return bad
	}
	// Before the round trip below, which changes what it would report: opening
	// the broker socket activates the service, and that starts the keeper and
	// executor sockets it Requires=.
	sockets := doctor.SampleSockets()
	// One round trip: the same answer decides which install this is and whether
	// the daemons are running the code that was installed.
	//
	// Always asked, including when $FARAMIR_CONFIG already says which install.
	// The variable answers "which install" and nothing else: skipping the round
	// trip on it would make every check that needs the broker's version report
	// that the broker did not answer, when it was never asked. That opening the
	// socket activates the service is a real cost -- a stopped daemon is started
	// by the diagnosis -- but a report that is quietly wrong about what it asked
	// is worse than one that names a broker the asking started.
	broker := brokerclient.AskStatus(socketDefault())
	configFile, err := findConfigFile(broker)
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir doctor: %v\n", err)
		return 1
	}
	report := doctor.Diagnose(doctor.Options{
		ConfigFile:    configFile,
		BrokerVersion: broker.Version,
		BrokerBuild:   broker.Build,
		SocketStates:  sockets,
		AgentUser:     operatorFromConfig(configFile),
	})
	if f.asJSON {
		if code := printJSON("doctor", report); code != 0 {
			return code
		}
	} else {
		printDiagnosis(os.Stdout, paint, report)
	}
	if report.Failed {
		return 1
	}
	return 0
}

// printDiagnosis lays the findings out as status, check, detail. The check is
// named once per run of findings that share it, and the detail wraps under
// itself rather than being cut at the terminal edge.
//
// A detail's first line is the problem and its fix, printed beside the status.
// Each further line is detail under it, indented two columns past the first.
// A pass prints its first line only, so a healthy host reads as one line per
// check; --json carries the whole detail either way.
func printDiagnosis(w io.Writer, paint termui.Palette, report doctor.Report) {
	statusWidth := columns(statusColumn(doctor.StatusFailed)) // the longest
	name := 0
	for _, finding := range report.Findings {
		name = max(name, len(finding.Name))
	}
	indent := statusWidth + 2 + name + 2
	counts := map[doctor.Status]int{}
	previous := ""
	for _, finding := range report.Findings {
		counts[finding.Status]++
		label := finding.Name
		if label == previous {
			label = ""
		}
		previous = finding.Name
		// A finding with no detail is still a line.
		//
		// Escaped before it is wrapped: a detail carries a path from the config and
		// an error string from the host, and a filename may hold anything the
		// filesystem accepts. A terminal obeys what it is sent, so a carriage
		// return in one would overwrite the status it was printed beside, on the
		// one command an operator runs to find out whether the install is sound.
		// Escaping first also keeps the wrap honest, the escaped form being what
		// takes up the width.
		paragraphs := strings.Split(finding.Detail, "\n")
		if finding.Status == doctor.StatusOK {
			paragraphs = paragraphs[:1]
		}
		first, rest := "", []string(nil)
		if lines := termui.Wrap(termsafe.Line(paragraphs[0]), termui.Width()-indent); len(lines) > 0 {
			first, rest = lines[0], lines[1:]
		}
		_, _ = fmt.Fprintf(w, "%s  %-*s  %s\n", paintStatus(paint, finding.Status), name, label, first)
		for _, line := range rest {
			_, _ = fmt.Fprintf(w, "%*s%s\n", indent, "", line)
		}
		for _, paragraph := range paragraphs[1:] {
			paragraph = strings.TrimSpace(paragraph)
			if paragraph == "" {
				continue
			}
			for _, line := range termui.Wrap(termsafe.Line(paragraph), termui.Width()-indent-2) {
				_, _ = fmt.Fprintf(w, "%*s%s\n", indent+2, "", line)
			}
		}
	}
	if len(report.Findings) == 0 {
		return
	}
	var totals []string
	for _, status := range []doctor.Status{doctor.StatusOK, doctor.StatusNA,
		doctor.StatusWarn, doctor.StatusFailed} {
		if counts[status] > 0 {
			totals = append(totals, fmt.Sprintf("%d %s", counts[status], status))
		}
	}
	_, _ = fmt.Fprintf(w, "\n%s\n", paint.Bold(strings.Join(totals, ", ")))
	printNotAsked(w, paint, report.NotAsked)
}

// printNotAsked says how much of the examination did not happen, outside the
// findings and the totals: a skipped check is one warn line whatever it stood
// for, so the totals alone read the same on a host barely examined.
func printNotAsked(w io.Writer, paint termui.Palette, count int) {
	if count == 0 {
		return
	}
	note := fmt.Sprintf("%d more check(s) not made", count)
	if os.Geteuid() != 0 {
		// "Most", not "each": want of systemd, of sops on the PATH, or of a broker
		// holding values is counted here too, and root changes none of those.
		note += "; most need root"
	}
	_, _ = fmt.Fprintln(w)
	for _, line := range termui.Wrap(note, termui.Width()) {
		_, _ = fmt.Fprintf(w, "%s\n", paint.Warn(line))
	}
}

// statusColumn is the glyph and the word: the glyph makes the column scannable,
// the word survives a pipe into a log or a grep for "failed". The glyph is
// dropped where the locale is not UTF-8.
func statusColumn(status doctor.Status) string {
	mark := map[doctor.Status]string{
		doctor.StatusOK:     "✓", // check mark
		doctor.StatusNA:     "·", // middle dot: neither asserted nor withheld
		doctor.StatusWarn:   "!",
		doctor.StatusFailed: "✗", // ballot X
	}[status]
	if mark == "" || !termui.UnicodeLocale() {
		return fmt.Sprintf("%-6s", status)
	}
	return fmt.Sprintf("%s %-6s", mark, status)
}

// columns is a string's width on screen. Every glyph above is one column wide,
// so runes are the answer and len would count a check mark as three.
func columns(text string) int { return utf8.RuneCountInString(text) }

func paintStatus(paint termui.Palette, status doctor.Status) string {
	text := statusColumn(status)
	switch status {
	case doctor.StatusOK:
		return paint.OK(text)
	// Dim rather than a colour of its own: nothing was claimed, so the line is
	// there to be read past.
	case doctor.StatusNA:
		return paint.Dim(text)
	case doctor.StatusWarn:
		return paint.Warn(text)
	case doctor.StatusFailed:
		return paint.Bad(text)
	default:
		// A status this build does not know is the one worth looking at.
		return paint.Bad(text)
	}
}
