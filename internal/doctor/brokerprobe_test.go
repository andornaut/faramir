package doctor

import (
	"errors"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/brokercheck"
)

// serves mirrors the daemon's gate, so the probes that run a brokered command
// are skipped only when it would really be refused. A ref count is the wrong
// question: values below min_length are refused at load, so a host whose secrets
// are all too short reads its files and serves while counting zero.
func TestServesAsksWhatWasReadRatherThanHowMuchLoaded(t *testing.T) {
	for _, tc := range []struct {
		name          string
		files         []string
		errors        []string
		unresolved    []string
		count         int
		links         int
		notRedactable map[string]string
		shadowed      map[string]string
		want          bool
	}{
		// The count varies across these three and the answer does not, which is
		// what says it is not being consulted. Nor is what matched: the one thing
		// that refuses is a managed file that was found and did not load.
		{name: "read one file holding values",
			files: []string{"a.sops.yml"}, count: 3, want: true},
		{name: "read one file holding nothing",
			files: []string{"a.sops.yml"}, count: 0, want: true},
		{name: "read one file, every value too short to redact",
			files: []string{"a.sops.yml"}, count: 0,
			notRedactable: map[string]string{"pin": "shorter than 8 characters"}, want: true},
		{name: "one entry named nothing, another loaded",
			files: []string{"a.sops.yml"}, count: 3,
			unresolved: []string{"/b/*.sops.yml"}, want: true},
		// An empty value set serves: it holds no value for output to carry, so the
		// probes that send a brokered command are asked rather than skipped.
		{name: "nothing matched", unresolved: []string{"/b/*.sops.yml"}, want: true},
		{name: "nothing configured", want: true},
		// A host keeping its whole value set in links reads no managed file and
		// serves. Counting files alone skipped every probe that checks redaction
		// on one, and gave the broker refusing as the reason.
		{name: "no managed file, one link",
			unresolved: []string{"/b/*.sops.yml"}, count: 1, links: 1, want: true},
		{name: "no managed file, one link, nothing configured to match",
			count: 1, links: 1, want: true},
		{name: "one link and a file that did not load",
			files: []string{"a.sops.yml"}, count: 1, links: 1,
			errors: []string{"a.sops.yml: bad mac"}, want: false},
		{name: "a file that did not load",
			files: []string{"a.sops.yml"}, count: 3,
			errors: []string{"a.sops.yml: bad mac"}, want: false},
		{name: "a ref two files define differently",
			files: []string{"a.sops.yml", "b.sops.yml"}, count: 3,
			shadowed: map[string]string{"api/token": "a and b"}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var report brokercheck.CheckReport
			report.Secrets.Files = tc.files
			report.Secrets.ShadowedRefs = tc.shadowed
			report.Secrets.Errors = tc.errors
			report.Secrets.UnresolvedPatterns = tc.unresolved
			report.Secrets.Count = tc.count
			report.Secrets.Links = tc.links
			report.Secrets.NotRedactable = tc.notRedactable
			if got := report.Serves(); got != tc.want {
				t.Errorf("serves() = %v, want %v", got, tc.want)
			}
		})
	}
}

// --check exits non-zero for several states at once, so the exit code cannot
// say which. Refs the redactor refused are the one state that is not about the
// install: the store loaded, the daemons serve, and a value is too short to
// cover. Telling it apart is what lets init finish and doctor name it.
func TestOnlyNotRedactableSeparatesAValueFromAFault(t *testing.T) {
	loaded := func() brokercheck.CheckReport {
		var r brokercheck.CheckReport
		r.Secrets.Count = 3
		r.Secrets.Files = []string{"app.sops.yml"}
		r.Secrets.NotRedactable = map[string]string{"short/pin": "shorter than 8 characters"}
		return r
	}
	for _, tc := range []struct {
		name   string
		report func() brokercheck.CheckReport
		want   bool
	}{
		{"a short ref and nothing else", loaded, true},
		{"no short refs at all", func() brokercheck.CheckReport {
			r := loaded()
			r.Secrets.NotRedactable = nil
			return r
		}, false},
		{"a socket policy problem beside it", func() brokercheck.CheckReport {
			r := loaded()
			r.Policy = []string{"[keeper] allowed_user names the wrong account"}
			return r
		}, false},
		{"a file that did not load beside it", func() brokercheck.CheckReport {
			r := loaded()
			r.Secrets.Errors = []string{"app.sops.yml: bad mac"}
			return r
		}, false},
		// Neither of these makes --check exit non-zero any more: the broker serves
		// an empty value set, so an entry that named nothing and a store that
		// loaded nothing are reported and not counted. Answering false here would
		// leave the short ref beside them looking unaccounted for.
		{"an entry that named no file beside it", func() brokercheck.CheckReport {
			r := loaded()
			r.Secrets.UnresolvedPatterns = []string{"/etc/faramir/secrets/*.sops.yml"}
			return r
		}, true},
		{"nothing loaded at all", func() brokercheck.CheckReport {
			r := loaded()
			r.Secrets.Count = 0
			return r
		}, true},
		{"a shadowed ref beside it", func() brokercheck.CheckReport {
			r := loaded()
			r.Secrets.ShadowedRefs = map[string]string{"api/token": "defined in a and b"}
			return r
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.report().OnlyNotRedactable(); got != tc.want {
				t.Errorf("onlyNotRedactable() = %v, want %v", got, tc.want)
			}
		})
	}
}

// The same distinction for a link that did not load. It is not about the
// install either: the broker serves every other ref, and the file a link names
// belongs to another tool, so an install cannot produce it.
func TestOnlyDegradedLinksSeparatesALinkFromAFault(t *testing.T) {
	loaded := func() brokercheck.CheckReport {
		var r brokercheck.CheckReport
		r.Secrets.Count = 3
		r.Secrets.Files = []string{"app.sops.yml"}
		r.Secrets.DegradedLinks = map[string]string{
			"npm/token": "the file it names is not there"}
		return r
	}
	for _, tc := range []struct {
		name   string
		report func() brokercheck.CheckReport
		want   bool
	}{
		{"a link that did not load and nothing else", loaded, true},
		{"no degraded links at all", func() brokercheck.CheckReport {
			r := loaded()
			r.Secrets.DegradedLinks = nil
			return r
		}, false},
		{"a socket policy problem beside it", func() brokercheck.CheckReport {
			r := loaded()
			r.Policy = []string{"[keeper] allowed_user names the wrong account"}
			return r
		}, false},
		{"a managed file that did not load beside it", func() brokercheck.CheckReport {
			r := loaded()
			r.Secrets.Errors = []string{"app.sops.yml: bad mac"}
			return r
		}, false},
		{"a ref too short to cover beside it", func() brokercheck.CheckReport {
			r := loaded()
			r.Secrets.NotRedactable = map[string]string{"short/pin": "shorter than 8 characters"}
			return r
		}, false},
		// Reported and not counted; see onlyNotRedactable's case above.
		{"an entry that named no file beside it", func() brokercheck.CheckReport {
			r := loaded()
			r.Secrets.UnresolvedPatterns = []string{"/etc/faramir/secrets/*.sops.yml"}
			return r
		}, true},
		{"a shadowed ref beside it", func() brokercheck.CheckReport {
			r := loaded()
			r.Secrets.ShadowedRefs = map[string]string{"api/token": "defined in a and b"}
			return r
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.report().OnlyDegradedLinks(); got != tc.want {
				t.Errorf("onlyDegradedLinks() = %v, want %v", got, tc.want)
			}
		})
	}
}

// Which non-zero --check states `init` finishes over, and which one it still
// fails on. A link that did not load is among the first: a link is one ref by
// construction, so the broker refuses that ref and serves every other one, and
// an install that stopped there would answer a fault in one credential by
// leaving the host without the config the run had already written -- with the
// repair no closer, the file belonging to a tool `init` cannot write.
//
// A managed file that was found and did not load is the one that stays fatal.
// It names none of its refs until it decrypts, so the broker knows values are
// missing and not which, and withholds every command's output while it stands.
func TestWhichCheckFailuresAnInstallFinishesOver(t *testing.T) {
	for _, tc := range []struct {
		name      string
		report    func() brokercheck.CheckReport
		carriedOn bool
	}{
		{"a link whose file has gone", func() brokercheck.CheckReport {
			var r brokercheck.CheckReport
			r.Secrets.Count = 3
			r.Secrets.DegradedLinks = map[string]string{"npm/token": "not there"}
			return r
		}, true},
		{"a value too short to redact", func() brokercheck.CheckReport {
			var r brokercheck.CheckReport
			r.Secrets.Count = 3
			r.Secrets.NotRedactable = map[string]string{"short/pin": "shorter than 8"}
			return r
		}, true},
		{"a first install with no secrets written yet", func() brokercheck.CheckReport {
			var r brokercheck.CheckReport
			r.Secrets.Patterns = []string{"/etc/faramir/secrets/*.sops.yml"}
			r.Secrets.UnresolvedPatterns = []string{"/etc/faramir/secrets/*.sops.yml"}
			return r
		}, true},
		{"one pattern of two with no file yet", func() brokercheck.CheckReport {
			var r brokercheck.CheckReport
			r.Secrets.Patterns = []string{"/a/*.sops.yml", "/b/*.sops.yml"}
			r.Secrets.UnresolvedPatterns = []string{"/b/*.sops.yml"}
			return r
		}, false},
		{"a managed file that did not load", func() brokercheck.CheckReport {
			var r brokercheck.CheckReport
			r.Secrets.Files = []string{"app.sops.yml"}
			r.Secrets.Errors = []string{"app.sops.yml: bad mac"}
			return r
		}, false},
		{"a socket policy problem", func() brokercheck.CheckReport {
			var r brokercheck.CheckReport
			r.Policy = []string{"[keeper] allowed_user names the wrong account"}
			return r
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.report()
			// The three branches stepValidate reports and returns nil for, in the
			// order it asks them.
			got := r.NoSecretsYet() || r.OnlyDegradedLinks() || r.OnlyNotRedactable()
			if got != tc.carriedOn {
				t.Errorf("carried on = %v, want %v", got, tc.carriedOn)
			}
		})
	}
}

// Two ref states at once are two named findings, not an unexplained failure:
// each block accounts for the exit on its own, so their coexistence must not
// cancel the bookkeeping and send the operator hunting for a fourth fault.
func TestTwoRefStatesDoNotReadAsAnUnexplainedCheck(t *testing.T) {
	var check brokercheck.CheckReport
	check.Secrets.Patterns = []string{"/etc/faramir/secrets/*.sops.yml"}
	check.Secrets.Files = []string{"/etc/faramir/secrets/x.sops.yml"}
	check.Secrets.NotRedactable = map[string]string{"a/short": "shorter than 8 characters"}
	check.Secrets.ShadowedRefs = map[string]string{"b/dup": "x.sops.yml and y.sops.yml"}

	var report Report
	judgeBrokerCheck(&report, "faramir-broker", check, errors.New("exit status 1"))
	for _, finding := range report.Findings {
		if strings.Contains(finding.Detail, "reason not reported above") {
			t.Errorf("both causes were named and the fallback still fired: %s", finding.Detail)
		}
	}
}

// A store that has not been written yet is a warning --check exits zero over,
// so it explains nothing: a non-zero exit beside it has some other cause, and
// swallowing it exits doctor 0 on a host broker --check fails.
func TestAStoreWarningDoesNotExplainACheckFailure(t *testing.T) {
	var check brokercheck.CheckReport
	check.Secrets.Patterns = []string{"/etc/faramir/secrets/*.sops.yml"}
	check.Secrets.UnresolvedPatterns = []string{"/etc/faramir/secrets/*.sops.yml matched nothing"}

	var report Report
	judgeBrokerCheck(&report, "faramir-broker", check,
		errors.New("exit status 1: the audit log cannot be written"))
	found := false
	for _, finding := range report.Findings {
		if strings.Contains(finding.Detail, "reason not reported above") {
			found = true
			if !strings.Contains(finding.Detail, "audit log") {
				t.Errorf("the fallback does not carry the reason: %s", finding.Detail)
			}
		}
	}
	if !found {
		t.Error("a check failure beside a store warning was swallowed, and doctor would exit 0")
	}
	if !report.Failed {
		t.Error("the swallowed failure did not fail the report")
	}
}
