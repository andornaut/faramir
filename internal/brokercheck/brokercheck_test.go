package brokercheck

// What the report says.

import (
	"strings"
	"testing"
)

// The refs are named in both messages, so the operator is told which value to
// lengthen rather than that something is wrong.
func TestRefusedRefsNamesEveryRefAndItsReason(t *testing.T) {
	var r CheckReport
	r.Secrets.NotRedactable = map[string]string{
		"short/pin": "shorter than 8 characters",
		"api/kid":   "shorter than 8 characters",
	}
	got := r.RefusedRefs()
	for _, want := range []string{"short/pin", "api/kid", "shorter than 8 characters"} {
		if !strings.Contains(got, want) {
			t.Errorf("RefusedRefs() = %q, missing %q", got, want)
		}
	}
	// Sorted: a map's order would make the message differ between two runs on
	// one unchanged host.
	if !strings.HasPrefix(got, "api/kid") {
		t.Errorf("RefusedRefs() = %q, want the refs in a stable order", got)
	}
}

// Serves mirrors the daemon's gate, so the probes that run a brokered command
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
			var report CheckReport
			report.Secrets.Files = tc.files
			report.Secrets.ShadowedRefs = tc.shadowed
			report.Secrets.Errors = tc.errors
			report.Secrets.UnresolvedPatterns = tc.unresolved
			report.Secrets.Count = tc.count
			report.Secrets.Links = tc.links
			report.Secrets.NotRedactable = tc.notRedactable
			if got := report.Serves(); got != tc.want {
				t.Errorf("Serves() = %v, want %v", got, tc.want)
			}
		})
	}
}

// --check exits non-zero for several states at once, so the exit code cannot
// say which. Refs the redactor refused are the one state that is not about the
// install: the store loaded, the daemons serve, and a value is too short to
// cover. Telling it apart is what lets init finish and doctor name it.
func TestOnlyNotRedactableSeparatesAValueFromAFault(t *testing.T) {
	loaded := func() CheckReport {
		var r CheckReport
		r.Secrets.Count = 3
		r.Secrets.Files = []string{"app.sops.yml"}
		r.Secrets.NotRedactable = map[string]string{"short/pin": "shorter than 8 characters"}
		return r
	}
	for _, tc := range []struct {
		name   string
		report func() CheckReport
		want   bool
	}{
		{"a short ref and nothing else", loaded, true},
		{"no short refs at all", func() CheckReport {
			r := loaded()
			r.Secrets.NotRedactable = nil
			return r
		}, false},
		{"a socket policy problem beside it", func() CheckReport {
			r := loaded()
			r.Policy = []string{"[keeper] allowed_user names the wrong account"}
			return r
		}, false},
		{"a file that did not load beside it", func() CheckReport {
			r := loaded()
			r.Secrets.Errors = []string{"app.sops.yml: bad mac"}
			return r
		}, false},
		// Neither of these makes --check exit non-zero any more: the broker serves
		// an empty value set, so an entry that named nothing and a store that
		// loaded nothing are reported and not counted. Answering false here would
		// leave the short ref beside them looking unaccounted for.
		{"an entry that named no file beside it", func() CheckReport {
			r := loaded()
			r.Secrets.UnresolvedPatterns = []string{"/etc/faramir/secrets/*.sops.yml"}
			return r
		}, true},
		{"nothing loaded at all", func() CheckReport {
			r := loaded()
			r.Secrets.Count = 0
			return r
		}, true},
		{"a setting the broker cannot use beside it", func() CheckReport {
			r := loaded()
			r.Problems = []Problem{{Setting: SettingAuditLog, Reason: "no space"}}
			return r
		}, false},
		{"a shadowed ref beside it", func() CheckReport {
			r := loaded()
			r.Secrets.ShadowedRefs = map[string]string{"api/token": "defined in a and b"}
			return r
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.report().OnlyNotRedactable(); got != tc.want {
				t.Errorf("OnlyNotRedactable() = %v, want %v", got, tc.want)
			}
		})
	}
}

// The same distinction for a link that did not load. It is not about the
// install either: the broker serves every other ref, and the file a link names
// belongs to another tool, so an install cannot produce it.
func TestOnlyDegradedLinksSeparatesALinkFromAFault(t *testing.T) {
	loaded := func() CheckReport {
		var r CheckReport
		r.Secrets.Count = 3
		r.Secrets.Files = []string{"app.sops.yml"}
		r.Secrets.DegradedLinks = map[string]string{
			"npm/token": "the file it names is not there"}
		return r
	}
	for _, tc := range []struct {
		name   string
		report func() CheckReport
		want   bool
	}{
		{"a link that did not load and nothing else", loaded, true},
		{"no degraded links at all", func() CheckReport {
			r := loaded()
			r.Secrets.DegradedLinks = nil
			return r
		}, false},
		{"a socket policy problem beside it", func() CheckReport {
			r := loaded()
			r.Policy = []string{"[keeper] allowed_user names the wrong account"}
			return r
		}, false},
		{"a managed file that did not load beside it", func() CheckReport {
			r := loaded()
			r.Secrets.Errors = []string{"app.sops.yml: bad mac"}
			return r
		}, false},
		{"a ref too short to cover beside it", func() CheckReport {
			r := loaded()
			r.Secrets.NotRedactable = map[string]string{"short/pin": "shorter than 8 characters"}
			return r
		}, false},
		// Reported and not counted; see OnlyNotRedactable's case above.
		{"an entry that named no file beside it", func() CheckReport {
			r := loaded()
			r.Secrets.UnresolvedPatterns = []string{"/etc/faramir/secrets/*.sops.yml"}
			return r
		}, true},
		{"a setting the broker cannot use beside it", func() CheckReport {
			r := loaded()
			r.Problems = []Problem{{Setting: SettingAuditLog, Reason: "no space"}}
			return r
		}, false},
		{"a shadowed ref beside it", func() CheckReport {
			r := loaded()
			r.Secrets.ShadowedRefs = map[string]string{"api/token": "defined in a and b"}
			return r
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.report().OnlyDegradedLinks(); got != tc.want {
				t.Errorf("OnlyDegradedLinks() = %v, want %v", got, tc.want)
			}
		})
	}
}
