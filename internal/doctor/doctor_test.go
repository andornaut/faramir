package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/hostunit"
	"github.com/andornaut/faramir/internal/version"
)

// onlyFinding is the one finding under a check name. Selected by name rather
// than taken as the whole report, so a test about one check keeps passing when
// a neighbouring check is added beside it.
func onlyFinding(t *testing.T, report Report, name string) Finding {
	t.Helper()
	var found []Finding
	for _, finding := range report.Findings {
		if finding.Name == name {
			found = append(found, finding)
		}
	}
	if len(found) != 1 {
		t.Fatalf("findings named %q = %+v, want exactly one; the whole report is %+v",
			name, found, report.Findings)
	}
	return found[0]
}

// diagnoseUnits reports the states the caller sampled before it opened the
// broker socket. Reading them itself would read them after that round trip,
// which starts the sockets the broker Requires=: the fault repairs itself
// between doctor arriving and doctor looking.
func TestUnitsReportTheStateSampledBeforeTheBrokerWasAsked(t *testing.T) {
	original := hostunit.Running
	hostunit.Running = func() bool { return true }
	defer func() { hostunit.Running = original }()

	var report Report
	diagnoseUnits(&report, Options{SocketStates: map[string]string{
		"faramir-keeper.socket": "inactive",
		"faramir-exec.socket":   "active",
		"faramir-broker.socket": "active",
	}})
	var failed, ok int
	for _, finding := range report.Findings {
		switch finding.Status {
		case StatusFailed:
			failed++
			if !strings.Contains(finding.Detail, "faramir-keeper.socket is inactive") {
				t.Errorf("the failure does not name the socket and its state: %q", finding.Detail)
			}
		case StatusOK:
			ok++
		case StatusNA, StatusWarn:
			// Neither is what this fixture produces; counted nowhere on purpose.
		}
	}
	if failed != 1 || ok != 2 {
		t.Errorf("got %d failed and %d ok, want 1 and 2", failed, ok)
	}
}

// An upgrade that installed the binary without restarting the daemons leaves
// every other finding describing the build that is not running.
func TestVersionSkewIsAFindingOfItsOwn(t *testing.T) {
	for _, tc := range []struct {
		name    string
		running string
		want    Status
	}{
		{name: "the broker runs what is installed", running: version.Version, want: StatusOK},
		{name: "the daemons were never restarted", running: "0.0.1", want: StatusFailed},
		{name: "no broker answered", running: "", want: StatusWarn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var report Report
			diagnoseVersion(&report, Options{BrokerVersion: tc.running})
			if len(report.Findings) != 1 {
				t.Fatalf("got %d findings, want 1", len(report.Findings))
			}
			if got := report.Findings[0].Status; got != tc.want {
				t.Errorf("status = %q, want %q (detail: %s)",
					got, tc.want, report.Findings[0].Detail)
			}
			// Only a fail is an exit code, so a broker that did not answer must not
			// become one: doctor is run against a stopped install on purpose.
			if wantFailed := tc.want == StatusFailed; report.Failed != wantFailed {
				t.Errorf("report.Failed = %v, want %v", report.Failed, wantFailed)
			}
		})
	}
}

// Every unstamped binary reports "dev", so the version comparison passes
// between two different local builds and the check reports OK on the skew it
// exists to catch. The build is what carries the difference.
func TestTheVersionCheckSeesTwoBuildsOfOneVersion(t *testing.T) {
	// Set rather than read: a test binary records no VCS stamps, so the ambient
	// Build is empty here and every case below would be the one that cannot
	// compare. A var because the linker stamps it, which is what makes this
	// possible.
	original := version.Build
	version.Build = "aaaaaaaaaaaa"
	t.Cleanup(func() { version.Build = original })

	for _, tc := range []struct {
		name  string
		build string
		want  Status
	}{
		{"the broker runs the build that is installed", "aaaaaaaaaaaa", StatusOK},
		{"the daemons are on the build they were started from", "0123456789ab", StatusFailed},
		// A release names no build, and neither does a broker older than the
		// field. Neither is evidence of skew, so neither invents one.
		{"a broker naming no build", "", StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var report Report
			diagnoseVersion(&report, Options{
				BrokerVersion: version.Version, BrokerBuild: tc.build,
			})
			if len(report.Findings) != 1 {
				t.Fatalf("got %d findings, want 1", len(report.Findings))
			}
			if got := report.Findings[0].Status; got != tc.want {
				t.Errorf("status = %q, want %q (detail: %s)",
					got, tc.want, report.Findings[0].Detail)
			}
		})
	}
}

// An account that is not on the host makes every check that asks what the agent
// can reach answer about a uid nothing has: "the keeper socket is closed to
// nosuchuser" is true and says nothing. The report then reads as an examination
// of the host rather than of a name.
func TestDoctorRefusesAnAccountThatIsNotThere(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	report := Diagnose(Options{ConfigFile: filepath.Join(dir, "config.toml"), AgentUser: "nosuchuser-uxqz"})
	if !report.Failed {
		t.Fatal("an account that is not there did not fail the report")
	}
	if len(report.Findings) != 2 {
		t.Errorf("the report carries %d finding(s), want the refusal and the "+
			"abandoned-examination line: %v", len(report.Findings), report.Findings)
	}
	// The rest of the examination is accounted for, so one failed finding does
	// not read like a host where everything else passed.
	if report.NotAsked == 0 {
		t.Error("the abandoned checks were not counted as unasked")
	}
	for _, want := range []string{"nosuchuser-uxqz", "--agent-user"} {
		if !strings.Contains(report.Findings[0].Detail, want) {
			t.Errorf("the refusal does not say %q: %s", want, report.Findings[0].Detail)
		}
	}
	// Naming none is not the same thing: those checks are skipped and the rest
	// of the examination is made.
	if quiet := Diagnose(Options{ConfigFile: filepath.Join(dir, "config.toml")}); len(quiet.Findings) < 2 {
		t.Errorf("naming no account stopped the examination: %v", quiet.Findings)
	}
}

// The broker's memory is the size of the value set rather than a property of
// the code: the automaton costs about 21 bytes per byte a secret registers, so
// it grows as the store does and is met by an operator who added secrets. The report has
// to say so before the bound is met, since past it the broker is killed and
// nothing is redacted while it is down.
func TestBrokerMemoryIsReportedAgainstItsBound(t *testing.T) {
	const gb = int64(1) << 30
	for _, tc := range []struct {
		name      string
		used      int64
		haveUsed  bool
		limit     int64
		haveLimit bool
		want      Status
		says      string
	}{
		{name: "no bound at all", haveUsed: true, used: gb,
			want: StatusWarn, says: "no MemoryMax"},
		{name: "room to spare", used: gb, haveUsed: true, limit: 8 * gb, haveLimit: true,
			want: StatusOK, says: " of "},
		{name: "close to the bound", used: 7 * gb, haveUsed: true, limit: 8 * gb, haveLimit: true,
			want: StatusWarn, says: "remove secrets from the store"},
		{name: "at the bound", used: 8 * gb, haveUsed: true, limit: 8 * gb, haveLimit: true,
			want: StatusWarn, says: "of its 8.0 GB limit"},
		// A bound with no reading beside it is still worth stating.
		{name: "bounded, usage unknown", limit: 8 * gb, haveLimit: true,
			want: StatusOK, says: "limit 8.0 GB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var report Report
			reportBrokerMemory(&report, tc.used, tc.haveUsed, tc.limit, tc.haveLimit)
			if len(report.Findings) != 1 {
				t.Fatalf("got %d findings, want 1", len(report.Findings))
			}
			got := report.Findings[0]
			if got.Status != tc.want {
				t.Errorf("status = %q, want %q: %s", got.Status, tc.want, got.Detail)
			}
			if !strings.Contains(got.Detail, tc.says) {
				t.Errorf("detail does not say %q: %s", tc.says, got.Detail)
			}
		})
	}
}

// An executor with no cgroup total is the condition the percent bound exists
// for: fan-out that no per-process limit sees. It must not read as ok.
func TestAnUnboundedExecutorCgroupIsNotOK(t *testing.T) {
	var report Report
	reportMemoryBounds(&report, 4<<30, true, 0, false)
	finding := only(t, report)
	if finding.Status != StatusWarn {
		t.Errorf("status = %q, want %q: %s", finding.Status, StatusWarn, finding.Detail)
	}
	if !strings.Contains(finding.Detail, "no MemoryMax") {
		t.Errorf("the detail does not say what is missing: %s", finding.Detail)
	}
}

// The list is the examination: every entry runs something, no two are called
// the same, and the ones that need root come last. That last part is what makes
// a run without root read as one block of warnings at the end rather than as
// gaps between the answers above, and it was a comment before it was a field.
func TestTheChecksAreOrderedWithTheRootOnesLast(t *testing.T) {
	if len(checks) == 0 {
		t.Fatal("the examination has no checks")
	}
	seen := map[string]bool{}
	rooted := false
	for i, c := range checks {
		if c.name == "" {
			t.Errorf("check %d has no name", i)
		}
		if c.run == nil {
			t.Errorf("check %q runs nothing", c.name)
		}
		if seen[c.name] {
			t.Errorf("two checks are called %q", c.name)
		}
		seen[c.name] = true
		if c.needsRoot {
			rooted = true
			continue
		}
		if rooted {
			t.Errorf("%q needs no root and comes after one that does, so a run "+
				"without root reports it as a gap between warnings", c.name)
		}
	}
}

// An abandoned examination says how much of itself it did not run, and the
// number is the list's own length. A count kept beside the list is a second
// place to change, and nothing fails when it is not changed.
func TestAnAbandonedExaminationCountsEveryCheck(t *testing.T) {
	var report Report
	abandoned(&report, "the test said so")
	if report.NotAsked != len(checks) {
		t.Errorf("NotAsked = %d, want %d, the number of checks", report.NotAsked, len(checks))
	}
}
