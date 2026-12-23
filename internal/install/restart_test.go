package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andornaut/faramir/internal/hostlayout"
	"github.com/andornaut/faramir/internal/hostunit"
)

// restartHost is an install whose binary, config, key and units were all
// written at `written`, with every unit active and started at `started`. The
// returned maps let a test move one unit.
func restartHost(t *testing.T, written, started time.Time) (*runner, map[string]string, map[string]time.Time) {
	t.Helper()
	dir := t.TempDir()
	unitDir, previousRunning := hostunit.SystemUnitDir, hostunit.Running
	hostunit.SystemUnitDir = filepath.Join(dir, "units")
	hostunit.Running = func() bool { return true }
	previousState, previousStarted := unitState, unitStarted
	t.Cleanup(func() {
		hostunit.SystemUnitDir, hostunit.Running = unitDir, previousRunning
		unitState, unitStarted = previousState, previousStarted
	})

	layout := hostlayout.Layout{
		BinDir:     filepath.Join(dir, "bin"),
		ConfigFile: filepath.Join(dir, "conf", "config.toml"),
		SSHKey:     filepath.Join(dir, "conf", "id_ed25519"),
	}
	units := slices.Concat(hostunit.Sockets, hostunit.Services)
	files := make([]string, 0, 3+len(units))
	files = append(files, filepath.Join(layout.BinDir, "faramir"), layout.ConfigFile, layout.SSHKey)
	states, starts := map[string]string{}, map[string]time.Time{}
	for _, unit := range units {
		files = append(files, hostunit.Path(unit))
		states[unit], starts[unit] = hostunit.Active, started
	}
	for _, file := range files {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, written, written); err != nil {
			t.Fatal(err)
		}
	}
	unitState = func(unit string) (string, bool) { return states[unit], states[unit] != "" }
	unitStarted = func(unit string) (time.Time, bool) { return starts[unit], !starts[unit].IsZero() }
	return &runner{layout: layout, opts: Options{DryRun: true}}, states, starts
}

func touch(t *testing.T, path string, at time.Time) {
	t.Helper()
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

// Daemons that started after everything they load was written are left alone:
// an unchanged re-run restarts nothing and reports no change.
func TestDaemonsStartedAfterTheirFilesAreNotRestarted(t *testing.T) {
	written := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	run, _, _ := restartHost(t, written, written.Add(time.Microsecond))
	if reasons := run.restartPlan(); len(reasons) != 0 {
		t.Fatalf("an up-to-date host would be restarted for %v", reasons)
	}
	if err := run.stepSystemd(); err != nil {
		t.Fatal(err)
	}
	if run.report.Changed {
		t.Errorf("the dry run reports a change: %+v", run.report.Steps)
	}
}

// What an earlier run that failed after writing leaves, and a binary replaced
// by hand: the file is newer than the daemon, and the next run restarts for it.
// The dry run predicts it.
func TestADaemonOlderThanAFileItLoadsIsRestarted(t *testing.T) {
	written := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	started := written.Add(time.Minute)
	for what, path := range map[string]func(*runner) string{
		"binaries": func(r *runner) string { return filepath.Join(r.layout.BinDir, "faramir") },
		"config":   func(r *runner) string { return r.layout.ConfigFile },
		"ssh key":  func(r *runner) string { return r.layout.SSHKey },
		"units":    func(*runner) string { return hostunit.Path(hostunit.KeeperUnit) },
	} {
		t.Run(what, func(t *testing.T) {
			run, _, _ := restartHost(t, written, started)
			touch(t, path(run), started.Add(time.Second))
			if reasons := run.restartPlan(); !slices.Equal(reasons, []string{what}) {
				t.Fatalf("reasons = %v, want [%s]", reasons, what)
			}
			if err := run.stepSystemd(); err != nil {
				t.Fatal(err)
			}
			step := run.report.Steps[len(run.report.Steps)-1]
			if !step.Changed || !strings.Contains(step.Detail, what) {
				t.Errorf("the dry run did not predict the restart: %+v", step)
			}
		})
	}
}

// A file written at the instant of the start is not known to have been loaded.
func TestAFileWrittenAtTheStartCountsAsNewer(t *testing.T) {
	written := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	run, _, _ := restartHost(t, written, written)
	if reasons := run.restartPlan(); len(reasons) == 0 {
		t.Fatal("a daemon started at the instant its files were written was called up to date")
	}
}

// A service that is not running loads what is installed when its socket starts
// it, so a newer file is no reason to start it now.
func TestAStoppedServiceIsNotRestarted(t *testing.T) {
	written := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	run, states, starts := restartHost(t, written, written.Add(time.Minute))
	for _, service := range hostunit.Services {
		states[service], starts[service] = "inactive", written.Add(-time.Minute)
	}
	touch(t, run.layout.ConfigFile, time.Now())
	if reasons := run.restartPlan(); len(reasons) != 0 {
		t.Fatalf("stopped services would be restarted for %v", reasons)
	}
}

// Not knowing when a running daemon started is not knowing it is up to date.
func TestAnUnreadableStartTimeIsNotUpToDate(t *testing.T) {
	written := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	run, _, starts := restartHost(t, written, written.Add(time.Minute))
	delete(starts, hostunit.BrokerUnit)
	reasons := run.restartPlan()
	if len(reasons) != 1 || !strings.Contains(reasons[0], hostunit.BrokerUnit) {
		t.Fatalf("reasons = %v, want the broker's unknown start time", reasons)
	}
}

// A socket that is not listening activates nothing, which no file time shows.
func TestASocketThatIsDownIsAReason(t *testing.T) {
	written := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	run, states, _ := restartHost(t, written, written.Add(time.Minute))
	states[hostunit.Sockets[0]] = "failed"
	if reasons := run.restartPlan(); len(reasons) != 1 || !strings.Contains(reasons[0], "socket") {
		t.Fatalf("reasons = %v, want the socket", reasons)
	}
}

// What this run changed that no file time records still restarts.
func TestAReasonRecordedByTheRunStillRestarts(t *testing.T) {
	written := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	run, _, _ := restartHost(t, written, written.Add(time.Minute))
	run.restartFor("secrets ownership")
	if reasons := run.restartPlan(); !slices.Equal(reasons, []string{"secrets ownership"}) {
		t.Fatalf("reasons = %v", reasons)
	}
}
