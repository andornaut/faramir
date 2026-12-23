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

// restartHost is an install whose binary, config, key and units were written
// just now, with every unit active and started an hour from now, which is after
// all of them. A change time cannot be set, so a test moves the starts instead.
// The returned maps let a test move one unit.
func restartHost(t *testing.T) (*runner, map[string]string, map[string]time.Time) {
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
		states[unit], starts[unit] = hostunit.Active, time.Now().Add(time.Hour)
	}
	for _, file := range files {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	unitState = func(unit string) (string, bool) { return states[unit], states[unit] != "" }
	unitStarted = func(unit string) (time.Time, bool) { return starts[unit], !starts[unit].IsZero() }
	return &runner{layout: layout, opts: Options{DryRun: true}}, states, starts
}

// startedNow moves every unit's start to this instant, with a pause on each
// side: a file's change time comes from a clock that ticks every few
// milliseconds, so a change made right after would otherwise read as earlier.
func startedNow(starts map[string]time.Time) {
	time.Sleep(30 * time.Millisecond)
	now := time.Now()
	for unit := range starts {
		starts[unit] = now
	}
	time.Sleep(30 * time.Millisecond)
}

// Daemons that started after everything they load last changed are left alone:
// an unchanged re-run restarts nothing and reports no change.
func TestDaemonsStartedAfterTheirFilesAreNotRestarted(t *testing.T) {
	run, _, _ := restartHost(t)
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

// What an earlier run that failed after writing leaves, and what an operator
// does by hand. Each changes the inode after the daemons started, and only the
// rewrite leaves a newer modification time. The dry run predicts the restart.
func TestADaemonOlderThanAChangeToAFileItLoadsIsRestarted(t *testing.T) {
	old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		what   string
		path   func(*runner) string
		change func(path string) error
	}{
		"a binary copied with its old timestamp": {
			"binaries", func(r *runner) string { return filepath.Join(r.layout.BinDir, "faramir") },
			func(path string) error { return os.Chtimes(path, old, old) },
		},
		"a rewritten config": {
			"config", func(r *runner) string { return r.layout.ConfigFile },
			func(path string) error { return os.WriteFile(path, []byte("y\n"), 0o600) },
		},
		"a key whose mode was repaired": {
			"ssh key", func(r *runner) string { return r.layout.SSHKey },
			func(path string) error { return os.Chmod(path, 0o640) },
		},
		"a unit renamed into place": {
			"units", func(*runner) string { return hostunit.Path(hostunit.KeeperUnit) },
			func(path string) error {
				if err := os.WriteFile(path+".new", []byte("x\n"), 0o600); err != nil {
					return err
				}
				return os.Rename(path+".new", path)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			run, _, starts := restartHost(t)
			startedNow(starts)
			if err := tc.change(tc.path(run)); err != nil {
				t.Fatal(err)
			}
			if reasons := run.restartPlan(); !slices.Equal(reasons, []string{tc.what}) {
				t.Fatalf("reasons = %v, want [%s]", reasons, tc.what)
			}
			if err := run.stepSystemd(); err != nil {
				t.Fatal(err)
			}
			step := run.report.Steps[len(run.report.Steps)-1]
			if !step.Changed || !strings.Contains(step.Detail, tc.what) {
				t.Errorf("the dry run did not predict the restart: %+v", step)
			}
		})
	}
}

// A file changed at the instant of the start is not known to have been loaded.
func TestAFileChangedAtTheStartCountsAsNewer(t *testing.T) {
	run, _, starts := restartHost(t)
	info, err := os.Stat(run.layout.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	starts[hostunit.BrokerUnit] = changedAt(info)
	if reasons := run.restartPlan(); len(reasons) == 0 {
		t.Fatal("a daemon started at the instant its config changed was called up to date")
	}
}

// A service that is not running loads what is installed when its socket starts
// it, so a newer file is no reason to start it now.
func TestAStoppedServiceIsNotRestarted(t *testing.T) {
	run, states, starts := restartHost(t)
	for _, service := range hostunit.Services {
		states[service], starts[service] = "inactive", time.Now().Add(-time.Hour)
	}
	if reasons := run.restartPlan(); len(reasons) != 0 {
		t.Fatalf("stopped services would be restarted for %v", reasons)
	}
}

// Not knowing when a running daemon started is not knowing it is up to date.
func TestAnUnreadableStartTimeIsNotUpToDate(t *testing.T) {
	run, _, starts := restartHost(t)
	delete(starts, hostunit.BrokerUnit)
	reasons := run.restartPlan()
	if len(reasons) != 1 || !strings.Contains(reasons[0], hostunit.BrokerUnit) {
		t.Fatalf("reasons = %v, want the broker's unknown start time", reasons)
	}
}

// A socket that is not listening activates nothing, which no file time shows.
func TestASocketThatIsDownIsAReason(t *testing.T) {
	run, states, _ := restartHost(t)
	states[hostunit.Sockets[0]] = "failed"
	if reasons := run.restartPlan(); len(reasons) != 1 || !strings.Contains(reasons[0], "socket") {
		t.Fatalf("reasons = %v, want the socket", reasons)
	}
}

// What this run changed that no file time records still restarts.
func TestAReasonRecordedByTheRunStillRestarts(t *testing.T) {
	run, _, _ := restartHost(t)
	run.restartFor("secrets ownership")
	if reasons := run.restartPlan(); !slices.Equal(reasons, []string{"secrets ownership"}) {
		t.Fatalf("reasons = %v", reasons)
	}
}

// A dry run changes no file, so the restart a minted key causes is predicted
// from the reason the step records, and nothing is written.
func TestADryRunPredictsTheRestartAMintedKeyCauses(t *testing.T) {
	run, _, _ := restartHost(t)
	if err := os.Remove(run.layout.SSHKey); err != nil {
		t.Fatal(err)
	}
	if err := run.stepSSHKey(); err != nil {
		t.Fatal(err)
	}
	if err := run.stepSystemd(); err != nil {
		t.Fatal(err)
	}
	step := run.report.Steps[len(run.report.Steps)-1]
	if !step.Changed || !strings.Contains(step.Detail, "ssh key") {
		t.Errorf("the dry run did not predict the restart: %+v", step)
	}
	for _, half := range []string{run.layout.SSHKey, run.layout.SSHKey + ".pub"} {
		if _, err := os.Lstat(half); !os.IsNotExist(err) {
			t.Errorf("the dry run left %s: %v", half, err)
		}
	}
}
