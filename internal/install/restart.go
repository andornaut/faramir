package install

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/andornaut/faramir/internal/hostunit"
	"github.com/andornaut/faramir/internal/steps"
)

// How a unit's state and start time are read. Variables so a test can answer
// for systemd.
var (
	unitState   = hostunit.State
	unitStarted = hostunit.StartedAt
)

// behind is why the running daemons are not running what is installed, read
// off the host rather than off this run: a unit that started before a file it
// loads at start last changed. So a run that failed after writing, or a binary
// replaced by hand, is restarted onto by the next run.
//
// The inode change time is compared, not the modification time: a copy that
// keeps its old timestamp still changes it, and so does a chown or chmod. So
// nothing may chown or chmod one of these files without a difference to make,
// or an unchanged run restarts the daemons.
//
// A service that is not running is not behind: its socket starts it on what is
// installed. A socket that is not listening is. A unit whose start time cannot
// be read is behind, the answer not being known. A file changed at the instant
// of the start counts as changed after it: a restart follows the writes of its
// own run, so its start is later than every one of them.
func (r *runner) behind() []string {
	loaded := []watchedFile{
		{"binaries", filepath.Join(r.layout.BinDir, "faramir")},
		{steps.LabelConfig, r.layout.ConfigFile},
		{"ssh key", r.layout.SSHKey},
	}
	var reasons []string
	add := func(reason string) {
		if !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	for _, unit := range slices.Concat(hostunit.Sockets, hostunit.Services) {
		files := []watchedFile{{"units", hostunit.Path(unit)}}
		state, answered := unitState(unit)
		down := answered && state != hostunit.Active
		if slices.Contains(hostunit.Services, unit) {
			if down {
				continue
			}
			files = append(files, loaded...)
		} else if down {
			// Nothing activates a service whose socket is not listening.
			add("a socket that is not listening")
			continue
		}
		started, known := unitStarted(unit)
		if !known {
			add(unit + " with no readable start time")
			continue
		}
		for _, file := range files {
			info, err := os.Stat(file.path)
			switch {
			case errors.Is(err, fs.ErrNotExist):
			case errors.Is(err, fs.ErrPermission) && os.Geteuid() != 0:
				// A dry run without root: the real run can look.
			case err != nil:
				add(file.what + " that cannot be read")
			case !changedAt(info).Before(started):
				add(file.what)
			}
		}
	}
	return reasons
}

// watchedFile is a file a daemon loads at start, and the name a report gives it.
type watchedFile struct{ what, path string }

// changedAt is a file's inode change time, which a write, a rename, a chown and
// a chmod all move and nothing can set.
func changedAt(info os.FileInfo) time.Time {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return time.Unix(stat.Ctim.Unix())
	}
	return info.ModTime()
}

// restartPlan is every reason to restart the daemons: what this run changed
// that no file records, and what the host shows they are behind. Empty where
// they already run what is installed.
func (r *runner) restartPlan() []string {
	reasons := slices.Clone(r.restartReasons)
	for _, reason := range r.behind() {
		if !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	return reasons
}
