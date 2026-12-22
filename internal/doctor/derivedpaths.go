package doctor

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/hostfs"
)

// diagnoseDerivedPaths compares each derived [[secret.block]] entry with what
// its symlink resolves to now. The entry was written when the symlink was
// declared, and a rule matches the path a command names, so a symlink repointed
// since then leaves the old target blocked and the new one not, with nothing in
// the config to say so.
//
// Either direction is a match: a block entry derives the target from the
// symlink, and a link derives the spelling that was typed from the file the
// link names. A path that is not there, or that cannot be read, is not judged:
// a symlink on an unmounted volume has an entry that is right and waiting.
//
// Failed rather than a warning, for the reason the blocked paths check fails:
// the file the symlink names now is readable under that name. The fix named
// depends on the direction: declaring the symlink again replaces what a block
// entry derived, where a spelling a link derived is kept by the link for as
// long as the link names the file, and is removed by naming it.
func diagnoseDerivedPaths(report *Report, cfg *config.Config) {
	const name = "derived paths"
	checked, absent, unread := 0, 0, 0
	var drifted []string
	for _, entry := range cfg.Secret.Blocked {
		if entry.DerivedFrom == "" {
			continue
		}
		_, sourceErr := os.Lstat(entry.DerivedFrom)
		_, pathErr := os.Lstat(entry.Path)
		switch {
		case sourceErr == nil && pathErr == nil:
		case notThere(sourceErr) && notThere(pathErr):
			absent++
			continue
		default:
			unread++
			continue
		}
		checked++
		drift := derivedDrift(entry)
		if drift == "" {
			continue
		}
		if slices.ContainsFunc(cfg.Secret.Links, func(link config.Link) bool {
			return link.Path == entry.DerivedFrom
		}) {
			drift += fmt.Sprintf("; run `sudo faramir block rm --path %s`",
				config.Shown(entry.Path))
		} else {
			drift += fmt.Sprintf("; run `sudo faramir block add --path %s`",
				config.Shown(entry.DerivedFrom))
		}
		drifted = append(drifted, drift)
	}
	if unread > 0 {
		report.unaskedf(name, unread, "%d derived %s unreadable, not checked; "+
			"run doctor as root", unread, entries(unread))
	}
	notJudged := ""
	if absent > 0 {
		notJudged = fmt.Sprintf("; %d not judged, the path being absent", absent)
	}
	switch {
	case len(drifted) > 0:
		report.addf(name, StatusFailed, "%d derived %s out of date\n%s",
			len(drifted), entries(len(drifted)), strings.Join(drifted, "\n"))
	case checked > 0:
		report.addf(name, StatusOK, "%d derived %s current%s", checked,
			entries(checked), notJudged)
	case absent > 0:
		report.addf(name, StatusOK, "%d derived %s not judged, the path being absent",
			absent, entries(absent))
	case unread == 0:
		report.addf(name, StatusOK, "no derived [[secret.block]] entries")
	}
}

// notThere is a path that is absent, or nil where it is there. Any other error
// is a path that could not be examined.
func notThere(err error) bool {
	return err == nil || errors.Is(err, fs.ErrNotExist)
}

// derivedDrift is what is wrong with one derived entry whose two paths are
// both there, or empty when nothing is: one of them resolves to the other.
func derivedDrift(entry config.BlockedPath) string {
	source, sourceIsLink := hostfs.SymlinkTarget(entry.DerivedFrom)
	if sourceIsLink && source == entry.Path {
		return ""
	}
	spelling, spellingIsLink := hostfs.SymlinkTarget(entry.Path)
	if spellingIsLink && spelling == entry.DerivedFrom {
		return ""
	}
	switch {
	case sourceIsLink:
		return fmt.Sprintf("%s now resolves to %s, entry names %s",
			config.Shown(entry.DerivedFrom), config.Shown(source), config.Shown(entry.Path))
	case spellingIsLink:
		return fmt.Sprintf("%s now resolves to %s, not %s",
			config.Shown(entry.Path), config.Shown(spelling), config.Shown(entry.DerivedFrom))
	}
	return fmt.Sprintf("neither %s nor %s is a symlink any more",
		config.Shown(entry.Path), config.Shown(entry.DerivedFrom))
}

// entries is the noun a count of them takes.
func entries(n int) string {
	if n == 1 {
		return "entry"
	}
	return "entries"
}
