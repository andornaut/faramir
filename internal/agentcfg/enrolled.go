package agentcfg

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"

	"github.com/andornaut/faramir/internal/hostfs"
	"github.com/andornaut/faramir/internal/hostlayout"
)

// The trees that have been enrolled, and for which agents. Nothing else can
// answer that: a tree carries an agent's settings without naming the account
// they were written for, and a home carries deny rules without naming the trees
// that need them.
//
// Written by `enrol` and read by `doctor`, which otherwise guesses which
// agents are in use from what is in the home. A guess is wrong in both
// directions: a leftover directory reads as in use, and a tree enrolled for an
// agent that leaves no trace in the home reads as absent.
//
// Advisory, and allowed to be stale: a tree can be deleted or moved with
// nothing to tell this file, so a missing directory is an entry to report
// rather than a fault. Nothing here is a boundary.
const enrolledFile = "enrolled.json"

// EnrolledTree is one enrolment: the tree, the account working in it, and the
// agents it was enrolled for.
type EnrolledTree struct {
	Dir       string   `json:"dir"`
	AgentUser string   `json:"agent_user"`
	Agents    []string `json:"agents"`
}

// EnrolledPath is where the record lives, beside the config it belongs to.
func EnrolledPath(configDir string) string {
	if configDir == "" {
		configDir = hostlayout.DefaultConfigDir
	}
	return filepath.Join(configDir, enrolledFile)
}

// ReadEnrolled is what has been enrolled, or nothing. A file that will not
// parse reads as empty: refusing to examine an install over it would make this
// record matter more than it is.
func ReadEnrolled(configDir string) []EnrolledTree {
	trees, _ := ReadEnrolledWhy(configDir)
	return trees
}

// ReadEnrolledWhy is ReadEnrolled and why it came back empty, for the two
// places that say so out loud. A record that could not be read is not the same
// as one naming nothing, and reporting the first as the second tells an
// operator with 25 enrolled trees that they have none.
//
// Empty where the file is simply not there: a host that has enrolled nothing
// has no record, and that is the ordinary state rather than a fault.
func ReadEnrolledWhy(configDir string) ([]EnrolledTree, error) {
	path := EnrolledPath(configDir)
	body, err := os.ReadFile(path)
	switch {
	case os.IsNotExist(err):
		return nil, nil
	case err != nil:
		// The error itself rather than its text: the record is 0600 root, so a
		// caller has to be able to tell "you are not root" from "this file is
		// damaged" and say something different about each.
		return nil, err
	}
	var trees []EnrolledTree
	if err := json.Unmarshal(body, &trees); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return trees, nil
}

// RecordEnrolment adds or updates this tree's entry. One entry per directory,
// sorted so the file does not churn between runs, and the agents are the ones
// this run enrolled plus the ones an earlier run did that the tree still
// carries. 0600: `enrol` writes it and `doctor` reads it, both as
// root.
//
// An entry naming no agent is still recorded. The enrolment shared the tree and
// wrote its instructions file whether or not an agent was found, and doctor
// checks that file off this record: dropping the entry would leave a tree
// faramir has written to and reports nothing about.
func RecordEnrolment(configDir string, tree EnrolledTree) error {
	if tree.Dir == "" {
		return nil
	}
	trees, before, err := enrolledForUpdate(configDir)
	if err != nil {
		return err
	}
	return writeEnrolment(configDir, tree, trees, before)
}

// enrolledForUpdate is the record for a caller about to replace it, with the
// digest writeEnrolment compares. One that does not parse or cannot be read is an
// error, because writing one tree over it drops every other tree's entry.
func enrolledForUpdate(configDir string) ([]EnrolledTree, []byte, error) {
	body, digest, err := readRecord(EnrolledPath(configDir))
	if err != nil || digest == nil {
		return nil, nil, err
	}
	var trees []EnrolledTree
	if err := json.Unmarshal(body, &trees); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", EnrolledPath(configDir), err)
	}
	return trees, digest, nil
}

// writeEnrolment puts tree into the trees enrolledForUpdate read and replaces
// the record, unless it has changed since. Two enrolments each read it, add
// their own tree and write the whole file back, so without the comparison one
// entry is lost: a tree that is enrolled and unrecorded is one `faramir init`
// stops maintaining and `doctor` stops checking, with nothing said.
func writeEnrolment(configDir string, tree EnrolledTree, trees []EnrolledTree, before []byte) error {
	// Use the same enabled-harness rule as the shared instruction write.
	for _, existing := range trees {
		if existing.Dir != tree.Dir {
			continue
		}
		for _, name := range existing.Agents {
			if slices.Contains(tree.Agents, name) || !StillEnrolled(tree.Dir, name) {
				continue
			}
			tree.Agents = append(tree.Agents, name)
		}
	}
	trees = slices.DeleteFunc(trees, func(other EnrolledTree) bool {
		return other.Dir == tree.Dir
	})
	sort.Strings(tree.Agents)
	trees = append(trees, tree)
	sort.Slice(trees, func(i, j int) bool { return trees[i].Dir < trees[j].Dir })

	body, err := json.MarshalIndent(trees, "", "  ")
	if err != nil {
		return err
	}
	// Written beside the file and renamed over it, as every other write here is:
	// doctor reads this, and a run interrupted partway through a truncating write
	// leaves a record that does not parse, which ReadEnrolled takes for no
	// enrolment at all.
	_, err = hostfs.FS{}.WriteFileExpecting(EnrolledPath(configDir), append(body, '\n'), 0o600, before)
	return err
}

// StillEnrolled checks previously recorded harnesses. Removing a project
// routing configuration disables its enrolment. A global-only harness writes
// no project routing file, so absence there does not revoke its enrolment.
func StillEnrolled(dir, name string) bool {
	target := Targets[name]
	if target == nil {
		return false
	}
	if len(target.Files) == 0 {
		return true
	}
	for _, file := range target.Files {
		if hostfs.Exists(filepath.Join(dir, file.Path)) {
			return true
		}
	}
	return false
}

// readRecord is a record's bytes and their digest, both nil where there is no
// record: a first run writes the file rather than editing it. One read for
// both, so the digest is of what the caller parses.
func readRecord(path string) (body, digest []byte, err error) {
	body, err = os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(body)
	return body, sum[:], nil
}

// EnrolledAgents is every agent named by an enrolment whose tree is still
// there, and the entries whose tree is gone. The second is reported rather
// than cleaned up: an unmounted tree is not a deleted one.
func EnrolledAgents(configDir string) (agents []string, stale []EnrolledTree) {
	for _, tree := range ReadEnrolled(configDir) {
		if !hostfs.Exists(tree.Dir) {
			stale = append(stale, tree)
			continue
		}
		for _, name := range tree.Agents {
			if !slices.Contains(agents, name) {
				agents = append(agents, name)
			}
		}
	}
	sort.Strings(agents)
	return agents, stale
}
