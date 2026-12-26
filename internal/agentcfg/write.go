package agentcfg

// Writing an agent's files, and refusing the paths a run cannot write. The
// catalogue those files come from is in targets.go.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/andornaut/faramir/internal/hostfs"
)

// WriteFiles writes one list of an agent's files under root, and reports
// whether it changed anything and what it wrote. One function for both
// commands: `init` writes the account-wide rules into a home and `enrol`
// Claude Code's routing hook into a tree.
//
// render is the caller's, the two rendering against different things: the
// install layout for an account file, the target's own data for a tree's.
//
// inTree says which root this is. A tree's files are group-owned so the client
// group can read what the hook is written into, and a link out of the tree
// would carry that group to a file the enrolment was never pointed at. A home's
// decide neither, so an existing file keeps its group and a link may land
// wherever the operator keeps their dotfiles.
//
// configDir is where the record of what faramir last wrote lives, so a merge
// can take out a rule the config no longer declares. Empty leaves the record
// unread and unwritten, which is a merge that only ever adds.
//
// warn receives what could not be recorded, which is not a reason to stop:
// the rules reached the file, and what was lost is the note saying faramir
// wrote them. Said rather than swallowed, because the run that meets it next
// removes nothing and nothing else would explain why.
func WriteFiles(fs hostfs.FS, warn func(string, ...any), root, configDir string,
	uid, gid int, dirMode os.FileMode, inTree bool,
	render func(File) ([]byte, error), files []File) (bool, []string, error) {
	changed := false
	var written []string
	// Before the first file, so a record that cannot be updated stops the run
	// with nothing written instead of part way through.
	wrote, err := readWrittenRules(configDir)
	if err != nil && slices.ContainsFunc(files, func(file File) bool { return file.Merge && !file.MergeTOML }) {
		return false, nil, err
	}
	for _, file := range files {
		if file.System {
			made, err := writeSystemFile(fs, file, render)
			if err != nil {
				return changed, written, err
			}
			changed = changed || made
			written = append(written, file.In(root))
			continue
		}
		path := filepath.Join(root, file.Path)
		if err := ensureParent(fs, root, path, dirMode, uid, gid, inTree); err != nil {
			return changed, written, err
		}
		// A link followed and the owner checked: these are the operator's and the
		// project's files, and both commands run as root on a path the account the
		// agent runs as can write. See hostfs.FS.EditedFile.
		bound := ""
		if inTree {
			bound = root
		}
		// Nil where nothing was merged, which is a file faramir owns outright
		// rather than one it writes into.
		var rendered []string
		spot, err := fs.EditedFile(path, uid, bound)
		if err != nil {
			return changed, written, fmt.Errorf("%s: %w", path, err)
		}
		data, err := render(file)
		if err != nil {
			spot.Close()
			return changed, written, err
		}
		if file.Merge {
			if data, rendered, err = mergedInto(spot, file, path, data, wrote[path]); err != nil {
				spot.Close()
				return changed, written, err
			}
		}
		writeUID, writeGID, writeMode := writeAs(spot.Info(), uid, gid, file.Mode, inTree)
		made, err := fs.WriteEdited(spot, data, writeMode, writeUID, writeGID)
		spot.Close()
		if err != nil {
			return changed, written, err
		}
		// After the write and not before it: a record naming rules that never
		// reached the file would have the next run trying to remove what is not
		// there. Not on a dry run, which wrote no rule for the record to
		// describe.
		if rendered != nil && !fs.DryRun {
			if err := recordWrittenRules(configDir, path, rendered); err != nil && warn != nil {
				warn("what faramir wrote into %s was not recorded (%v), so a later "+
					"run will not offer to take those rules out again. Re-run this "+
					"command once nothing else is writing the install", path, err)
			}
		}
		changed = changed || made
		written = append(written, path)
	}
	return changed, written, nil
}

// writeSystemFile writes one of the machine's files, which is faramir's own and
// replaced whole.
func writeSystemFile(fs hostfs.FS, file File, render func(File) ([]byte, error)) (bool, error) {
	data, err := render(file)
	if err != nil {
		return false, err
	}
	path := file.In("")
	if _, err := fs.EnsureDir(filepath.Dir(path), 0o755, System.UID, System.GID, false); err != nil {
		return false, err
	}
	return fs.WriteFile(path, data, file.Mode, System.UID, System.GID)
}

// ensureParent makes the directory a file lands in. Only created, never
// re-owned: the directory is the account's or the project's, and with the
// operator's own group, `init` running as root so a new ~/.config would
// otherwise be operator:root.
//
// Skipped where the file sits at the root, which has an owner already. In
// a tree, every level: see hostfs.FS.EnsureDirsIn. In a home the leaf only, an
// ancestor there being ~/.config, which 0755 is right for.
func ensureParent(fs hostfs.FS, root, path string, dirMode os.FileMode, uid, gid int, inTree bool) error {
	parent := filepath.Dir(path)
	if parent == filepath.Clean(root) {
		return nil
	}
	ensure := func() error {
		_, err := fs.EnsureDir(parent, dirMode, uid, gid, false)
		return err
	}
	if inTree {
		// The sticky bit on the directory this file lands in, applied as it is
		// created rather than left to the share's walk: that walk runs before
		// this writes anything, so a directory created here would sit
		// group-writable with no sticky bit until a second enrolment settled
		// it, and in that window the account brokered commands run as can
		// unlink the rules file and put its own there. Only the last
		// component: sharetree.stickyDirs names the directory a kept file sits
		// in and no level above it, and a level this made sticky that the walk
		// does not would be cleared on the next run.
		ensure = func() error {
			return fs.EnsureDirsIn(root, parent, dirMode, dirMode|os.ModeSticky,
				uid, gid)
		}
	}
	return ensure()
}

// mergedInto is the file with what faramir renders merged into it. Merged, not
// overwritten: the file is the operator's or the project's to edit, and only
// the keys faramir writes are touched. Through the merge even with nothing to
// merge into, so the first write is byte-for-byte what the second would
// produce.
//
// wrote is what an earlier run rendered into this file, so a rule the config
// no longer declares comes out rather than accumulating beside the new ones:
// see writtenrules.go. rendered is the rules this run renders into the file,
// for the record kept after the write. Nil for a TOML merge, which records
// none.
func mergedInto(spot *hostfs.Edited, file File, path string, data []byte, wrote []string) (merged []byte, rendered []string, err error) {
	was, err := spot.Read()
	if err != nil {
		return nil, nil, err
	}
	merged, err = file.MergeConfig(was, data, wrote)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	if !file.MergeTOML {
		rendered = jsonStrings(data)
	}
	return merged, rendered, nil
}

// writeAs is the owner, group and mode a file is written with. Ownership is
// set on a file this creates and left alone on one already there, EditedFile
// having established that it is the operator's. The group is asserted in a
// tree, where the client group has to read these; in a home it decides
// nothing. The mode is asserted throughout: these carry the hook, and
// group-writable is what they must never be. In a home an existing file's mode
// is only ever narrowed: one the operator keeps at 0600 may hold a token, and
// nothing but its owner reads it.
func writeAs(existing os.FileInfo, uid, gid int, mode os.FileMode, inTree bool) (int, int, os.FileMode) {
	if existing == nil {
		return uid, gid, mode
	}
	// Read off the file: a write renames a new file over the path, so anything
	// not named here comes out owned by root.
	uid, ownerGID := hostfs.OwnerOf(existing)
	if !inTree {
		gid = ownerGID
		mode &= existing.Mode().Perm()
	}
	return uid, gid, mode
}

// RefuseUnwritable asks, of every file a run is about to edit, the question the
// write will ask, and answers with what it would refuse.
//
// Asked before anything is written: an enrolment's first step chowns and chmods
// every file in the tree and nothing undoes that, so finding out afterwards
// that a settings file is not the operator's is too late.
//
// Every path, not the first refusal: an operator fixing these wants the list.
// One call per root, and every path a run writes there in it: two of them
// resolving to one file is a refusal, which a caller asking in several calls
// would not find.
func RefuseUnwritable(fs hostfs.FS, root string, uid int, within string, paths []string) []string {
	var refused []string
	// The file each path resolves to, against the path that named it first. A
	// link is followed, so two of these can be one file: see oneFileTwice.
	claimed := map[string]string{}
	for _, rel := range paths {
		path := filepath.Join(root, rel)
		spot, err := fs.EditedFile(path, uid, within)
		target := ""
		if spot != nil {
			target = spot.Path()
		}
		spot.Close()
		if err != nil {
			refused = append(refused, fmt.Sprintf("%s: %v", path, err))
			continue
		}
		// The same path twice is one file written once, which is what two agents
		// reading one file of their own is. Only two different paths landing on
		// one are two writes with one survivor.
		switch first, taken := claimed[target]; {
		case !taken:
			claimed[target] = path
		case first != path:
			refused = append(refused, fmt.Sprintf("%s: %s", path, oneFileTwice(first)))
		}
	}
	return refused
}

// oneFileTwice is what a run says about two of its paths resolving to one file.
// Blocked rather than reconciled: each file is written for the agent that reads
// it, so one standing in for two keeps whichever was written last and leaves an
// agent holding another agent's configuration. It names the path that claimed
// the file first, neither half of the pair being wrong on its own.
func oneFileTwice(first string) string {
	return "this and " + first + " are one file, and each is written for the agent that reads it, so nothing was " +
		"written: only the last write would survive. A link between them is what makes " +
		"this, so point one at a file of its own"
}

// EditedPaths are the files one agent's enrolment edits at this scope, relative
// to the root, which is what RefuseUnwritable is asked about. A System file is
// not one: no account but root's can have changed it.
func EditedPaths(target *Target, inTree bool, instructions string) []string {
	var out []string
	files := target.AccountFiles
	if inTree {
		files = target.Files
	}
	for _, file := range files {
		if !file.System {
			out = append(out, file.Path)
		}
	}
	if instructions != "" {
		out = append(out, instructions)
	}
	return out
}

// HomeEditedPaths are the files `init` edits in a home for these agents, each
// named once: two agents can read one file. The instructions files are
// HomeInstructionFiles', so only a link involving any other file is left for
// RefuseUnwritable to refuse.
func HomeEditedPaths(home string, targets []*Target) []string {
	var out []string
	seen := map[string]bool{}
	add := func(path string) {
		if !seen[path] {
			seen[path] = true
			out = append(out, path)
		}
	}
	for _, target := range targets {
		for _, path := range EditedPaths(target, false, "") {
			add(path)
		}
	}
	for _, path := range HomeInstructionFiles(home, targets) {
		add(path)
	}
	return out
}

// HomeInstructionFiles are the files the account-wide section goes into for
// these agents, relative to the home and in the order the targets came in. One
// entry per file, whether two agents name it alike or a link makes their paths
// one: the section is the same for every agent, so one write serves them all.
func HomeInstructionFiles(home string, targets []*Target) []string {
	var files []SectionTarget
	names := map[string]string{}
	for _, target := range targets {
		if target.HomeInstructions == "" {
			continue
		}
		path := filepath.Join(home, target.HomeInstructions)
		names[path] = target.HomeInstructions
		files = append(files, SectionTarget{Path: path})
	}
	files = OneSectionPerFile(files)
	out := make([]string, 0, len(files))
	for _, file := range files {
		out = append(out, names[file.Path])
	}
	return out
}
