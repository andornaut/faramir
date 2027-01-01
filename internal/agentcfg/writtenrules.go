package agentcfg

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"

	"github.com/andornaut/faramir/internal/hostfs"
	"github.com/andornaut/faramir/internal/hostlayout"
)

// What faramir last wrote into each agent's configuration, so a rule no entry
// backs any more can be taken out again.
//
// The merge cannot work this out for itself. An agent's config is the
// operator's file, faramir writes into a list that already holds their own
// entries, and a rendered rule carries no sign of who put it there: an entry
// removed from the config leaves its rules behind, and the next render adds the
// new ones beside them. That is a rule refusing something nothing declares, and
// nothing removes it.
//
// Nor can the shape of a rule answer it. A rule left behind by a removed entry
// and a rule for this install's own store are spelled the same way: one is
// stale and one must never be touched. Only a record of what was written
// distinguishes them.
//
// Advisory, and allowed to be stale, like the enrolment record beside it. A
// missing or unreadable file means this run knows of nothing it wrote, so it
// removes nothing and adds what it renders. One that does not parse stops a
// write instead. Nothing here is a boundary.
const writtenRulesFile = "written-rules.json"

// writtenRulesPath is where the record lives, beside the config it belongs to.
func writtenRulesPath(configDir string) string {
	if configDir == "" {
		configDir = hostlayout.DefaultConfigDir
	}
	return filepath.Join(configDir, writtenRulesFile)
}

// ReadWrittenRules is what faramir last wrote, keyed by the absolute path of
// the file it wrote it into. A file that cannot be read or parsed reads as
// empty, which is enough for a caller that only compares.
func ReadWrittenRules(configDir string) map[string][]string {
	written, _ := readWrittenRules(configDir)
	return written
}

// readWrittenRules is ReadWrittenRules for a caller about to change the files
// the record describes: a record that does not parse is an error there.
func readWrittenRules(configDir string) (map[string][]string, error) {
	path := writtenRulesPath(configDir)
	body, err := os.ReadFile(path)
	if err != nil {
		return map[string][]string{}, nil //nolint:nilerr // a missing or unreadable record is no record
	}
	return parseWrittenRules(path, body)
}

func parseWrittenRules(path string, body []byte) (map[string][]string, error) {
	written := map[string][]string{}
	if err := json.Unmarshal(body, &written); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON (%w), so the rules faramir wrote "+
			"cannot be told from yours; nothing was written\n  repair or delete it, then run this again", path, err)
	}
	if written == nil {
		// The document null.
		written = map[string][]string{}
	}
	return written, nil
}

// recordWrittenRules replaces this file's entry with what was just rendered
// into it.
func recordWrittenRules(configDir, path string, rules []string) error {
	written, before, err := writtenRulesForUpdate(configDir)
	if err != nil {
		return err
	}
	return writeWrittenRules(configDir, path, rules, written, before)
}

// writtenRulesForUpdate is the record for a caller about to replace it, with
// the digest writeWrittenRules compares. One that does not parse or cannot be
// read is an error, because writing one entry over it drops every other
// file's.
func writtenRulesForUpdate(configDir string) (map[string][]string, []byte, error) {
	path := writtenRulesPath(configDir)
	body, digest, err := readRecord(path)
	if err != nil {
		return nil, nil, err
	}
	if digest == nil {
		return map[string][]string{}, nil, nil
	}
	written, err := parseWrittenRules(path, body)
	return written, digest, err
}

// writeWrittenRules puts this file's rules into the entries
// writtenRulesForUpdate read and replaces the record, unless it has changed
// since. Sorted so the record does not churn between runs, and an entry that
// renders nothing is dropped rather than kept empty.
//
// Two runs each read the file, each add their own entry, and without the
// comparison the second write drops the first. What goes with it is doctor's
// ability to tell faramir's rules from the operator's in that file, so it stops
// offering to clean them up.
func writeWrittenRules(configDir, path string, rules []string, written map[string][]string, before []byte) error {
	if len(rules) == 0 {
		delete(written, path)
	} else {
		sorted := slices.Clone(rules)
		sort.Strings(sorted)
		written[path] = slices.Compact(sorted)
	}
	if len(written) == 0 {
		// Nothing left to say. Removing it keeps a host that has been uninstalled
		// from carrying a record of files it no longer writes.
		return removeWrittenRules(configDir, before)
	}
	body, err := json.MarshalIndent(written, "", "  ")
	if err != nil {
		return err
	}
	// Written beside the file and renamed over it, as the enrolment record is:
	// a run interrupted partway through a truncating write leaves a record that
	// does not parse, which stops the next write.
	_, err = hostfs.FS{}.WriteFileExpecting(writtenRulesPath(configDir), append(body, '\n'), 0o600, before)
	return err
}

// removeWrittenRules removes the record the caller read, and refuses one that
// has since been replaced: another run's entry would go with it.
// WriteFileExpecting makes the same check for a write, under the temporary name
// it holds; a removal has no such name to hold, so the window between the check
// and the unlink is open. It is narrower than the one the check closes, which
// spans the caller's whole read-modify-write.
func removeWrittenRules(configDir string, before []byte) error {
	if before == nil {
		// The caller read no record, so any there now is another run's.
		return nil
	}
	path := writtenRulesPath(configDir)
	_, now, err := readRecord(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(now, before) {
		return fmt.Errorf("%s changed while this was working on it; nothing was removed. "+
			"Run this again", path)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// jsonStrings is every string in a list anywhere in a JSON document, which is
// the shape every rule faramir renders takes: a deny list, a permission list,
// a pattern list. Sorted and deduplicated.
//
// The values rather than where they sit: a rule moved from one list to another
// between releases is the same rule, and a record keyed on position would leave
// the old one behind on the run that moved it.
func jsonStrings(document []byte) []string {
	var parsed any
	if err := json.Unmarshal(document, &parsed); err != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			for _, nested := range typed {
				walk(nested)
			}
		case []any:
			for _, element := range typed {
				if text, isString := element.(string); isString {
					out = append(out, text)
					continue
				}
				walk(element)
			}
		}
	}
	walk(parsed)
	sort.Strings(out)
	return slices.Compact(out)
}
