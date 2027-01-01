// Package brokercheck interprets faramir broker --check for init and doctor.
// Both callers use the same rules for classifying store and policy problems.
package brokercheck

import (
	"fmt"
	"slices"
	"strings"

	"github.com/andornaut/faramir/internal/keeper"
	"github.com/andornaut/faramir/internal/secretstore"
)

// CheckReport holds the fields used by init and doctor.
type CheckReport struct {
	// Secrets is the type the broker writes the section from, so a field renamed
	// on one side is a compile error on the other rather than a zero read here.
	Secrets secretstore.OperatorSummary `json:"secrets"`
	// Policy is the socket-policy problems, which --check also exits non-zero
	// for. Read here so a caller can tell which reason it is looking at.
	Policy []string `json:"policy"`
	// Problems is every other cause --check exits non-zero for. The refs are in
	// Secrets and the sockets in Policy.
	Problems []Problem `json:"problems"`
}

// Problem is one setting the broker cannot use, and why.
type Problem struct {
	Setting string `json:"setting"`
	Reason  string `json:"reason"`
}

func (p Problem) String() string { return p.Setting + ": " + p.Reason }

// The settings a Problem names, spelled as the config does.
const (
	SettingSSHKey     = "[ssh] key"
	SettingSudoHelper = "[sudo] helper"
	SettingPamService = "[sudo] pam_service"
	SettingNotifier   = "[sudo] notify_command"
	SettingAuditLog   = "[audit] log_path"
)

// causes counts everything --check exits non-zero for.
//
// An empty value set is deliberately not among them, nor an entry that named no
// file: the broker serves both, so counting them here would leave a real
// finding beside one looking unexplained.
func (c CheckReport) causes() int {
	return len(c.Policy) + len(c.Problems) + len(c.Secrets.Errors) +
		len(c.Secrets.NotRedactable) + len(c.Secrets.DegradedLinks) +
		len(c.Secrets.ShadowedRefs)
}

// Failing reports whether --check exits non-zero. The broker takes its exit
// code from here, so a cause that is not in the report cannot fail the check.
func (c CheckReport) Failing() bool { return c.causes() > 0 }

// OnlyNotRedactable reports whether a non-zero --check is accounted for by refs
// the redactor refused and nothing else. The distinction earns its place
// because this state is not about the install: the store loaded, the daemons
// are serving, and one value is too short to cover.
func (c CheckReport) OnlyNotRedactable() bool {
	refused := len(c.Secrets.NotRedactable)
	return refused > 0 && c.causes() == refused
}

// OnlyDegradedLinks reports whether a non-zero --check is accounted for by
// links that did not load and nothing else. Like OnlyNotRedactable, this is not
// about the install: the store loaded, the daemons are serving every other ref,
// and what is missing is a file another tool owns and this command cannot
// write.
func (c CheckReport) OnlyDegradedLinks() bool {
	degraded := len(c.Secrets.DegradedLinks)
	return degraded > 0 && c.causes() == degraded
}

// RefusedRefs is the refused refs and their reasons, ordered, for a message.
func (c CheckReport) RefusedRefs() string {
	return RefsWithReasons(c.Secrets.NotRedactable)
}

// DegradedRefs is the same for the links that did not load.
func (c CheckReport) DegradedRefs() string {
	return RefsWithReasons(c.Secrets.DegradedLinks)
}

func RefsWithReasons(refs map[string]string) string {
	out := make([]string, 0, len(refs))
	for ref, reason := range refs {
		out = append(out, fmt.Sprintf("%s (%s)", ref, reason))
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// Serves reports whether the broker accepts exec and redact. An unreadable
// managed file blocks those operations, and so does a ref two managed files
// define differently. An empty store can still serve them.
func (c CheckReport) Serves() bool {
	return len(c.Secrets.Errors) == 0 && len(c.Secrets.ShadowedRefs) == 0
}

// StoreHolds describes the values available when a managed pattern matches
// no files. Other patterns or links can still supply values.
func (c CheckReport) StoreHolds() string {
	switch {
	case c.Secrets.Links > 0 && c.Secrets.Count > c.Secrets.Links:
		return fmt.Sprintf("%d ref(s) served, %d from %s",
			c.Secrets.Count, c.Secrets.Links, LinkEntries(c.Secrets.Links))
	case c.Secrets.Links > 0:
		return "every ref is from " + LinkEntries(c.Secrets.Links)
	case len(c.Secrets.Files) > 0 && c.Secrets.Count == 0:
		return fmt.Sprintf("%d file(s) loaded with no refs; nothing is injected "+
			"or redacted", len(c.Secrets.Files))
	case len(c.Secrets.Files) > 0:
		return fmt.Sprintf("%d ref(s) served from %d file(s)",
			c.Secrets.Count, len(c.Secrets.Files))
	}
	return "nothing is injected or redacted"
}

// LinkNote names the linked share of a value set that also has managed files,
// so a count that changed says which half it changed in.
func (c CheckReport) LinkNote() string {
	if c.Secrets.Links == 0 {
		return ""
	}
	return " and " + LinkEntries(c.Secrets.Links)
}

func LoadErrorDetail(errors []string) string {
	if len(errors) == 0 {
		return "no load error, so the file(s) are empty"
	}
	return "load errors: " + strings.Join(errors, "; ")
}

// EveryEntryOnlyMissedAMatch reports whether nothing stopped the search: each
// entry looked where it was told and found no file there.
func EveryEntryOnlyMissedAMatch(entries []string) bool {
	for _, entry := range entries {
		if !strings.HasSuffix(entry, keeper.NoMatchReason) {
			return false
		}
	}
	return true
}

// LinkEntries names a count of link entries, singular where there is one: this
// reads in the middle of a sentence an operator is being told something by.
func LinkEntries(n int) string {
	if n == 1 {
		return "1 [[secret.link]] entry"
	}
	return fmt.Sprintf("%d [[secret.link]] entries", n)
}
