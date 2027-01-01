package secretstore

// What the store says about itself: to an agent, which names nothing, and to
// an operator, which names what failed and why.

import (
	"fmt"
	"maps"
	"sort"
	"strings"
)

// Summary is what the store says about itself on the agent-facing wire: what
// loaded, and whether, never a value or a linked file's path.
type Summary struct {
	// Patterns is the configured globs, Files what they named on disk. A glob
	// makes them differ, which is how a first install is told apart from secrets
	// that went missing.
	Patterns []string `json:"patterns"`
	Files    []string `json:"files"`
	Count    int      `json:"count"`
	// Errors is the managed files that were found and did not load.
	Errors []string `json:"errors"`
	// UnresolvedPatterns is the entries that named nothing, which the broker
	// cannot work out for itself: the secrets directory is the keeper's to list.
	UnresolvedPatterns []string `json:"unresolved_patterns"`
	// Links is how many of Count came from [[secret.link]] entries. A count, not
	// the paths: a linked file is one of the operator's own, refused to the
	// agent's file tools, so naming it here would hand over the location of a
	// credential. OperatorSummary carries the paths.
	Links int `json:"links"`
	// DegradedLinks is the links that did not load, by ref and reason, no paths,
	// to the same rule. A degraded ref is not one the refs op lists, that being
	// the loaded ones, but it is a name the agent can already read out of
	// `faramir link ls` and is given verbatim the moment it asks for the ref.
	// Each refuses that ref alone; the broker goes on serving the rest.
	DegradedLinks map[string]string `json:"degraded_links"`
}

// OperatorSummary is Summary plus what names a secret or where it lives: the
// `--check` report's secrets section, and what the install and doctor read
// back from it.
type OperatorSummary struct {
	Summary

	// NotRedactable is the refs the store read and the redactor refused, by ref
	// and reason. A refused value is absent from the redactor, so the list names
	// which secrets are never tokenized: a repair list for the operator,
	// targeting information for the agent, and operator-only for that reason.
	NotRedactable map[string]string `json:"not_redactable"`
	// ShadowedRefs is the refs two managed files both defined, with the files
	// named. Same kind of missing as NotRedactable: the value exists on disk, one
	// of the two is in no redactor, and neither is a file that would not open.
	ShadowedRefs map[string]string `json:"shadowed_refs"`
	// LinkedFiles is ref to file, so `--check` and doctor can say which link is
	// broken and where to fix it.
	LinkedFiles map[string]string `json:"linked_files"`
	// DegradedLinkDetail is the link failures with their paths, which Summary
	// leaves out.
	DegradedLinkDetail []string `json:"degraded_link_detail"`
}

// Describe is a loaded-state summary. Safe for the agent-facing wire.
func (s *Store) Describe() Summary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.describeLocked()
}

func (s *Store) describeLocked() Summary {
	files := make([]string, 0, len(s.state))
	for _, st := range s.state {
		files = append(files, st.Path)
	}
	orEmpty := func(list []string) []string {
		if list == nil {
			return []string{}
		}
		return list
	}
	return Summary{
		Patterns:           orEmpty(s.config.Patterns),
		Files:              files,
		Count:              len(s.values),
		Errors:             orEmpty(s.loadErrors),
		UnresolvedPatterns: orEmpty(s.unresolvedPatterns),
		Links:              len(s.config.Links),
		DegradedLinks:      maps.Clone(s.degradedLinks),
	}
}

// DescribeForOperator is Describe plus what only the operator is shown. One
// snapshot, or a reload in between would report a set that never existed.
func (s *Store) DescribeForOperator() OperatorSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	linked := make(map[string]string, len(s.config.Links))
	for _, link := range s.config.Links {
		linked[link.Ref] = link.Path
	}
	// Copies rather than clones, which keep a nil map nil: these are {} when
	// empty, not null.
	refused := make(map[string]string, len(s.refused))
	maps.Copy(refused, s.refused)
	shadowed := make(map[string]string, len(s.shadowedRefs))
	maps.Copy(shadowed, s.shadowedRefs)
	return OperatorSummary{
		Summary:            s.describeLocked(),
		NotRedactable:      refused,
		ShadowedRefs:       shadowed,
		LinkedFiles:        linked,
		DegradedLinkDetail: append([]string{}, s.linkDetail...),
	}
}

// Degraded reports why this store is not doing the whole job the config asks
// of it, or "" when it is. Every state that leaves a configured ref not working
// or a configured value uncovered, in one question, for the two commands whose
// exit code answers it.
//
// Wider than Unreadable, which is the gate on serving. A ref too short to cover
// and a link that did not load both leave the broker serving, and both mean a
// name the operator configured does not answer; a host in either state is not
// the host its config describes.
//
// Names refs, never values and never the paths behind a link: this reaches the
// agent through `faramir status`.
func (s *Store) Degraded() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var why []string
	if len(s.degradedLinks) > 0 {
		why = append(why, fmt.Sprintf("%d linked ref(s) did not load: %s",
			len(s.degradedLinks), strings.Join(sortedKeys(s.degradedLinks), ", ")))
	}
	if len(s.refused) > 0 {
		// Named, never the reason each carries: length is one of them and the
		// operator-facing surfaces are where the rest are said.
		why = append(why, fmt.Sprintf("%d ref(s) cannot be redacted and are not served: %s",
			len(s.refused), strings.Join(sortedKeys(s.refused), ", ")))
	}
	// A ref two managed files define differently: one value is in no redactor,
	// so the broker refuses run and redact. Named, never the files that define
	// it, which is what --check adds for the operator.
	if len(s.shadowedRefs) > 0 {
		why = append(why, fmt.Sprintf("%d ref(s) are defined differently in more than "+
			"one managed file, so the broker refuses run and redact: %s",
			len(s.shadowedRefs), strings.Join(sortedKeys(s.shadowedRefs), ", ")))
	}
	if len(s.loadErrors) > 0 {
		// Counted, not quoted: a load error carries the path of a managed file.
		why = append(why, fmt.Sprintf("%d managed file(s) did not load", len(s.loadErrors)))
	}
	// A configured entry that named no file is not counted, matching the
	// operator-facing report: a host that manages no credentials is doing its
	// job, and there is no value for output to carry that the redactor lacks.
	// What does count is a file that was found and did not load, above.
	return strings.Join(why, "; ")
}

// DegradedCounts is Degraded with the refs counted rather than named, for the
// one surface the agent reads. Same states and same consequences, so a caller
// reading it knows what is wrong and how much of it, and `sudo faramir doctor`
// is where each is named.
//
// Counted rather than named because a ref that is in no redactor is a value
// nothing tokenizes, and handing the agent its name is handing it something
// worth targeting. The counts say a value like that exists, which the exit
// status already said: without them, `status` exits 1 and nothing anywhere says
// why.
func (s *Store) DegradedCounts() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var why []string
	if len(s.degradedLinks) > 0 {
		why = append(why, fmt.Sprintf("%d linked ref(s) did not load", len(s.degradedLinks)))
	}
	if len(s.refused) > 0 {
		why = append(why, fmt.Sprintf("%d ref(s) cannot be redacted and are not served",
			len(s.refused)))
	}
	if len(s.shadowedRefs) > 0 {
		why = append(why, fmt.Sprintf("%d ref(s) are defined differently in more than "+
			"one managed file, so the broker refuses run and redact", len(s.shadowedRefs)))
	}
	if len(s.loadErrors) > 0 {
		why = append(why, fmt.Sprintf("%d managed file(s) did not load", len(s.loadErrors)))
	}
	if len(why) == 0 {
		return ""
	}
	return strings.Join(why, "; ") + ". Run `sudo faramir doctor`"
}

// LoadErrors is every configured file the broker could not load, each one a
// value the redactor is missing.
func (s *Store) LoadErrors() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string{}, s.loadErrors...)
}

// ShadowedRefs is the refs more than one managed file defines with different
// values, by ref and by which files define them. One of the values is in no
// redactor, so the broker refuses run and redact while this is not empty.
func (s *Store) ShadowedRefs() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return maps.Clone(s.shadowedRefs)
}

// UnresolvedPatterns is the configured entries that named no file. Apart from
// LoadErrors because it is what a first install looks like: the daemon starts,
// serves and says so, `--check` reports it and `doctor` warns.
func (s *Store) UnresolvedPatterns() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string{}, s.unresolvedPatterns...)
}

// Count is how many values the redactor holds. Zero means nothing is injected
// and nothing is redacted, whatever the reason.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.values)
}

// Unreadable reports why the broker cannot promise redaction, or "" when it
// can. The gate on both exec and redact, a brokered command's output being
// redacted against this same set.
//
// The risk is output holding a managed secret the redactor does not have, so
// the test is whether a managed file exists whose contents went unread: every
// file that matched loaded. How many secrets came out of them does not enter
// into it, and neither does matching none, which is EmptySet's. Called per
// request, a reload being able to lose a file at any time.
//
// A [[secret.link]] entry that did not load is not this. It is one ref the
// broker can name, so it refuses that ref and serves the rest rather than
// withholding the output of every command on the host; see degradedLinks. The
// distinction is what the two hold: a managed file names none of its refs until
// it decrypts, so a file that went unread leaves the broker knowing values are
// missing and not which.
//
// The one link that does reach here is one claiming a ref the managed store
// already defines. That ref is answered, by the store; what is missing is the
// second value the linked file holds for the same name, which no redactor has
// and which is a managed value's kind of missing rather than a link's.
//
// A ref two managed files define with different values is refused for the same
// reason as that link: one of the values is in no redactor.
//
// A keeper that could not be reached is the exception, but only once a set has
// loaded in full: what is kept then is unconfirmed rather than short.
func (s *Store) Unreadable() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.unreadableLocked()
}

func (s *Store) unreadableLocked() string {
	switch {
	// Before the unconfirmed case: a set kept while the keeper is unreachable
	// keeps its conflicts. Counted, because this reaches the agent.
	case len(s.shadowedRefs) > 0:
		return fmt.Sprintf("%d ref(s) are defined differently in more than one managed file",
			len(s.shadowedRefs))
	case s.unconfirmed && len(s.keptErrors) > 0:
		return loadFailure(s.keptErrors)
	// linkState as well as state: an install whose only secrets are linked holds
	// its whole value set without the keeper contributing anything.
	case s.unconfirmed && (len(s.state) > 0 || len(s.linkState) > 0):
		return ""
	case s.unconfirmed:
		return "keeper unreachable and no value set loaded: " +
			strings.Join(s.loadErrors, "; ")
	case len(s.loadErrors) > 0:
		return loadFailure(s.loadErrors)
	}
	// An empty value set is not this. Nothing configured, a store not written
	// yet, and a store on a volume that is not mounted all leave the broker
	// holding nothing, and holding nothing is not the same as holding less than
	// it should: there is no value for output to carry that the redactor lacks.
	// EmptySet is what says so, and it warns rather than refuses.
	return ""
}

func loadFailure(errors []string) string {
	return "a managed file did not load: " + strings.Join(errors, "; ")
}

// EmptySet reports why the broker holds no values, or "" when it holds some.
//
// Separate from Unreadable because the two are different states. Unreadable is
// "a managed file exists and went unread", where output could carry a value
// nothing would cover, and it refuses. This one is "there is nothing to cover",
// which is every install on its first day and every host that manages no
// credentials at all, and it serves.
//
// The cost of serving is that a store on a filesystem that is not mounted looks
// exactly like one never written, so a host whose volume is missing runs
// commands with nothing redacted. Nothing inside the broker can tell those two
// apart; what carries the difference is that this is reported at startup, in
// `faramir status` and by `faramir doctor`.
func (s *Store) EmptySet() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.values) > 0 {
		return ""
	}
	switch {
	case len(s.config.Patterns) == 0 && len(s.config.Links) == 0:
		return "no [secret] patterns and no [[secret.link]] entries are configured"
	case len(s.unresolvedPatterns) > 0:
		return "no managed file was found: " + strings.Join(s.unresolvedPatterns, "; ")
	case len(s.config.Patterns) == 0:
		// Links alone, every one of them naming a file that is not there.
		return "every [[secret.link]] entry names a file that is not there"
	}
	return "the managed files that loaded held no value"
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
