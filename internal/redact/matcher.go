package redact

import (
	"slices"
	"sort"
)

// matcher finds every rendering of every value in a haystack, in one pass over
// it whatever the size of the set.
//
// An Aho-Corasick automaton rather than a regexp alternation. Every rendering
// is a literal, so no regexp feature is in play, and Go's regexp compiles a
// large literal alternation into a DFA whose cost per byte grows with the
// number of alternatives: 256 KiB of output took 23 ms against one secret and
// 599 ms against 256, where the automaton is flat in the size of the set.
//
// The states are sparse. A rendering is a long string that shares almost
// nothing with the next one, so nearly every state has one child, and a dense
// table of 256 transitions per state spends 2 KB on it: a 3.4 KB multi-line key
// registers 400,000 states, which is 820 MB that way. Here a state is 20 bytes:
// its label, its first child, its next sibling, its failure link and its match
// length. The root, which every miss returns to, has a dense table, and so
// does the rare state with several children: the renderings of one value
// diverge straight after a shared first byte, and walking that many siblings
// on every byte of output slows the scan.
//
// State numbers are int32. A set large enough to overflow one would take 40 GB
// at 20 bytes a state, which the broker's MemoryMax stops long before.
//
// Which of two overlapping matches to take is the security-relevant part, so
// it is decided in find, in code that can be read. A rendering that fully
// contains another wins, so the shorter one is not replaced leaving the rest of
// the longer value behind. Two renderings that only partially overlap are both
// kept: dropping the second would leave the part of it past the first in the
// clear, so its tail is redacted where it extends beyond what the first already
// covered.
type matcher struct {
	// root is the root's transitions by byte. 0 is no transition there and in
	// every list below, the root being state 0 and no transition leading to it.
	root   [256]int32
	states []state
	// wide is the transitions by byte of each state with wideFrom children or
	// more.
	wide [][256]int32
}

// state is one node of the trie. The fields share a struct so a step touches
// one cache line.
type state struct {
	// child is the first child and sibling the next child of the same parent,
	// each reached by the byte in label. A negative child names a row of wide
	// instead: -1 is wide[0].
	child   int32
	sibling int32
	// fail is the state for the longest proper suffix of this state's string
	// that is also a prefix of a rendering.
	fail int32
	// hit is the length of the longest rendering ending at this state, or 0.
	hit   int32
	label byte
}

func newMatcher(all []rendering) *matcher {
	size := 1
	for _, r := range all {
		size += len(r.text)
	}
	m := &matcher{states: make([]state, 1, size)}
	for _, r := range all {
		m.add(r.text)
	}
	// The capacity was every rendering's length and the trie shares prefixes.
	m.states = slices.Clip(m.states)
	m.link()
	m.widen()
	return m
}

// wideFrom is how many children earn a state a dense row. A row is 1 KB, so
// this is kept for the few states where the walk it replaces is long.
const wideFrom = 4

// widen replaces the child list of every state with wideFrom children or more
// by a dense row. After link, which walks the lists.
func (m *matcher) widen() {
	for at := 1; at < len(m.states); at++ {
		count := 0
		for t := m.states[at].child; t != 0; t = m.states[t].sibling {
			count++
		}
		if count < wideFrom {
			continue
		}
		var row [256]int32
		for t := m.states[at].child; t != 0; t = m.states[t].sibling {
			row[m.states[t].label] = t
		}
		m.wide = append(m.wide, row)
		m.states[at].child = -int32(len(m.wide))
	}
}

// add puts one rendering in the trie.
func (m *matcher) add(text string) {
	if text == "" {
		return
	}
	at := int32(0)
	for i := range len(text) {
		c := text[i]
		next := m.next(at, c)
		if next == 0 {
			next = int32(len(m.states))
			added := state{label: c}
			if at == 0 {
				m.root[c] = next
			} else {
				added.sibling = m.states[at].child
				m.states[at].child = next
			}
			m.states = append(m.states, added)
		}
		at = next
	}
	m.states[at].hit = int32(len(text))
}

// next is the trie's own transition from a state on c, or 0 where it has none.
func (m *matcher) next(at int32, c byte) int32 {
	if at == 0 {
		return m.root[c]
	}
	first := m.states[at].child
	if first < 0 {
		return m.wide[-first-1][c]
	}
	for t := first; t != 0; t = m.states[t].sibling {
		if m.states[t].label == c {
			return t
		}
	}
	return 0
}

// step is the automaton's transition: the trie's where it has one, and
// otherwise the transition of the longest suffix that has one.
func (m *matcher) step(at int32, c byte) int32 {
	for at != 0 {
		if t := m.next(at, c); t != 0 {
			return t
		}
		at = m.states[at].fail
	}
	return m.root[c]
}

// link sets every state's failure link, breadth first so a state's link is
// set after the link of every shorter string. hit is carried along it: a state
// that ends no rendering of its own takes the longest one its suffix ends.
func (m *matcher) link() {
	queue := make([]int32, 0, len(m.states))
	for _, at := range m.root {
		if at != 0 {
			queue = append(queue, at)
		}
	}
	for head := 0; head < len(queue); head++ {
		parent := queue[head]
		for at := m.states[parent].child; at != 0; at = m.states[at].sibling {
			s := &m.states[at]
			s.fail = m.step(m.states[parent].fail, s.label)
			if s.hit == 0 {
				s.hit = m.states[s.fail].hit
			}
			queue = append(queue, at)
		}
	}
}

// span is one match, as byte offsets into the haystack it was found in.
type span struct{ start, end int }

// find returns the matches to replace, in the order they appear: leftmost first,
// longest at a tie, dropping only a match wholly covered by an earlier one. A
// match that starts inside an earlier one but ends past it is kept, so its
// uncovered tail is still redacted. Nothing is returned for a haystack with no
// match, which is the ordinary case and the one worth not allocating for.
func (m *matcher) find(text string) []span {
	// The longest rendering ending at each offset. A shorter one ending at the
	// same offset lies inside it, and the sweep below would drop it.
	var all []span
	at := int32(0)
	for i := range len(text) {
		at = m.step(at, text[i])
		if n := int(m.states[at].hit); n > 0 {
			all = append(all, span{start: i + 1 - n, end: i + 1})
		}
	}
	if len(all) == 0 {
		return nil
	}
	// Leftmost first, and at one position the longest first. The scan emits
	// matches as it reaches their ends, so this is what puts them in the order
	// the sweep needs.
	sort.Slice(all, func(i, j int) bool {
		if all[i].start != all[j].start {
			return all[i].start < all[j].start
		}
		return all[i].end > all[j].end
	})
	out := all[:0]
	cursor := 0
	for _, s := range all {
		// Drop a match wholly inside one already kept; keep one that reaches past
		// the cursor even if it starts inside, so its tail is not left in the clear.
		if s.end <= cursor {
			continue
		}
		out = append(out, s)
		cursor = s.end
	}
	return out
}
