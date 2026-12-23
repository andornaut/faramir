package redact

import (
	"math/rand/v2"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// naiveFind is find by its definition and nothing else: every occurrence of
// every rendering, leftmost first and longest at a tie, less the ones an
// earlier match wholly covers. Quadratic, and with no automaton to share a
// fault with.
func naiveFind(needles []string, text string) []span {
	var all []span
	for _, needle := range needles {
		for from := 0; needle != "" && from+len(needle) <= len(text); from++ {
			if text[from:from+len(needle)] == needle {
				all = append(all, span{start: from, end: from + len(needle)})
			}
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].start != all[j].start {
			return all[i].start < all[j].start
		}
		return all[i].end > all[j].end
	})
	var out []span
	cursor := 0
	for _, s := range all {
		if s.end <= cursor {
			continue
		}
		out = append(out, s)
		cursor = s.end
	}
	return out
}

// seeded is a generator that produces the same sequence on every run, so a
// failing input can be rebuilt.
func seeded(seed uint64) *rand.Rand {
	return rand.New(rand.NewPCG(seed, 0)) //nolint:gosec // G404: seeded on purpose, so a failing input can be rebuilt
}

func randomText(rng *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rng.IntN(len(alphabet))]
	}
	return string(b)
}

// The automaton against the definition, on random sets. The small alphabets
// make renderings that are prefixes, suffixes and overlaps of each other, which
// is where a failure link or an inherited match length goes wrong; the whole
// byte range makes states with enough children to take a dense row. The same
// comparison ran against the library this replaced, over 480,000 haystacks,
// before it was removed.
func TestTheAutomatonFindsWhatANaiveSearchFinds(t *testing.T) {
	everyByte := make([]byte, 256)
	for i := range everyByte {
		everyByte[i] = byte(i)
	}
	alphabets := []string{"ab", "abc", "ab\n", "abcdefgh0123", string(everyByte)}
	rng := seeded(42)
	widened := false
	for range 4000 {
		alphabet := alphabets[rng.IntN(len(alphabets))]
		count := 1 + rng.IntN(12)
		needles := make([]string, 0, count)
		all := make([]rendering, 0, count)
		for range count {
			text := randomText(rng, alphabet, 1+rng.IntN(10))
			if len(needles) > 0 && rng.IntN(4) == 0 {
				base := needles[rng.IntN(len(needles))]
				switch rng.IntN(3) {
				case 0:
					text = base[rng.IntN(len(base)):]
				case 1:
					text = base[:1+rng.IntN(len(base))]
				default:
					text = base + text
				}
			}
			needles = append(needles, text)
			all = append(all, rendering{text: text})
		}
		m := newMatcher(all)
		widened = widened || len(m.wide) > 0
		for range 8 {
			var b strings.Builder
			for range rng.IntN(12) {
				if rng.IntN(2) == 0 {
					b.WriteString(randomText(rng, alphabet, rng.IntN(6)))
					continue
				}
				needle := needles[rng.IntN(len(needles))]
				b.WriteString(needle[rng.IntN(len(needle)):])
				b.WriteString(needle[:rng.IntN(len(needle)+1)])
			}
			haystack := b.String()
			if got, want := m.find(haystack), naiveFind(needles, haystack); !reflect.DeepEqual(got, want) {
				t.Fatalf("renderings %q in %q:\n got  %v\n want %v", needles, haystack, got, want)
			}
		}
	}
	if !widened {
		t.Error("no set gave a state a dense row, so that path went unexercised")
	}
}

// A state costs 20 bytes whatever the size of the set, and only a state with
// several children costs a dense row. A multi-line key registers hundreds of
// thousands of states, so a table per state is the difference between megabytes
// and a broker the host kills.
func TestAMultiLineKeyCostsBytesPerStateNotATablePerState(t *testing.T) {
	rng := seeded(7)
	var key strings.Builder
	key.WriteString("-----BEGIN SYNTHETIC KEY-----\n")
	for range 48 {
		key.WriteString(randomText(rng, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/", 70))
		key.WriteByte('\n')
	}
	key.WriteString("-----END SYNTHETIC KEY-----\n")
	needles := renderings(key.String(), defaultPolicy())
	all := make([]rendering, 0, len(needles))
	for _, text := range needles {
		all = append(all, rendering{text: text})
	}
	m := newMatcher(all)
	if len(m.states) < 100_000 {
		t.Fatalf("the key registered %d states; the shape no longer exercises this", len(m.states))
	}
	// A row per 500 states is far more than this shape needs and far less than
	// a row per state.
	if limit := len(m.states) / 500; len(m.wide) > limit {
		t.Errorf("%d of %d states have a dense row, want at most %d",
			len(m.wide), len(m.states), limit)
	}
}
