package redact

import (
	"strconv"
	"strings"
	"testing"
)

// lines breaks text into lines of width characters.
func lines(text string, width int) string {
	var b strings.Builder
	for len(text) > width {
		b.WriteString(text[:width])
		b.WriteByte('\n')
		text = text[width:]
	}
	b.WriteString(text)
	return b.String()
}

// What a value costs is what it registers, not how long it is. Two values of
// one length: the multi-line one registers each line and a copy per separator,
// several times what the single-line one does, and it is the one refused.
func TestAValueIsLimitedByWhatItRegisters(t *testing.T) {
	needleLimit = 200_000
	t.Cleanup(func() { needleLimit = MaxNeedleBytes })

	policy := defaultPolicy()
	token := randomText(seeded(1), "abcdefghijklmnopqrstuvwxyz0123456789", 3000)
	if why := policy.Check(token); why.Refused() {
		t.Fatalf("a single-line value was refused: %s", why.Reason)
	}
	key := lines(token, 64)
	why := policy.Check(key)
	if !why.Refused() {
		t.Fatal("a multi-line value registering more than the limit was accepted")
	}
	if !why.NamesFix {
		t.Error("the refusal names its fix and does not say so")
	}
	for _, want := range []string{"renderings total", strconv.Itoa(needleLimit), "block add --path"} {
		if !strings.Contains(why.Reason, want) {
			t.Errorf("the reason does not mention %q: %s", want, why.Reason)
		}
	}
	// And a refused value is in no redactor, as a value refused for its length
	// is not.
	r := New([]Secret{{Ref: "a/key", Value: key}, {Ref: "a/token", Value: token}}, policy)
	if got := r.RedactText(token); got != "«SECRET:a/token»" {
		t.Errorf("the accepted value was not matched: %q", got)
	}
	if strings.Contains(r.RedactText(key), "a/key") {
		t.Error("the refused value was registered anyway")
	}
}

// The needle limit refuses nothing the size limit admits. These are the shapes
// that register the most per byte: every byte escaped by every encoder, in
// lines just long enough to register on their own, and no two lines alike, so
// none is registered once for several. What a value registers grows with its
// length, so an eighth of the largest value is held to an eighth of the limit.
func TestNoValueUnderTheSizeLimitReachesTheNeedleLimit(t *testing.T) {
	const scale = 8
	policy := defaultPolicy()
	rng := seeded(3)
	for name, units := range map[string][]string{
		"control characters": {"\x01", "\x02", "\x03", "\x04", "\x05", "\x06"},
		"quotes and dollars": {"'", `"`, "$", "`", `\`},
		"angle brackets":     {"<", ">", "&", "/"},
		"non-ASCII":          {"é", "ü", "ñ", "ø"},
		"astral runes":       {"😀", "😁", "😂"},
		"spaces":             {" ", "+", "%"},
		"letters":            {"a", "b", "c", "d"},
	} {
		for _, width := range []int{policy.MinLength, 64} {
			var b strings.Builder
			for b.Len()+width*len(units[0])+1 < MaxValueBytes/scale {
				for range width {
					b.WriteString(units[rng.IntN(len(units))])
				}
				b.WriteByte('\n')
			}
			value := b.String()
			needles, why := policy.eligible(value)
			if why.Refused() {
				t.Errorf("%s in lines of %d: refused: %s", name, width, why.Reason)
				continue
			}
			total := 0
			for _, needle := range needles {
				total += len(needle)
			}
			if total > MaxNeedleBytes/scale {
				t.Errorf("%s in lines of %d: %d bytes register %d, over the limit at full size",
					name, width, len(value), total)
			}
			t.Logf("%s in lines of %d: %d bytes register %d, %d per byte",
				name, width, len(value), total, total/len(value))
		}
	}
}
