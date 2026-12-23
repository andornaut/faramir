package redact

import (
	"encoding/base64"
	"strings"
	"testing"
)

// An HTTP Basic header is base64 of "user:value", so the value's own encoding
// appears nowhere in it and where the value starts depends on the user name.
// Six lengths cover each of the three alignments twice. A value of 20, 21 and
// 22 bytes covers each way its last characters can fall, and the trailing
// bytes cover a value that does not end the input.
func TestAValueInsideABasicHeaderIsRedacted(t *testing.T) {
	for _, value := range []string{"synthetic-value-0123", "synthetic-value-0123x", "synthetic-value-0123xy"} {
		for userLen := 1; userLen <= 6; userLen++ {
			for _, trailing := range []string{"", "\n", ":more"} {
				for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding} {
					user := strings.Repeat("u", userLen)
					header := "Authorization: Basic " + enc.EncodeToString([]byte(user+":"+value+trailing)) + "\r\n"
					r := New([]Secret{{Ref: "api/key", Value: value}}, defaultPolicy())
					whole := r.RedactText(header)
					assertValueGone(t, "whole", whole, value, userLen, trailing)

					// And split at every offset, which is where a stream cuts it.
					for cut := 1; cut < len(header); cut++ {
						s := New([]Secret{{Ref: "api/key", Value: value}}, defaultPolicy())
						got := s.Feed(header[:cut]) + s.Feed(header[cut:]) + s.Flush()
						if got != whole {
							t.Fatalf("user of %d, trailing %q, cut at %d:\n got  %q\n want %q",
								userLen, trailing, cut, got, whole)
						}
					}
				}
			}
		}
	}
}

// assertValueGone decodes what is left around the token and requires that no
// four consecutive bytes of the value survive: the characters beside the token
// may still carry a few bits of its first and last byte, and nothing more.
func assertValueGone(t *testing.T, how, out, value string, userLen int, trailing string) {
	t.Helper()
	if !strings.Contains(out, "«SECRET:api/key»") {
		t.Fatalf("%s, user of %d, trailing %q: no token in %q", how, userLen, trailing, out)
	}
	body := strings.TrimSpace(strings.TrimPrefix(out, "Authorization: Basic "))
	for piece := range strings.SplitSeq(body, "«SECRET:api/key»") {
		piece = strings.TrimRight(piece, "=")
		// Every alignment of what is left, since the token replaced a run that
		// need not be a whole number of groups.
		for skip := range 4 {
			if skip > len(piece) {
				break
			}
			rest := piece[skip:]
			rest = rest[:len(rest)/4*4]
			for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
				decoded, err := enc.DecodeString(rest)
				if err != nil {
					continue
				}
				for at := 0; at+4 <= len(value); at++ {
					if strings.Contains(string(decoded), value[at:at+4]) {
						t.Fatalf("%s, user of %d, trailing %q: %q of the value survives in %q",
							how, userLen, trailing, value[at:at+4], out)
					}
				}
			}
		}
	}
}

// A trimmed rendering is held to the length a value is. The shortest value the
// default policy admits is 8 bytes, and each of its three alignments keeps 10
// characters, which is 60 of its 64 bits. No alignment of any value is shorter
// than the value, so one that cleared min_length registers nothing under it.
func TestATrimmedRenderingIsNeverShorterThanAValueMayBe(t *testing.T) {
	for needle := range base64Embedded("8-bytes!") {
		if len(needle) != 10 {
			t.Errorf("%q is %d characters, want 10", needle, len(needle))
		}
	}
	for size := 2; size <= 64; size++ {
		for needle := range base64Embedded(strings.Repeat("v", size)) {
			if len(needle) < size {
				t.Errorf("a value of %d bytes has an alignment of %d characters", size, len(needle))
			}
		}
	}
	// And the floor is applied to the rendering itself, not taken from that
	// arithmetic: under a floor above what the alignments keep, none registers.
	above := EligibilityPolicy{MinLength: 11}
	for needle := range base64Embedded("8-bytes!") {
		if variants("8-bytes!", above)[needle] {
			t.Errorf("%q is under a floor of %d and was registered", needle, above.MinLength)
		}
	}
}
