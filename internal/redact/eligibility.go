package redact

// Eligibility: stage 3 of the pipeline documented on Package redact. A value
// too short to search for would match everywhere and eat the output, so it is
// refused rather than redacted badly.

import (
	"fmt"
	"strings"
)

// EligibilityPolicy is the one property of a value this decides: whether it is
// long enough to search output for.
//
// Length only: no distinct-character count and no entropy floor, neither being
// the strength check it reads as ("password" clears both). A short value
// matches inside ordinary words, so redacting it blanks unrelated output; a
// long low-entropy value such as "aaaaaaaa" mangles the operator's output
// rather than letting a value escape.
type EligibilityPolicy struct {
	MinLength int
}

// MaxValueBytes is the largest value the broker will hold, in bytes of the
// value itself. It stays under the kernel's own bound: Linux caps one
// environment variable at MAX_ARG_STRLEN, 128 KiB including the name and the
// "=", so a value at or over that can never be injected into a command at all.
//
// 16 KiB is above every credential this is for: an SSH private key, a TLS
// chain, a kubeconfig with its embedded CAs, any API token. A credential larger
// than this is a file rather than a value: a blocked path (`faramir block add`)
// refuses it to the agent's file tools while a brokered command may still read
// it, which is the arrangement for a credential faramir should not be holding.
// `faramir link` is not the way around it, a linked value entering the same
// automaton.
//
// It is not what bounds memory. A value's cost is what it registers, which
// MaxNeedleBytes counts.
const MaxValueBytes = 16 << 10

// MaxNeedleBytes is the most one value may register: the bytes of every
// rendering of it, which is what the automaton and the token table are sized
// by, at about 21 bytes of the broker's memory per byte registered.
//
// The length of a value does not say what it registers. A single-line token
// registers about 13 bytes per byte of value. A multi-line one registers each
// line, and the whole value once per separator a shell or a formatter puts
// between the lines, in every encoding: about 160 bytes per byte for a PEM.
//
// 16 MiB is 1024 bytes per byte of the largest value MaxValueBytes admits. No
// shape found registers a quarter of that, so this refuses nothing the size
// limit admits; TestNoValueUnderTheSizeLimitReachesTheNeedleLimit holds the
// shapes that come closest. It bounds one value at about 340 MB.
const MaxNeedleBytes = 16 << 20

// needleLimit is MaxNeedleBytes, as a variable so a test can lower it.
var needleLimit = MaxNeedleBytes

// Refusal is why a value may not be redacted, and the zero value where it may.
type Refusal struct {
	// Reason is "" for a value that may be redacted.
	Reason string
	// NamesFix is set where Reason ends in its own fix, so a caller that
	// otherwise appends one leaves it off.
	NamesFix bool
}

// Refused reports whether the value may not be redacted.
func (r Refusal) Refused() bool { return r.Reason != "" }

// Check is whether the value may be redacted, and why not where it may not.
func (p EligibilityPolicy) Check(value string) Refusal {
	_, why := p.eligible(value)
	return why
}

// eligible is the renderings a value registers, or why it registers none.
func (p EligibilityPolicy) eligible(value string) ([]string, Refusal) {
	if why := p.shape(value); why.Refused() {
		return nil, why
	}
	needles := renderings(value, p)
	total := 0
	for _, needle := range needles {
		total += len(needle)
	}
	if total > needleLimit {
		return nil, Refusal{Reason: fmt.Sprintf("its renderings total %d bytes; the "+
			"limit is %d. Block the file instead with `sudo faramir block add --path`",
			total, needleLimit), NamesFix: true}
	}
	return needles, Refusal{}
}

// shape is whether one string may be searched for: the test a value meets
// before its renderings are counted, and the whole test for a rendering built
// from part of a value, such as one line of it.
func (p EligibilityPolicy) shape(value string) Refusal {
	if len([]rune(value)) < p.MinLength {
		return Refusal{Reason: fmt.Sprintf("shorter than %d characters", p.MinLength)}
	}
	if len(value) >= MaxValueBytes {
		// A file this size is one to block rather than hold.
		return Refusal{Reason: fmt.Sprintf("%d bytes; the limit is %d. Block the file "+
			"instead with `sudo faramir block add --path`", len(value), MaxValueBytes),
			NamesFix: true}
	}
	// A value that is faramir's own token, guillemets and all. The redactor
	// emits that shape for another ref, so a stored token in output cannot be
	// told from a token the redactor wrote, and wherever it is matched it is
	// re-wrapped: the output would carry this ref's token instead of the one it
	// held. Refused the way a short value is, being a value the redactor
	// cannot represent rather than one it will not hold. No real credential is
	// this shape; it is faramir's reserved output format.
	if strings.HasPrefix(value, tokenOpen) && strings.HasSuffix(value, tokenClose) {
		return Refusal{Reason: "is shaped like faramir's own " + tokenOpen + "…" +
			tokenClose + " token, which the redactor emits and would re-wrap"}
	}
	return Refusal{}
}

// The delimiters of the token a secret is replaced with. Named so Check refuses
// exactly the shape TokenFor produces.
const (
	tokenOpen  = "«SECRET:"
	tokenClose = "»"
)

// TokenFor is the placeholder a secret is replaced with, stable across turns
// and processes so the model can reason about a value without seeing it.
func TokenFor(ref string) string { return tokenOpen + ref + tokenClose }
