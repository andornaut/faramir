package guard

import (
	"strings"
	"testing"
)

func TestTheMatchedNoteDropsTheDelimiterTheRuleConsumed(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{`~/.ssh/id_rsa"`, `~/.ssh/id_rsa`},
		{`~/.ssh/id_rsa'`, `~/.ssh/id_rsa`},
		{`~/.ssh/id_rsa `, `~/.ssh/id_rsa`},
		{`~/.ssh/id_rsa;`, `~/.ssh/id_rsa`},
		{`~/.ssh/id_rsa&`, `~/.ssh/id_rsa`},
		{`~/.ssh/id_rsa|`, `~/.ssh/id_rsa`},
		{`~/.ssh/id_rsa)`, `~/.ssh/id_rsa`},
		{`~/.ssh/id_rsa") ;`, `~/.ssh/id_rsa`},
		{"~/.ssh/id_rsa\n", `~/.ssh/id_rsa`},
		{`cat ~/.ssh/id_rsa"`, `cat ~/.ssh/id_rsa`},
		// A quote the text opens is part of what was matched.
		{`"~/.ssh/id_rsa"`, `"~/.ssh/id_rsa"`},
		{`'~/.ssh/id_rsa'`, `'~/.ssh/id_rsa'`},
		{`cat "~/my keys/id_rsa" `, `cat "~/my keys/id_rsa"`},
		{`~/.ssh/id_rsa`, `~/.ssh/id_rsa`},
		{`op read`, `op read`},
	} {
		if got := (commandMatch{text: tc.text}).matchedNote(); got != tc.want {
			t.Errorf("matchedNote(%q) = %q, want %q", tc.text, got, tc.want)
		}
	}
}

// Text that is all delimiter leaves nothing to show, so the rule is named.
func TestAMatchOfDelimitersAloneNamesThePattern(t *testing.T) {
	note := commandMatch{text: `" ;`, pattern: "some-rule"}.matchedNote()
	if note != "deny pattern some-rule" {
		t.Errorf("matchedNote = %q", note)
	}
}

// The note is display only: the command is still refused, and the quote the
// rule consumed is not shown.
func TestAQuotedMentionShowsThePathWithoutItsClosingQuote(t *testing.T) {
	secret := blockOneFileUnderTheHome(t)
	for _, command := range []string{
		`echo "the key is ` + secret + `"`,
		`echo 'the key is ` + secret + `'`,
		`(cat ` + secret + `)`,
		`cat ` + secret + `; ls`,
	} {
		match, refused := matchCommand(command)
		if !refused {
			t.Fatalf("a command naming a declared path was allowed: %s", command)
		}
		if denial := match.denial(); !strings.HasSuffix(denial, secret) {
			t.Errorf("the matched line does not end at the path: %q", denial)
		}
	}
}
