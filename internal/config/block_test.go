package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/termsafe"
)

// Every refusal names the entry and says what to write instead, a config being
// something an operator fixes by hand.
func TestBlockedPathValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want string
	}{
		"no path":      {`[[secret.block]]`, "path or command is required"},
		"empty path":   {"[[secret.block]]\npath = \"\"", "path or command is required"},
		"relative":     {"[[secret.block]]\npath = \"etc/luks.key\"", "is relative"},
		"a home":       {"[[secret.block]]\npath = \"~/.ssh/id_ed25519\"", "starts with ~"},
		"not cleaned":  {"[[secret.block]]\npath = \"/etc/./luks.key\"", "shortest form"},
		"a trailing /": {"[[secret.block]]\npath = \"/home/op/.ssh/\"", "shortest form"},
		"the whole fs": {"[[secret.block]]\npath = \"/\"", "every file on the host"},
		"an unknown key": {"[[secret.block]]\npath = \"/a/b\"\ntype = \"text\"",
			"unknown key(s): type"},
		"two of one path": {"[[secret.block]]\npath = \"/a/b\"\n\n[[secret.block]]\npath = \"/a/b\"",
			"more than one entry"},
		"not a table": {"[secret]\nblock = \"/a/b\"", "expected [[secret.block]] tables"},
		"both forms": {"[[secret.block]]\npath = \"/a/b\"\ncommand = \"op read\"",
			"Write one entry for each"},
		"derived_from on a command": {"[[secret.block]]\ncommand = \"op read\"\n" +
			"derived_from = \"/home/op/.app.json\"", "applies to a path entry only"},
		"derived_from naming its own path": {"[[secret.block]]\npath = \"/a/b\"\n" +
			"derived_from = \"/a/b\"", "names the entry's own path"},
		"a relative derived_from": {"[[secret.block]]\npath = \"/a/b\"\n" +
			"derived_from = \"op/.app.json\"", "derived_from"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := load(t, minimal+"\n"+tc.body+"\n")
			if err == nil {
				t.Fatalf("loaded, want a refusal naming %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error is %q, want it to name %q", err, tc.want)
			}
		})
	}
}

// The suggested spelling has to be one the loader then accepts, or the refusal
// sends the operator round again.
func TestTheCleanedPathARefusalSuggestsIsAccepted(t *testing.T) {
	_, err := load(t, minimal+"\n[[secret.block]]\npath = \"/home/op/.ssh/\"\n")
	if err == nil {
		t.Fatal("a trailing slash loaded")
	}
	if !strings.Contains(err.Error(), `"/home/op/.ssh"`) {
		t.Fatalf("the refusal does not name the spelling to use: %v", err)
	}
	if _, err := load(t, minimal+"\n[[secret.block]]\npath = \"/home/op/.ssh\"\n"); err != nil {
		t.Errorf("the spelling it suggested is refused too: %v", err)
	}
}

// BaseBlocked is what a command about to rewrite config.toml reads first, so a
// re-run keeps the entries rather than erasing them.
func TestBaseRefusedReadsTheEntriesBack(t *testing.T) {
	path := writeBase(t, minimal+`
[[secret.block]]
path = "/etc/luks/volume.key"
`)
	refused, err := BaseBlocked(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(refused) != 1 || refused[0].Path != "/etc/luks/volume.key" {
		t.Fatalf("BaseBlocked = %+v", refused)
	}
}

// A first install has no file, which is not an error: there is nothing to keep.
func TestBaseRefusedOnAFileThatIsNotThere(t *testing.T) {
	refused, err := BaseBlocked(t.TempDir() + "/config.toml")
	if err != nil {
		t.Fatalf("a first install reported an error: %v", err)
	}
	if len(refused) != 0 {
		t.Fatalf("BaseBlocked = %+v, want nothing", refused)
	}
}

// A wildcard in a path entry is refused, because it is matched as written. The
// rule it would render refuses a command typing that same pattern and leaves
// every file the pattern names readable, which is the shape of a rule that
// covers nothing and reads like one that covers everything.
func TestAWildcardInAPathEntryIsRefused(t *testing.T) {
	for _, path := range []string{
		"/srv/keys/*.key",
		"/srv/keys/*",
		"/srv/*/id_rsa",
		"/srv/keys/id_rs?",
		"/srv/keys/id_[r]sa",
	} {
		err := ValidateBlocked(BlockedPath{Path: path})
		if err == nil {
			t.Errorf("%s was accepted, and it protects none of the files it names", path)
			continue
		}
		// The refusal has to say what to write instead: an operator who reached
		// for a pattern wants the set, and the directory is how to have it.
		if !strings.Contains(err.Error(), "directory") {
			t.Errorf("%s: the refusal does not say to name the directory: %v", path, err)
		}
	}
}

// An ordinary path is untouched by the check. A rule that refused a bracket
// wherever it appeared would refuse paths that are simply spelled that way.
func TestAnOrdinaryPathIsStillAccepted(t *testing.T) {
	for _, path := range []string{
		"/srv/keys/server.key",
		"/home/op/.ssh",
		"/tmp/a b",
		"/srv/keys-2024/id_rsa",
	} {
		if err := ValidateBlocked(BlockedPath{Path: path}); err != nil {
			t.Errorf("%s was refused: %v", path, err)
		}
	}
}

func TestBlockedCommandWordLengthCountsCharacters(t *testing.T) {
	for _, tc := range []struct {
		command string
		wantErr bool
	}{
		{command: "x read", wantErr: true},
		{command: "é read", wantErr: true},
		{command: "🙂 read", wantErr: true},
		{command: "éé read", wantErr: false},
		{command: "op read", wantErr: false},
	} {
		t.Run(tc.command, func(t *testing.T) {
			err := ValidateBlocked(BlockedPath{Command: tc.command})
			if tc.wantErr && err == nil {
				t.Fatal("a single-character word was accepted")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("an ordinary command was refused: %v", err)
			}
			if tc.wantErr && !strings.Contains(err.Error(), "single-character word") {
				t.Errorf("refusal is %q, want it to name the single-character word", err)
			}
		})
	}
}

// Every entry form, written into a config.toml and read back out of it.
//
// The boundary the rest of the suite does not cross. Tests that build a
// BlockedPath in Go exercise everything downstream of the loader and nothing
// in it, so a key missing from blockKeys, a loader that drops a field, or a
// template writing the wrong key name is invisible to all of them. "command"
// was absent from blockKeys for as long as the form existed, and every test
// covering it was green.
func TestEveryBlockedFormRoundTrips(t *testing.T) {
	for _, tc := range []struct {
		form  string
		entry string
		want  BlockedPath
	}{
		{"path", `path = "/etc/luks/volume.key"`, BlockedPath{Path: "/etc/luks/volume.key"}},
		{"directory path", `path = "/home/op/.ssh"`, BlockedPath{Path: "/home/op/.ssh"}},
		{"command", `command = "op read"`, BlockedPath{Command: "op read"}},
		{"command with a flag", `command = "sops -d"`, BlockedPath{Command: "sops -d"}},
		{"a derived path", "path = \"/home/op/dotfiles/app.json\"\n" +
			"derived_from = \"/home/op/.app.json\"",
			BlockedPath{Path: "/home/op/dotfiles/app.json", DerivedFrom: "/home/op/.app.json"}},
	} {
		t.Run(tc.form, func(t *testing.T) {
			cfg, err := load(t, minimal+"\n[[secret.block]]\n"+tc.entry+"\n")
			if err != nil {
				t.Fatalf("a %s entry did not load: %v", tc.form, err)
			}
			if len(cfg.Secret.Blocked) != 1 {
				t.Fatalf("loaded %d entries, want one", len(cfg.Secret.Blocked))
			}
			if got := cfg.Secret.Blocked[0]; got != tc.want {
				t.Errorf("loaded %+v, want %+v", got, tc.want)
			}
			// And what a message or a listing shows for it.
			if got, want := cfg.Secret.Blocked[0].Blocks(), tc.want.Path+tc.want.Command; got != want {
				t.Errorf("Blocks() = %q, want %q", got, want)
			}
		})
	}
}

// The same for a link, which has four keys and the same exposure.
func TestEveryLinkFieldRoundTrips(t *testing.T) {
	cfg, err := load(t, minimal+`
[[secret.link]]
ref = "gh/token"
path = "/home/op/.config/gh/hosts.yml"
type = "yaml"
key = "github.com/oauth_token"
`)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Secret.Links) != 1 {
		t.Fatalf("loaded %d links, want one", len(cfg.Secret.Links))
	}
	want := Link{
		Ref:  "gh/token",
		Path: "/home/op/.config/gh/hosts.yml",
		Type: "yaml",
		Key:  "github.com/oauth_token",
	}
	if got := cfg.Secret.Links[0]; got != want {
		t.Errorf("loaded %+v, want %+v", got, want)
	}
}

// A rendered deny rule is one line of a generated file, and the entry is
// interpolated into it. A newline in an entry splits it into two fragments that
// do not compile, and a pattern that does not compile is skipped, so the rules
// protecting the install go with it.
//
// Every rune a terminal acts on is refused, because a listing prints an entry
// back. The C1 block is included: U+009B is the single-character form of the
// introducer ESC "[" begins.
func TestNoRuneATerminalActsOnSurvivesValidation(t *testing.T) {
	for r := rune(0); r <= 0x9f; r++ {
		if !termsafe.Actionable(r) {
			continue
		}
		for _, blocked := range []BlockedPath{
			{Path: "/tmp/aa" + string(r) + "bb"},
			{Command: "op" + string(r) + "read here"},
		} {
			if err := ValidateBlocked(blocked); err == nil {
				t.Errorf("%q was accepted", fmt.Sprintf("%+v", blocked))
			}
		}
	}
}

// The refusal has to say which byte and where: an entry pasted from somewhere
// else carries one that prints as nothing, so a message naming only the entry
// reads as a refusal of text that looks fine.
func TestTheControlRefusalNamesTheByte(t *testing.T) {
	err := ValidateBlocked(BlockedPath{Path: "/tmp/aaa\nbbb"})
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{`\n`, "offset 8"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal does not name %s: %v", want, err)
		}
	}
}

// A byte that is not valid UTF-8 renders a rule Go's regexp refuses, and the
// hook skips a rule it cannot compile: the entry would be listed and refuse
// nothing. Refused where it is written, as the controls are.
func TestAByteThatIsNotValidUTF8IsRefused(t *testing.T) {
	err := ValidateBlocked(BlockedPath{Path: "/home/op/na\xefve"})
	if err == nil {
		t.Fatal("a path carrying an invalid byte was accepted")
	}
	if !strings.Contains(err.Error(), "not valid UTF-8") {
		t.Errorf("the refusal does not say why: %v", err)
	}
	// And the multi-byte path that is valid is still ordinary.
	if err := ValidateBlocked(BlockedPath{Path: "/home/op/na\u00efve"}); err != nil {
		t.Errorf("a valid multi-byte path was refused: %v", err)
	}
}
