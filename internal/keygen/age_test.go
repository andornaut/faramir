package keygen

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/andornaut/faramir/internal/sopstest"
)

// The identity this package writes is the only thing that opens the managed
// store, so these cover the two ways a run could destroy one: writing over it,
// and leaving it readable.

// Overwriting revokes access to every value it was a recipient for,
// retroactively and silently, so a second run reports what it found and writes
// nothing.
func TestAgeNeverClobbersAnExistingIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "age.key")

	first, created, err := Age(path)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("the first call reported the file was already there")
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	second, created, err := Age(path)
	if err != nil {
		t.Fatal(err)
	}
	if created {
		t.Error("a second call reported that it minted a key")
	}
	if second != first {
		t.Errorf("recipient = %q, want the existing %q", second, first)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Error("THE IDENTITY WAS REWRITTEN: every value encrypted to the old one is lost")
	}
}

// 0400 from the open, not the umask, which would depend on the shell the
// install was run from.
func TestAgeWritesTheKeyReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "age.key")
	if _, _, err := Age(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o400 {
		t.Errorf("mode is %o, want 400", got)
	}
}

// An error rather than a key written nowhere, which would leave the keeper with
// no key and the report saying one was made.
func TestAgeReportsAnUnwritablePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent", "age.key")
	if _, created, err := Age(path); err == nil {
		t.Errorf("Generate reported created=%v and no error for %s", created, path)
	}
}

// The contract between minting a key and writing it into the sops creation
// rule.
func TestTheRecipientReadsBackFromTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "age.key")
	minted, _, err := Age(path)
	if err != nil {
		t.Fatal(err)
	}
	read, err := AgeRecipient(path)
	if err != nil {
		t.Fatal(err)
	}
	if read != minted {
		t.Errorf("Recipient = %q, want the minted %q", read, minted)
	}
	if !strings.HasPrefix(read, "age1pq1") {
		t.Errorf("recipient %q is not a hybrid age recipient", read)
	}
}

// The two halves sit in the same file, and a pattern matching the identity line
// would put key material into the .sops.yaml install writes.
func TestRecipientReturnsThePublicHalfOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "age.key")
	if _, _, err := Age(path); err != nil {
		t.Fatal(err)
	}
	read, err := AgeRecipient(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read, "AGE-SECRET-KEY") {
		t.Errorf("KEY MATERIAL RETURNED AS A RECIPIENT: %q", read)
	}
}

// The last match wins, so a file with more than one entry resolves
// deterministically.
func TestRecipientTakesTheLast(t *testing.T) {
	first, err := age.GenerateX25519Identity() //nolint:staticcheck // Generate an identity from an existing classic install.
	if err != nil {
		t.Fatal(err)
	}
	second, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "keys.txt")
	if err := os.WriteFile(path, []byte(formatAge(first, first.Recipient().String())+second.String()+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}

	read, err := AgeRecipient(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := second.Recipient().String(); read != want {
		t.Errorf("Recipient = %q, want the last entry %q", read, want)
	}
}

// Named, not reported as an empty recipient, which would reach the creation rule
// as a rule addressed to nobody.
func TestRecipientNamesAFileWithNoKeyInIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(path, []byte("# nothing here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := AgeRecipient(path)
	if err == nil {
		t.Fatal("a file holding no recipient was accepted")
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("the error does not name the file: %v", err)
	}
}

// A refusal quotes what it was given, and what it was given can be a whole key
// file: the parsers below quote it too, so an unbounded message is as long as
// the paste. A hundred kilobytes of refusal buries the sentence that says what
// to do.
func TestARefusalDoesNotEchoTheWholePaste(t *testing.T) {
	huge := "age1" + strings.Repeat("q", 100_000)
	err := ValidateRecipient(huge)
	if err == nil {
		t.Fatal("accepted")
	}
	if len(err.Error()) > 4*maxRefusalBytes {
		t.Errorf("the refusal is %d bytes for a %d-byte paste", len(err.Error()), len(huge))
	}
	// Still says what was wrong and that it was cut.
	if !strings.Contains(err.Error(), "not an age recipient") {
		t.Errorf("the refusal no longer says what was wrong: %.120s", err)
	}
	if !strings.Contains(err.Error(), "more bytes") {
		t.Errorf("the refusal does not say it was cut: %.120s", err)
	}
}

// .sops.yaml is written once, kept, and 0644 by design. Everything below is a
// string that must never reach it, or one that must.
func TestValidateRecipient(t *testing.T) {
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // Exercise a classic recipient.
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		recipient string
		ok        bool
		says      string
	}{
		{name: "a minted recipient", recipient: id.Recipient().String(), ok: true},
		{
			name: "an ssh public key", ok: true,
			recipient: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE7mQ0TawUvfWHLeaoBg0q1So2tY3VIpiGMzBGsDbOZi operator@host",
		},
		{
			// On its shape: only the plugin binary can parse one, and requiring
			// it here would refuse a recipient sops would take.
			name: "an age plugin recipient", ok: true,
			recipient: "age1yubikey1q2c94wdful8xa9dqe4qy5ldu2s6ct2zkweqhq5c2f3sk6zmr5rqvqm2dxqz",
		},
		{
			// The one that matters: both halves sit adjacent in one file.
			name: "the private half", recipient: id.String(),
			says: "private half",
		},
		{
			name: "a path to a key file", recipient: "/home/operator/.age/key.txt",
			says: "unknown recipient type",
		},
		{
			name: "a mistyped recipient", recipient: id.Recipient().String() + "x",
			says: "not an age recipient",
		},
		{
			// One item of a YAML list, so a line break makes what follows YAML
			// of its own.
			name:      "a recipient carrying a line break",
			recipient: id.Recipient().String() + "\n          - " + id.String(),
			says:      "line break",
		},
		{name: "nothing at all", recipient: "", says: "empty"},
		{
			// An identity is pasted with the file around it more often than on
			// its own, and the line-break refusal answered that with a note
			// about YAML while the dangerous half went unnamed.
			name: "an identity file pasted whole",
			recipient: "# created: 2026-01-01T00:00:00Z\n# public key: " +
				id.Recipient().String() + "\n" + id.String(),
			says: "private half",
		},
		{
			// The same slip with an ssh key, which is the other half people
			// have lying about. Refused for the reason that matters rather
			// than for carrying a newline.
			name: "an ssh private key",
			recipient: "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
				"b3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----",
			says: "private key, not a recipient",
		},
		{
			// A PEM that is not a key is nothing to warn about: it falls
			// through to the ordinary refusals.
			name:      "a certificate",
			recipient: "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
			says:      "line break",
		},
		{
			// An ssh comment naming one of these is still a valid recipient: the
			// check is by line, not by substring.
			name: "an ssh key whose comment names an identity", ok: true,
			recipient: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE7mQ0TawUvfWHLeaoBg0q1So2tY3VIpiGMzBGsDbOZi " +
				"AGE-SECRET-KEY-backup@host",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateRecipient(tc.recipient)
			if tc.ok {
				if err != nil {
					t.Fatalf("ValidateRecipient(%q) = %v, want it accepted", tc.recipient, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("ValidateRecipient(%q) = nil: it would be written to a "+
					"world-readable file and kept there", tc.recipient)
			}
			if !strings.Contains(err.Error(), tc.says) {
				t.Errorf("error does not say %q: %v", tc.says, err)
			}
		})
	}
}

// Errors are printed, logged and pasted into issues, so a refusal that repeats
// the key back has published it.
func TestValidateRecipientDoesNotEchoAPrivateKey(t *testing.T) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	err = ValidateRecipient(id.String())
	if err == nil {
		t.Fatal("a private key was accepted as a recipient")
	}
	if strings.Contains(err.Error(), "AGE-SECRET-KEY") {
		t.Errorf("KEY MATERIAL IN THE ERROR: %v", err)
	}
}

// A caller whose file already holds a private key has a key to rotate, and asks
// errors.Is rather than reading the message.
func TestAPrivateHalfIsTellableApart(t *testing.T) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{id.String(),
		"-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----"} {
		if err := ValidateRecipient(s); !errors.Is(err, ErrPrivateHalf) {
			t.Errorf("a private key is not ErrPrivateHalf: %v", err)
		}
	}
	if err := ValidateRecipient("not-a-key"); errors.Is(err, ErrPrivateHalf) {
		t.Errorf("an unknown recipient reads as a private key: %v", err)
	}
}

func TestAgeReusesAClassicIdentity(t *testing.T) {
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // Simulate a pre-upgrade install.
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "age.key")
	before := id.String() + "\n"
	if err := os.WriteFile(path, []byte(before), 0o400); err != nil {
		t.Fatal(err)
	}
	recipient, created, err := Age(path)
	if err != nil || created || recipient != id.Recipient().String() {
		t.Fatalf("existing classic identity: created = %v, correct recipient = %v, err = %v",
			created, recipient == id.Recipient().String(), err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != before {
		t.Fatal("an existing classic identity was changed")
	}
}

func TestSopsReadsAStoreSealedToTheFreshHybridKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "age.key")
	recipient, created, err := Age(path)
	if err != nil || !created || !strings.HasPrefix(recipient, "age1pq1") {
		t.Fatalf("mint hybrid keeper key: created = %v, err = %v", created, err)
	}
	store := filepath.Join(dir, "store.sops.yml")
	sopstest.WriteEncrypted(t, store, recipient, sopstest.Branch{{Key: "value", Value: "fixture"}})

	// Reopen the keeper identity from disk as init does on rerun. SOPS runs
	// in a new process with only the identity file to open the ciphertext.
	reused, created, err := Age(path)
	if err != nil || created || reused != recipient {
		t.Fatalf("reuse hybrid keeper key: created = %v, err = %v", created, err)
	}
	argv := sopstest.DecryptCommand(t)
	argv[len(argv)-1] = store
	cmd := exec.CommandContext(t.Context(), argv[0], argv[1:]...)
	cmd.Env = []string{"HOME=" + dir, "SOPS_AGE_KEY_FILE=" + path}
	out, err := cmd.Output()
	if err != nil || !strings.Contains(string(out), "\"fixture\"") {
		t.Fatalf("SOPS did not recover the fixture: %v", err)
	}
}
