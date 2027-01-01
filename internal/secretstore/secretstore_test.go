package secretstore

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/keepertest"
	"github.com/andornaut/faramir/internal/redact"
	"github.com/andornaut/faramir/internal/sockutil"
)

// newStore configures a store against a stand-in keeper, both given the same
// file list: the store does not stat those files itself.
func newStore(t *testing.T, fake *keepertest.Keeper, files ...string) *Store {
	t.Helper()
	atInterval(t, 0)
	fake.SetFiles(files)
	return New(
		config.SecretConfig{Patterns: files, MinLength: 8},
		config.KeeperConfig{SocketPath: fake.Path},
	)
}

// atInterval holds config.MinRefreshSec for one test, the way the other limits
// no config key reaches are narrowed. Zero is no gate at all, which the file
// could never say and which most of these tests want: they drive Reload and
// RefreshIfStale by hand and the wall clock is not what they are testing.
func atInterval(t *testing.T, seconds int) {
	t.Helper()
	was := config.MinRefreshSec
	config.MinRefreshSec = seconds
	t.Cleanup(func() { config.MinRefreshSec = was })
}

// -- the load gate ----------------------------------------------------------

func TestARedactableValueIsLoaded(t *testing.T) {
	k := keepertest.New(t, map[string]string{"a/b": "hunter2-correct-horse"})
	s := newStore(t, k)
	s.Reload()

	got, err := s.Snapshot().Value("a/b")
	if err != nil {
		t.Fatal(err)
	}
	if got != "hunter2-correct-horse" {
		t.Errorf("value = %q", got)
	}
	if refs := s.Refs(); len(refs) != 1 || refs[0] != "a/b" {
		t.Errorf("refs = %v", refs)
	}
}

func TestAShortValueIsRefused(t *testing.T) {
	k := keepertest.New(t, map[string]string{"tiny": "abc"})
	s := newStore(t, k)
	s.Reload()

	if refs := s.Refs(); len(refs) != 0 {
		t.Errorf("a short value was listed: %v", refs)
	}
	_, err := s.Snapshot().Value("tiny")
	if err == nil {
		t.Fatal("a short value was injectable")
	}
	if !strings.Contains(err.Error(), "refused at load") {
		t.Errorf("message = %q", err.Error())
	}
	if !strings.Contains(err.Error(), "vault edit") {
		t.Errorf("a short value's refusal names no fix: %q", err.Error())
	}
}

// One fix per refusal: a value too large to hold carries its own, blocking the
// file, and editing the value is not it.
func TestAnOversizedValueCarriesOneFix(t *testing.T) {
	k := keepertest.New(t, map[string]string{"huge": strings.Repeat("x", redact.MaxValueBytes)})
	s := newStore(t, k)
	s.Reload()

	_, err := s.Snapshot().Value("huge")
	if err == nil {
		t.Fatal("an oversized value was injectable")
	}
	if !strings.Contains(err.Error(), "block add --path") || strings.Contains(err.Error(), "vault edit") {
		t.Errorf("message = %q, want the block hint and no other", err.Error())
	}
}

// A value long enough to redact is carried whatever it looks like. The store
// refuses what it cannot cover, not what it disapproves of: a weak credential
// is the operator's to fix, and refusing to serve one would leave a project
// with no value where it expected one and nothing this end could do about it.
func TestALowEntropyValueIsCarried(t *testing.T) {
	k := keepertest.New(t, map[string]string{"flat": "abababababababab"})
	s := newStore(t, k)
	s.Reload()
	if _, err := s.Snapshot().Value("flat"); err != nil {
		t.Fatalf("a long but low-entropy value was refused: %v", err)
	}
}

// A refused ref must not read as a typo.
func TestAnUnknownRefIsNotReportedAsRefused(t *testing.T) {
	k := keepertest.New(t, map[string]string{"a/b": "hunter2-correct-horse"})
	s := newStore(t, k)
	s.Reload()

	_, err := s.Snapshot().Value("nope")
	if err == nil {
		t.Fatal("an unknown ref resolved")
	}
	if !strings.Contains(err.Error(), "unknown secret ref") {
		t.Errorf("message = %q", err.Error())
	}
	if strings.Contains(err.Error(), "refused at load") {
		t.Error("an unknown ref was reported as refused")
	}
}

// A value that is never tokenized is worth targeting, so the agent-facing
// summary does not name it.
func TestTheAgentFacingSummaryDoesNotNameThem(t *testing.T) {
	k := keepertest.New(t, map[string]string{
		"good": "hunter2-correct-horse", "tiny": "abc",
	})
	s := newStore(t, k)
	s.Reload()

	body, err := json.Marshal(s.Describe())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "tiny") {
		t.Errorf("the agent-facing summary named a refused ref: %s", body)
	}
	if strings.Contains(string(body), "not_redactable") {
		t.Errorf("the agent-facing summary carried the refusal list: %s", body)
	}
}

func TestTheOperatorSummaryNamesThemAndTheReason(t *testing.T) {
	k := keepertest.New(t, map[string]string{"tiny": "abc"})
	s := newStore(t, k)
	s.Reload()

	refused := s.DescribeForOperator().NotRedactable
	reason, ok := refused["tiny"]
	if !ok {
		t.Fatalf("tiny not named: %v", refused)
	}
	if !strings.Contains(reason, "shorter than") {
		t.Errorf("reason = %q", reason)
	}
}

func TestARefusalDoesNotSurviveAReloadThatFixesIt(t *testing.T) {
	k := keepertest.New(t, map[string]string{"x": "abc"})
	s := newStore(t, k)
	s.Reload()
	if _, err := s.Snapshot().Value("x"); err == nil {
		t.Fatal("the short value was injectable")
	}

	k.SetValues(map[string]string{"x": "hunter2-correct-horse"})
	s.Reload()
	if _, err := s.Snapshot().Value("x"); err != nil {
		t.Fatalf("the lengthened value is still refused: %v", err)
	}
	refused := s.DescribeForOperator().NotRedactable
	if len(refused) != 0 {
		t.Errorf("the stale refusal survived: %v", refused)
	}
}

// An empty value set redacts nothing, so a brief outage keeps the old one.
func TestAnUnreachableKeeperKeepsThePreviousValueSet(t *testing.T) {
	k := keepertest.New(t, map[string]string{"a/b": "hunter2-correct-horse"})
	s := newStore(t, k)
	s.Reload()

	_ = k.Listener.Close()
	s.Reload()

	if got, err := s.Snapshot().Value("a/b"); err != nil || got != "hunter2-correct-horse" {
		t.Errorf("the value set was dropped: %q %v", got, err)
	}
	if len(s.LoadErrors()) == 0 {
		t.Error("the failure was not reported")
	}
}

// And recovers on its own: the files have not changed, only the ability to
// decrypt them, so the mtime poll would never notice.
func TestAKeeperThatComesBackIsPickedUpWithoutASighup(t *testing.T) {
	dir := t.TempDir()
	managed := filepath.Join(dir, "v.sops.yml")
	if err := os.WriteFile(managed, []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Cold start: nothing is listening, so the first load fails.
	sock := filepath.Join(dir, "keeper.sock")
	atInterval(t, 0)
	s := New(
		config.SecretConfig{Patterns: []string{managed}, MinLength: 8},
		config.KeeperConfig{SocketPath: sock},
	)
	s.Reload()
	if len(s.Refs()) != 0 {
		t.Fatalf("refs = %v, want none before the keeper exists", s.Refs())
	}

	keepertest.Serve(t, sock, map[string]string{"x": "hunter2-correct-horse"})
	// No edit, no SIGHUP: only the interval-gated re-load recovers this.
	s.RefreshIfStale()

	if got, err := s.Snapshot().Value("x"); err != nil || got != "hunter2-correct-horse" {
		t.Errorf("the store did not recover once the keeper was up: %q %v", got, err)
	}
}

// The interval may be short, so concurrent requests must not each start a
// keeper round trip and sops exec.
func TestConcurrentRefreshesDoNotStampedeTheKeeper(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "keeper.sock")
	atInterval(t, 0)
	s := New(
		config.SecretConfig{MinLength: 8},
		config.KeeperConfig{SocketPath: sock},
	)
	s.Reload() // fails: nothing is listening, so the set is left unconfirmed

	var served atomic.Int32
	// serving closes once a reload is inside the keeper call; release holds it
	// there. Sequenced rather than slept, so a loaded machine cannot pass this
	// by arriving late.
	serving := make(chan struct{})
	release := make(chan struct{})

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Read before answering: closing mid-write gives the client
			// EPIPE.
			_, _ = sockutil.ReadLine(conn, 1<<16)
			if served.Add(1) == 1 {
				close(serving)
				<-release
			}
			_ = sockutil.Send(conn, map[string]any{
				"values": map[string]string{"x": "hunter2-correct-horse"},
				"errors": []string{},
			})
			_ = conn.Close()
		}
	}()

	var winner sync.WaitGroup
	winner.Go(func() {
		s.RefreshIfStale()
	})
	<-serving // the winner now holds the guard, mid-keeper-call

	var others sync.WaitGroup
	for range 7 {
		others.Go(func() {
			s.RefreshIfStale()
		})
	}
	// All must return while the winner is still blocked; one that dialled the
	// keeper would block on release.
	done := make(chan struct{})
	go func() { others.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a concurrent RefreshIfStale started its own keeper call")
	}

	close(release)
	winner.Wait()

	if n := served.Load(); n != 1 {
		t.Errorf("the keeper served %d reloads, want 1", n)
	}
	if got, err := s.Snapshot().Value("x"); err != nil || got != "hunter2-correct-horse" {
		t.Errorf("the one reload that ran did not land: %q %v", got, err)
	}
}

// pairsOf is the redactor's input: every managed value, not just injected ones.
func TestPairsCarriesEveryLoadedValue(t *testing.T) {
	k := keepertest.New(t, map[string]string{
		"a": "hunter2-correct-horse", "b": "another-good-value", "tiny": "abc",
	})
	s := newStore(t, k)
	s.Reload()

	pairs := pairsOf(s.Snapshot().values)
	if len(pairs) != 2 {
		t.Fatalf("pairs = %v", pairs)
	}
	for _, p := range pairs {
		if p.Ref == "tiny" {
			t.Error("a refused value reached the redactor")
		}
	}
}

// An unmounted store is indistinguishable from one never written, and both
// leave the broker redacting nothing while looking healthy.
func TestAMissingFileIsUnresolvedRatherThanALoadError(t *testing.T) {
	k := keepertest.New(t, map[string]string{"a/b": "hunter2-correct-horse"})
	s := newStore(t, k, filepath.Join(t.TempDir(), "absent.sops.yml"))
	s.Reload()

	// Not a load error: the daemon starts on this, a store not written yet being
	// what a first install looks like.
	if errs := s.LoadErrors(); len(errs) != 0 {
		t.Errorf("LoadErrors = %v, want none", errs)
	}
	// Reported instead. This double serves its values whatever the file list
	// says.
	if len(s.UnresolvedPatterns()) == 0 {
		t.Error("a missing file was reported as a healthy install")
	}
}

// Every other way the stat can fail is the same failure.
func TestAnUnreadableFileIsUnresolvedToo(t *testing.T) {
	dir := t.TempDir()
	notADir := filepath.Join(dir, "regular")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	k := keepertest.New(t, map[string]string{"a/b": "hunter2-correct-horse"})
	s := newStore(t, k, filepath.Join(notADir, "v.sops.yml"))
	s.Reload()

	if len(s.UnresolvedPatterns()) == 0 {
		t.Error("a file that could not be stat'd was reported as a healthy install")
	}
}

// The two processes are separately sandboxed and can disagree about whether a
// path exists, so the keeper's report stands on its own.
func TestAKeeperErrorIsFatal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		exists  bool
		failure string
	}{
		{"a file that did not decrypt", true, "decrypt failed (2): no key"},
		{"a file the keeper could not reach", false, "decrypt failed (2): permission denied"},
		{"output the keeper could not parse", false, "decrypted output is not JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			managed := filepath.Join(t.TempDir(), "v.sops.yml")
			if tc.exists {
				if err := os.WriteFile(managed, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			k := keepertest.New(t, map[string]string{"a/b": "hunter2-correct-horse"})
			k.SetErrors([]string{managed + ": " + tc.failure})
			s := newStore(t, k, managed)
			s.Reload()

			errs := s.LoadErrors()
			if len(errs) == 0 {
				t.Fatal("reported as a healthy install")
			}
			// The keeper's own reason, carried through: an error reported as some
			// other error sends an operator to the wrong file.
			if !strings.Contains(strings.Join(errs, "\n"), tc.failure) {
				t.Errorf("LoadErrors = %v, want the keeper's reason %q", errs, tc.failure)
			}
		})
	}
}

// The mtime poll is what picks up an edit without a SIGHUP.
func TestRefreshIfStaleReloadsOnAChangedFile(t *testing.T) {
	dir := t.TempDir()
	managed := filepath.Join(dir, "v.sops.yml")
	if err := os.WriteFile(managed, []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k := keepertest.New(t, map[string]string{"x": "hunter2-correct-horse"})
	s := newStore(t, k, managed)
	s.Reload()

	k.SetValues(map[string]string{"x": "a-different-good-value"})
	// Some filesystems have coarse timestamps, so change the size too.
	if err := os.WriteFile(managed, []byte("aa\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.RefreshIfStale()

	if got, _ := s.Snapshot().Value("x"); got != "a-different-good-value" {
		t.Errorf("value = %q; the edit was not picked up", got)
	}
}

// A ref two managed files define differently leaves one value in no redactor, so
// the store refuses, keeps refusing while the keeper is unreachable, and serves
// again once the conflict is gone.
func TestARefTwoManagedFilesDefineDifferentlyIsRefused(t *testing.T) {
	k := keepertest.New(t, map[string]string{"svc/token": "synthetic-second-value"})
	s := newStore(t, k, managedFile(t))
	conflict := map[string]string{"svc/token": "defined differently in a.sops.yml and b.sops.yml"}
	k.SetShadowed(conflict)
	s.Reload()

	reason := s.Unreadable()
	if !strings.Contains(reason, "defined differently") {
		t.Fatalf("reason = %q, want the conflict", reason)
	}
	if strings.Contains(reason, "svc/token") || strings.Contains(reason, "sops.yml") {
		t.Errorf("the refusal the agent reads names the ref or a file: %s", reason)
	}

	k.SetShadowed(nil)
	s.Reload()
	if reason := s.Unreadable(); reason != "" {
		t.Errorf("still refused after the conflict was repaired: %s", reason)
	}

	k.SetShadowed(conflict)
	s.Reload()
	_ = k.Listener.Close()
	s.Reload()
	if s.Unreadable() == "" {
		t.Error("an unreachable keeper cleared the conflict")
	}
}

// A set that loaded short stays refused while the keeper is unreachable: the
// values it lacks are still in no redactor.
func TestAnUnreachableKeeperDoesNotClearALoadFailure(t *testing.T) {
	k := keepertest.New(t, map[string]string{"svc/token": "synthetic-loaded-value"})
	s := newStore(t, k, managedFile(t))
	k.SetErrors([]string{"broken.sops.yml not decrypted"})
	s.Reload()
	if s.Unreadable() == "" {
		t.Fatal("a managed file that did not load was served over")
	}

	_ = k.Listener.Close()
	// Twice: the second failure must not replace what the first one kept.
	for range 2 {
		s.Reload()
		if reason := s.Unreadable(); !strings.Contains(reason, "broken.sops.yml") {
			t.Fatalf("reason = %q, want the load failure kept", reason)
		}
	}

	keepertest.Serve(t, k.Path, map[string]string{"svc/token": "synthetic-loaded-value"})
	s.Reload()
	if reason := s.Unreadable(); reason != "" {
		t.Errorf("still refused after a full load: %s", reason)
	}
}
