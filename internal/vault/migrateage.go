package vault

// CLEANUP (added 2026-12-12): Remove the migration after the fleet rollout and restore checks.
import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"

	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/hostfs"
	"github.com/andornaut/faramir/internal/keeper"
	"github.com/andornaut/faramir/internal/keygen"
	"github.com/andornaut/faramir/internal/sopsrule"
)

const hybridPrefix = "age1pq1"
const migrationDirectory = ".age-migration"

// AgeMigration reports only the state and the paths in scope.
type AgeMigration struct {
	Status  string   `json:"status"`
	Changed bool     `json:"changed"`
	Vaults  []string `json:"vaults"`
}

type migrationEntry struct {
	Before [sha256.Size]byte `json:"before"`
	After  [sha256.Size]byte `json:"after"`
}

// MigrateAge stages a complete, verified replacement before publishing any
// file. The journal also retains the original files until finalization.
func MigrateAge(dir string, patterns []string, dryRun, finalize bool, offline func() error) (AgeMigration, error) {
	var report AgeMigration
	if !filepath.IsAbs(dir) || !slices.Equal(patterns, []string{filepath.Join(dir, "secrets", "*.sops.yml")}) {
		return report, errors.New("age migration requires the standard managed vault layout")
	}
	for _, parent := range []string{dir, filepath.Join(dir, "secrets")} {
		if err := checkMigrationDirectory(parent, false); err != nil {
			return report, err
		}
	}
	key := filepath.Join(dir, "age.key")
	err := withPublicationLock(func() error {
		return withPublicationLock(func() error {
			targets, err := migrationTargets(dir, patterns, &report)
			if err != nil {
				return err
			}
			return migrateAgeLocked(dir, targets, &report, dryRun, finalize, offline)
		}, filepath.Join(dir, "secrets", ".migration"))
	}, key)
	return report, err
}

func migrationTargets(dir string, patterns []string, report *AgeMigration) ([]string, error) {
	paths, problems, unresolved := keeper.Resolve(patterns)
	problems = append(problems, slices.DeleteFunc(unresolved, func(reason string) bool {
		return !keeper.UnresolvedWasRefused(reason)
	})...)
	if len(problems) != 0 {
		return nil, fmt.Errorf("cannot inventory vaults: %s", strings.Join(problems, ", "))
	}
	slices.Sort(paths)
	report.Vaults = paths
	key := filepath.Join(dir, "age.key")
	rule := filepath.Join(dir, ".sops.yaml")
	targets := append(slices.Clone(paths), rule, key)
	for _, path := range targets {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("migration requires a regular file at %s", path)
		}
	}
	return targets, nil
}

func migrateAgeLocked(dir string, targets []string, report *AgeMigration, dryRun, finalize bool, offline func() error) error {
	stage := filepath.Join(dir, migrationDirectory)
	if handled, err := cleanupFinalizedMigration(dir, finalize, report); handled || err != nil {
		return err
	}
	err := checkMigrationDirectory(stage, true)
	switch {
	case err == nil:
	case !errors.Is(err, os.ErrNotExist):
		return err
	default:
		active, err := migrationReaders(targets)
		if err != nil {
			return err
		}
		if strings.HasPrefix(active, hybridPrefix) {
			report.Status = "already_hybrid"
			return nil
		}
		if finalize {
			return errors.New("there is no completed migration to finalize")
		}
		if err := config.RequireHybridSops(); err != nil {
			return err
		}
		report.Status = "migration_required"
		if dryRun {
			return nil
		}
		if err := offline(); err != nil {
			return err
		}
		if err := stageAgeMigration(dir, stage, active, targets); err != nil {
			return err
		}
	}
	report.Status = "migration_pending"
	state, err := readMigrationState(stage, targets)
	if err != nil {
		return err
	}
	if finalize {
		return finalizeAgeMigration(dir, stage, targets, state, report)
	}
	if dryRun {
		return nil
	}
	if err := offline(); err != nil {
		return err
	}
	for i, target := range targets {
		if err := checkMigrationCopy(stage, i, state[target]); err != nil {
			return err
		}
	}
	if err := publishAgeMigration(stage, targets, state, report); err != nil {
		return fmt.Errorf("migration staged in %s; keep the keeper offline and rerun: %w", stage, err)
	}
	report.Status = "ready_for_restart"
	return nil
}

func migrationRead(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular file at %s", path)
	}
	return io.ReadAll(file)
}

func migrationReaders(targets []string) (string, error) {
	key, rule := targets[len(targets)-1], targets[len(targets)-2]
	active, err := keygen.AgeRecipient(key)
	if err != nil {
		return "", err
	}
	readers, err := RuleRecipients(rule)
	if err != nil {
		return "", err
	}
	if !slices.Contains(readers, active) {
		return "", errors.New("the creation rule must include the current keeper")
	}
	for _, reader := range readers {
		if reader != active && !strings.HasPrefix(reader, hybridPrefix) {
			return "", errors.New("replace or remove legacy recovery readers explicitly before migrating")
		}
	}
	for _, target := range targets[:len(targets)-2] {
		sealed, err := migrationSealedReaders(target)
		if err != nil {
			return "", err
		}
		if !sopsrule.Same(sealed, readers) {
			return "", fmt.Errorf("%s has recipient drift; reconcile it before migrating", target)
		}
	}
	return active, nil
}

// Only migrate age-only vaults. An unrecognized nonempty SOPS key field could
// hold an external reader that the age-only re-encryption would drop.
func migrationSealedReaders(path string) ([]string, error) {
	body, err := migrationRead(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Sops map[string]yaml.Node `yaml:"sops"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("cannot parse ciphertext metadata for %s", path)
	}
	var readers []string
	for name, node := range doc.Sops {
		switch name {
		case "age":
			var entries []struct {
				Recipient string `yaml:"recipient"`
			}
			if err := node.Decode(&entries); err != nil {
				return nil, fmt.Errorf("cannot read age recipients for %s", path)
			}
			for _, entry := range entries {
				readers = append(readers, entry.Recipient)
			}
		case "lastmodified", "mac", "version", "unencrypted_suffix", "encrypted_suffix",
			"unencrypted_regex", "encrypted_regex", "mac_only_encrypted",
			"unencrypted_comment_regex", "encrypted_comment_regex":
		default:
			if node.Tag != "!!null" && (node.Kind != yaml.SequenceNode || len(node.Content) != 0) {
				return nil, fmt.Errorf("%s has an unsupported SOPS metadata field %q", path, name)
			}
		}
	}
	return readers, nil
}

func stageAgeMigration(dir, stage, active string, targets []string) error {
	work, err := os.MkdirTemp(dir, migrationDirectory+"-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	if err := os.Chmod(work, 0o700); err != nil { //nolint:gosec // A private directory needs its owner search bit.
		return err
	}
	oldKey, rule := targets[len(targets)-1], targets[len(targets)-2]
	newKey := filepath.Join(work, "new-key")
	newReader, _, err := keygen.Age(newKey)
	if err != nil {
		return err
	}
	body, err := migrationRead(rule)
	if err != nil {
		return err
	}
	newRule, _, err := sopsrule.Add(body, rule, newReader)
	if err != nil {
		return err
	}
	newRule, _, err = sopsrule.Remove(newRule, rule, active)
	if err != nil {
		return err
	}
	readers, err := RuleRecipientsFrom(newRule, rule)
	if err != nil {
		return err
	}
	state := make(map[string]migrationEntry, len(targets))
	for i, target := range targets {
		original, err := migrationRead(target)
		if err != nil {
			return err
		}
		var after []byte
		switch target {
		case oldKey:
			after, err = migrationRead(newKey)
		case rule:
			if !bytes.Equal(original, body) {
				return errors.New("creation rule changed during migration")
			}
			after = newRule
		default:
			after, err = stageMigrationVault(work, oldKey, newKey, rule, target, readers)
		}
		if err != nil {
			return err
		}
		state[target] = migrationEntry{Before: sha256.Sum256(original), After: sha256.Sum256(after)}
		if err := saveMigrationFile(filepath.Join(work, fmt.Sprintf("old-%d", i)), original); err != nil {
			return err
		}
		if err := saveMigrationFile(filepath.Join(work, fmt.Sprintf("new-%d", i)), after); err != nil {
			return err
		}
	}
	record, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := saveMigrationFile(filepath.Join(work, "state.json"), record); err != nil {
		return err
	}
	if err := hostfs.SyncDir(work); err != nil {
		return err
	}
	if err := os.Rename(work, stage); err != nil {
		return err
	}
	return hostfs.SyncDir(dir)
}

func stageMigrationVault(work, oldKey, newKey, rule, target string, readers []string) ([]byte, error) {
	plain, err := runSops(oldKey, rule, "--decrypt", target)
	if err != nil {
		return nil, err
	}
	scratch, err := os.MkdirTemp("/dev/shm", "faramir-migrate-")
	if err != nil {
		return nil, err
	}
	defer removeOnSignal(scratch)()
	defer func() { _ = os.RemoveAll(scratch) }()
	in := filepath.Join(scratch, filepath.Base(target))
	if err := os.WriteFile(in, plain, 0o600); err != nil {
		return nil, err
	}
	sealed, err := sealTo(newKey, rule, target, readers, in)
	if err != nil {
		return nil, err
	}
	candidate, err := os.CreateTemp(work, "verify-*.sops.yml")
	if err != nil {
		return nil, err
	}
	name := candidate.Name()
	defer func() { _ = os.Remove(name) }()
	_, err = candidate.Write(sealed)
	if closeErr := candidate.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	got, err := migrationSealedReaders(name)
	if err != nil || !sopsrule.Same(got, readers) {
		return nil, fmt.Errorf("staged vault %s does not match the intended recipients", target)
	}
	verified, err := runSops(newKey, rule, "--decrypt", name)
	if err != nil || !bytes.Equal(plain, verified) {
		return nil, fmt.Errorf("hybrid key did not recover equivalent plaintext for %s", target)
	}
	return sealed, nil
}

func saveMigrationFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if _, err := file.Write(data); err != nil {
		return err
	}
	return file.Sync()
}

func readMigrationState(stage string, targets []string) (map[string]migrationEntry, error) {
	body, err := migrationRead(filepath.Join(stage, "state.json"))
	if err != nil {
		return nil, err
	}
	var state map[string]migrationEntry
	if err := json.Unmarshal(body, &state); err != nil {
		return nil, err
	}
	if len(state) != len(targets) {
		return nil, errors.New("the managed vault inventory changed after staging")
	}
	for _, target := range targets {
		if _, ok := state[target]; !ok {
			return nil, errors.New("the managed vault inventory changed after staging")
		}
	}
	return state, nil
}

func checkMigrationCopy(stage string, index int, entry migrationEntry) error {
	for name, hash := range map[string][sha256.Size]byte{"old": entry.Before, "new": entry.After} {
		body, err := migrationRead(filepath.Join(stage, fmt.Sprintf("%s-%d", name, index)))
		if err != nil {
			return err
		}
		if sha256.Sum256(body) != hash {
			return errors.New("an age migration recovery file has changed")
		}
	}
	return nil
}

func publishMigrationEntry(stage, target string, index int, entry migrationEntry) (bool, error) {
	current, err := migrationRead(target)
	if err != nil {
		return false, err
	}
	switch sha256.Sum256(current) {
	case entry.After:
		return false, nil
	case entry.Before:
	default:
		return false, fmt.Errorf("%s changed after staging", target)
	}
	data, err := migrationRead(filepath.Join(stage, fmt.Sprintf("new-%d", index)))
	if err != nil {
		return false, err
	}
	err = publishMigrationBytes(target, data)
	return err == nil, err
}

func publishMigrationBytes(target string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".age-replace-")
	if err != nil {
		return err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := publishManaged(tmp, target); err != nil {
		return err
	}
	return hostfs.SyncDir(filepath.Dir(target))
}

func finalizeAgeMigration(dir, stage string, targets []string, state map[string]migrationEntry, report *AgeMigration) error {
	for i, target := range targets {
		body, err := migrationRead(target)
		if err != nil {
			return err
		}
		if sha256.Sum256(body) != state[target].After {
			return errors.New("migration has not finished publishing every file")
		}
		if err := checkMigrationCopy(stage, i, state[target]); err != nil {
			return err
		}
	}
	if err := os.Rename(stage, finalizedMigrationPath(dir)); err != nil {
		return err
	}
	if err := hostfs.SyncDir(dir); err != nil {
		return err
	}
	_, err := cleanupFinalizedMigration(dir, true, report)
	return err
}

func publishAgeMigration(stage string, targets []string, state map[string]migrationEntry, report *AgeMigration) error {
	keyIndex := len(targets) - 1
	key := targets[keyIndex]
	old, err := migrationRead(filepath.Join(stage, fmt.Sprintf("old-%d", keyIndex)))
	if err != nil {
		return err
	}
	next, err := migrationRead(filepath.Join(stage, fmt.Sprintf("new-%d", keyIndex)))
	if err != nil {
		return err
	}
	bridge := slices.Concat(old, []byte("\n"), next)
	bridgeHash := sha256.Sum256(bridge)
	for _, target := range targets {
		current, err := migrationRead(target)
		if err != nil {
			return err
		}
		entry := state[target]
		if sum := sha256.Sum256(current); sum != entry.Before && sum != entry.After && (target != key || sum != bridgeHash) {
			return fmt.Errorf("%s changed after staging", target)
		}
	}
	current, err := migrationRead(key)
	if err != nil {
		return err
	}
	// Keep both key types readable if the host restarts during publication.
	// The final key is installed only after every ciphertext is switched.
	keyEntry := state[key]
	if sha256.Sum256(current) == keyEntry.Before {
		if err := publishMigrationBytes(key, bridge); err != nil {
			return err
		}
		report.Changed = true
	}
	for i, target := range targets {
		entry := state[target]
		if target == key {
			entry.Before = bridgeHash
		}
		changed, err := publishMigrationEntry(stage, target, i, entry)
		report.Changed = report.Changed || changed
		if err != nil {
			return err
		}
	}
	return nil
}

func finalizedMigrationPath(dir string) string {
	return filepath.Join(dir, migrationDirectory+"-finalized")
}

func cleanupFinalizedMigration(dir string, finalize bool, report *AgeMigration) (bool, error) {
	path := finalizedMigrationPath(dir)
	if err := checkMigrationDirectory(path, true); err != nil {
		return false, errUnlessMissing(err)
	}
	report.Status = "cleanup_pending"
	if finalize {
		if err := os.RemoveAll(path); err != nil {
			return true, err
		}
		report.Status, report.Changed = "finalized", true
		return true, hostfs.SyncDir(dir)
	}
	return true, nil
}

func errUnlessMissing(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func checkMigrationDirectory(path string, private bool) error {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return &os.PathError{Op: "lstat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != os.Geteuid() ||
		st.Mode&0o022 != 0 || private && st.Mode&0o777 != 0o700 {
		return fmt.Errorf("unsafe age migration directory %s", path)
	}
	return nil
}
