package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/keygen"
	"github.com/andornaut/faramir/internal/sopstest"
)

func TestAgeMigrationResealsEveryVaultAndRetainsRecoveryUntilFinalized(t *testing.T) {
	useSops(t)
	dir, paths := migrationFixture(t)
	patterns := []string{filepath.Join(dir, "secrets", "*.sops.yml")}
	offline := func() error { return nil }
	preview, err := MigrateAge(dir, patterns, true, false, offline)
	if err != nil || preview.Status != "migration_required" || preview.Changed || len(preview.Vaults) != 2 {
		t.Fatalf("preview = %+v, err = %v", preview, err)
	}
	_, err = MigrateAge(dir, patterns, false, false, func() error { return errors.New("keeper active") })
	if err == nil || !strings.Contains(err.Error(), "keeper active") {
		t.Fatalf("online migration refused with %v", err)
	}
	recovery := filepath.Join(dir, migrationDirectory)
	if _, err := os.Lstat(recovery); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview or online refusal created recovery state: %v", err)
	}
	report, err := MigrateAge(dir, patterns, false, false, offline)
	if err != nil || !report.Changed || report.Status != "ready_for_restart" {
		t.Fatalf("migration = %+v, err = %v", report, err)
	}
	key := filepath.Join(dir, "age.key")
	newReader, err := keygen.AgeRecipient(key)
	if err != nil || !strings.HasPrefix(newReader, "age1pq1") {
		t.Fatalf("cannot derive a hybrid keeper recipient: %v", err)
	}
	for _, path := range paths {
		got, err := runSops(key, "", "--decrypt", path)
		if err != nil || !strings.Contains(string(got), "fixture") {
			t.Fatalf("hybrid keeper cannot decrypt %s: %v", path, err)
		}
	}
	report, err = MigrateAge(dir, patterns, false, false, offline)
	if err != nil || report.Changed || report.Status != "ready_for_restart" {
		t.Fatalf("rerun = %+v, err = %v", report, err)
	}
	report, err = MigrateAge(dir, patterns, false, true, offline)
	if err != nil || !report.Changed || report.Status != "finalized" {
		t.Fatalf("finalization = %+v, err = %v", report, err)
	}
	report, err = MigrateAge(dir, patterns, false, false, offline)
	if err != nil || report.Changed || report.Status != "already_hybrid" {
		t.Fatalf("completed rerun = %+v, err = %v", report, err)
	}
}

func TestAgeMigrationResumesWhenOnlyOneVaultHasBeenPublished(t *testing.T) {
	useSops(t)
	dir, paths := migrationFixture(t)
	key := filepath.Join(dir, "age.key")
	rule := filepath.Join(dir, ".sops.yaml")
	targets := append(slices.Clone(paths), rule, key)
	active, err := keygen.AgeRecipient(key)
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(dir, migrationDirectory)
	if err := stageAgeMigration(dir, stage, active, targets); err != nil {
		t.Fatal(err)
	}
	keySlot := len(targets) - 1
	old, err := migrationRead(filepath.Join(stage, fmt.Sprintf("old-%d", keySlot)))
	if err != nil {
		t.Fatal(err)
	}
	next, err := migrationRead(filepath.Join(stage, fmt.Sprintf("new-%d", keySlot)))
	if err != nil {
		t.Fatal(err)
	}
	if err := publishMigrationBytes(key, slices.Concat(old, []byte("\n"), next)); err != nil {
		t.Fatal(err)
	}
	state, err := readMigrationState(stage, targets)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publishMigrationEntry(stage, paths[0], 0, state[paths[0]]); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		if _, err := runSops(key, "", "--decrypt", path); err != nil {
			t.Fatalf("mixed-state vault is unreadable: %v", err)
		}
	}
	patterns := []string{filepath.Join(dir, "secrets", "*.sops.yml")}
	report, err := MigrateAge(dir, patterns, false, false, func() error { return nil })
	if err != nil || report.Status != "ready_for_restart" {
		t.Fatalf("resumed migration = %+v, err = %v", report, err)
	}
	final, err := migrationRead(key)
	if err != nil {
		t.Fatal(err)
	}
	if string(final) != string(next) {
		t.Fatal("the resumed migration did not use the staged hybrid key")
	}
	if err := os.Rename(stage, finalizedMigrationPath(dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(finalizedMigrationPath(dir), "state.json")); err != nil {
		t.Fatal(err)
	}
	report, err = MigrateAge(dir, patterns, true, false, nil)
	if err != nil || report.Status != "cleanup_pending" {
		t.Fatalf("interrupted cleanup preview = %+v, err = %v", report, err)
	}
	report, err = MigrateAge(dir, patterns, false, true, nil)
	if err != nil || report.Status != "finalized" {
		t.Fatalf("resumed cleanup = %+v, err = %v", report, err)
	}
}

func migrationFixture(t *testing.T) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	_, reader := sopstest.NewIdentity(t, dir)
	sopstest.WriteRule(t, filepath.Join(dir, ".sops.yaml"), reader)
	store := filepath.Join(dir, "secrets")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := make([]string, 0, 2)
	for _, name := range []string{"one", "two"} {
		path := filepath.Join(store, name+".sops.yml")
		sopstest.WriteEncrypted(t, path, reader, sopstest.Branch{{Key: "value", Value: "fixture"}})
		paths = append(paths, path)
	}
	return dir, paths
}
