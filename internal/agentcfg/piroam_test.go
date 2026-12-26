package agentcfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/hostfs"
)

// systemRoot points System at a directory of this test's own.
func systemRoot(t *testing.T) string {
	t.Helper()
	saved := System
	t.Cleanup(func() { System = saved })
	System.Root, System.UID, System.GID = t.TempDir(), os.Getuid(), os.Getgid()
	return System.Root
}

// The plugin and the policy that requires it are written outside the home, and
// the policy names the folder the plugin is in.
func TestPiRoamIsInstalledForTheMachine(t *testing.T) {
	root, home := systemRoot(t), t.TempDir()
	target := Targets["pi-roam"]
	render := func(file File) ([]byte, error) {
		return RenderData(file.Asset, PluginData{BinDir: "/usr/local/bin", Agent: target.Name, Path: file.Path})
	}
	for _, want := range []bool{true, false} {
		changed, _, err := WriteFiles(hostfs.FS{}, t.Errorf, home, "", os.Getuid(), os.Getgid(),
			0o700, false, render, target.AccountFiles)
		if err != nil || changed != want {
			t.Fatalf("changed = %v, %v; want %v", changed, err, want)
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Errorf("the home holds %v, %v; want nothing", entries, err)
	}
	sources, err := piRoamSources(filepath.Join(root, PiRoamPolicy))
	if err != nil || len(sources) != 1 {
		t.Fatalf("sources = %v, %v; want one folder", sources, err)
	}
	if _, err := os.Stat(filepath.Join(root, sources[0], "faramir", "plugin.json")); err != nil {
		t.Errorf("the policy names a folder without the plugin: %v", err)
	}
	for _, file := range target.AccountFiles {
		info, err := os.Stat(file.In(home))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Errorf("%s is %o: every account's Pi Roam reads it, and only root writes it", file.Path, info.Mode().Perm())
		}
	}
	if conflicts := PiRoamPolicyConflicts(); len(conflicts) != 0 {
		t.Errorf("faramir's own policy conflicts with itself: %v", conflicts)
	}
}

func TestPiRoamPolicyConflicts(t *testing.T) {
	const ours = `{"plugins":{"sources":["/srv/plugins","` + piRoamSource + `"]}}`
	for _, tc := range []struct {
		name, file, body string
		conflict, names  bool
	}{
		{"no other setting", "pi.json", `{"plugins":{"deny":["x"]}}`, false, false},
		{"another list", "pi.json", `{"plugins":{"sources":["/srv/plugins"]}}`, true, false},
		{"another list read later", "pi.d/zz.json", `{"plugins":{"sources":["/srv/plugins"]}}`, true, false},
		{"faramir's folder, read later", "pi.d/zz.json", ours, false, true},
		{"faramir's folder, read earlier", "pi.d/aa.json", ours, true, true},
		{"not JSON", "pi.d/zz.json", "{", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(systemRoot(t), piRoamPolicyDir, tc.file)
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			got := strings.Join(PiRoamPolicyConflicts(), "\n")
			if (got != "") != tc.conflict || (tc.conflict && !strings.Contains(got, path)) {
				t.Errorf("conflicts = %q, want one naming the file = %v", got, tc.conflict)
			}
			if named := PiRoamPoliciesNamingFaramir(); (len(named) == 1) != tc.names {
				t.Errorf("naming faramir = %v, want %v", named, tc.names)
			}
		})
	}
}
