package cicfg_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var hostRunners = []string{"tests/go/run.sh", "tests/container/run", "tests/artifacts.sh"}

func repoFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// sourceRepo is a committed Git checkout holding the real source archiver and
// runner helpers beside one tracked file.
func sourceRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"tests/source.sh": repoFile(t, "tests/source.sh"),
		"tests/runner.sh": repoFile(t, "tests/runner.sh"),
		"tracked.txt":     "one\n",
	}
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"init", "--quiet"},
		{"add", "--all"},
		{"-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "--quiet", "-m", "fixture"},
	} {
		command := exec.Command("git", append([]string{"-C", root}, args...)...)
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	return root
}

// inRunner runs a script with the runner helpers sourced and the checkout as
// $root, and returns the exit status and stderr.
func inRunner(t *testing.T, root, body string) (int, string) {
	t.Helper()
	command := exec.Command("bash", "-euo", "pipefail", "-c",
		`root=$1; source "$root/tests/runner.sh"; `+body, "_", root)
	var stderr strings.Builder
	command.Stderr = &stderr
	err := command.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, stderr.String()
	case errors.As(err, &exit):
		return exit.ExitCode(), stderr.String()
	}
	t.Fatal(err)
	return 0, ""
}

const recordSource = `revision=$(git -C "$root" rev-parse HEAD)
state=$(git -C "$root" status --porcelain --untracked-files=all)
digest=$("$root/tests/source.sh" | sha256sum | cut -d ' ' -f1)
`

func TestAChangedCheckoutDiscardsTheResultWithOneStatus(t *testing.T) {
	const check = `require_same_source fixture "$root" "$revision" "$state" "$digest"`
	cases := map[string]struct {
		change string
		status int
	}{
		"unchanged":      {"", 0},
		"edited file":    {`echo two > "$root/tracked.txt"`, 125},
		"untracked file": {`echo new > "$root/new.txt"`, 125},
		"new commit": {`git -C "$root" -c user.name=test -c user.email=test@example.com \
			commit --quiet --allow-empty -m next`, 125},
		"deleted file": {`rm "$root/tracked.txt"`, 125},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, stderr := inRunner(t, sourceRepo(t), recordSource+tc.change+"\n"+check)
			if status != tc.status {
				t.Fatalf("status = %d, want %d\n%s", status, tc.status, stderr)
			}
			if said := strings.Contains(stderr, "fixture: source changed during the run"); said != (tc.status != 0) {
				t.Errorf("stderr = %q", stderr)
			}
		})
	}
	for _, name := range hostRunners {
		body := repoFile(t, name)
		if !strings.Contains(body, "\nrequire_same_source ") {
			t.Errorf("%s does not call require_same_source", name)
		}
		if strings.Contains(body, "source changed") {
			t.Errorf("%s carries its own copy of the changed-source check", name)
		}
	}
}

// The archive holds tracked files only, so a run says which files it leaves out.
func TestUntrackedFilesAreNamedOnceBeforeARun(t *testing.T) {
	const warn = `warn_untracked fixture "$root"; warn_untracked fixture "$root"`
	root := sourceRepo(t)
	if status, stderr := inRunner(t, root, warn); status != 0 || stderr != "" {
		t.Fatalf("a clean checkout: status %d, stderr %q", status, stderr)
	}
	for name, body := range map[string]string{"new file.txt": "new\n", ".gitignore": "ignored.txt\n", "ignored.txt": "x\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	status, stderr := inRunner(t, root, warn)
	if status != 0 {
		t.Fatalf("status = %d\n%s", status, stderr)
	}
	if strings.Count(stderr, "fixture: untracked files are not in the source") != 1 ||
		!strings.Contains(stderr, "\n  new file.txt\n") || !strings.Contains(stderr, "\n  .gitignore\n") {
		t.Errorf("stderr = %q, want one warning naming both untracked files", stderr)
	}
	if strings.Contains(stderr, "ignored.txt") {
		t.Errorf("stderr = %q, want the ignored file left out", stderr)
	}
	for _, name := range hostRunners {
		if !strings.Contains(repoFile(t, name), "\nwarn_untracked ") {
			t.Errorf("%s does not call warn_untracked", name)
		}
	}
}

// A tracked file deleted without staging is named with what to do about it.
func TestAnUnstagedDeleteIsNamedWithARemedy(t *testing.T) {
	root := sourceRepo(t)
	if err := os.Remove(filepath.Join(root, "tracked.txt")); err != nil {
		t.Fatal(err)
	}
	status, stderr := inRunner(t, root, `"$root/tests/source.sh" >/dev/null`)
	want := "source: tracked file is missing: tracked.txt. Stage its removal or restore it"
	if status == 0 || !strings.Contains(stderr, want) {
		t.Errorf("status = %d, stderr = %q, want a failure saying %q", status, stderr, want)
	}
}

