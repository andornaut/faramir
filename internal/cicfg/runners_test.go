package cicfg_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
	status, _, stderr := runnerOutput(t, root, body)
	return status, stderr
}

func runnerOutput(t *testing.T, root, body string) (status int, stdout, stderr string) {
	t.Helper()
	command := exec.Command("bash", "-euo", "pipefail", "-c",
		`root=$1; source "$root/tests/runner.sh"; `+body, "_", root)
	var out, errs strings.Builder
	command.Stdout, command.Stderr = &out, &errs
	err := command.Run()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		status = exit.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	return status, out.String(), errs.String()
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

// go.mod's `go` line is the one place the golang image tag is written.
func TestTheGoImageTagComesFromGoModAlone(t *testing.T) {
	root := sourceRepo(t)
	for body, want := range map[string]string{
		"module example.com/m\n\ngo 1.27\n":          "1.27",
		"module example.com/m\n\ngo 1.27.3\n":        "1.27.3",
		"module example.com/m\n":                     "",
		"module example.com/m\n\ngo 1.27\ngo 1.28\n": "",
	} {
		if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		status, stdout, _ := runnerOutput(t, root, `go_image_version "$root"`)
		got := strings.TrimSpace(stdout)
		if (status == 0) != (want != "") || got != want {
			t.Errorf("go.mod %q: status %d, version %q, want %q", body, status, got, want)
		}
	}
	uses := map[string]string{
		"tests/go/Dockerfile":          "FROM golang:${GO_VERSION}\n",
		"tests/container/Dockerfile":   "FROM golang:${GO_VERSION}\n",
		"tests/e2e/Dockerfile.e2e":     "FROM golang:${GO_VERSION} AS golang\n",
		"tests/e2e/Dockerfile.managed": "FROM golang:${GO_VERSION} AS golang\n",
		"tests/artifacts.sh":           `"golang:$go_version"`,
		"tests/go/run.sh":              `--build-arg "GO_VERSION=$go_version"`,
		"tests/container/run":          `--build-arg "GO_VERSION=$go_version"`,
		"tests/e2e/e2e.sh":             `--build-arg "GO_VERSION=$go_version" -f Dockerfile.managed`,
	}
	literal := regexp.MustCompile(`golang:[0-9]`)
	for name, want := range uses {
		body := repoFile(t, name)
		if !strings.Contains(body, want) {
			t.Errorf("%s does not take the Go version from go.mod: want %q", name, want)
		}
		if literal.MatchString(body) {
			t.Errorf("%s names a golang image tag of its own", name)
		}
	}
}

// Formatted files replace tracked files in place, and nothing else.
func TestFormattedFilesAreWrittenInPlaceOverTrackedFilesOnly(t *testing.T) {
	const apply = `apply_formatted "$root" "$root.out"`
	root := sourceRepo(t)
	target := filepath.Join(root, "tracked.txt")
	if err := os.Chmod(target, 0o640); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		t.Helper()
		path := filepath.Join(root+".out", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.RemoveAll(root + ".out") })
	write("tracked.txt", "formatted\n")
	write("tests/untracked.txt", "new\n")
	if status, stderr := inRunner(t, root, apply); status == 0 ||
		!strings.Contains(stderr, "not tracked: tests/untracked.txt") {
		t.Fatalf("an untracked path: status %d, stderr %q", status, stderr)
	}
	if body, _ := os.ReadFile(target); string(body) != "one\n" {
		t.Fatalf("a refused run wrote %q", body)
	}
	if err := os.Remove(filepath.Join(root+".out", "tests", "untracked.txt")); err != nil {
		t.Fatal(err)
	}
	status, stdout, stderr := runnerOutput(t, root, apply)
	if status != 0 || stdout != "formatted tracked.txt\n" {
		t.Fatalf("status %d, stdout %q, stderr %q", status, stdout, stderr)
	}
	after, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(target); string(body) != "formatted\n" {
		t.Errorf("the file holds %q", body)
	}
	if !os.SameFile(before, after) || after.Mode() != before.Mode() {
		t.Errorf("the file was replaced or its mode changed: %v, was %v", after.Mode(), before.Mode())
	}
	if recipe := repoFile(t, "Makefile"); !strings.Contains(recipe, "\nfmt:\n\t@tests/container/run fmt\n") {
		t.Error("make fmt does not run in the check container")
	}
}
