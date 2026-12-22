package keeper

// Running sops over the managed files.

import (
	"bytes"
	"context"
	"encoding/json"
	goerrors "errors"
	"fmt"
	"log"
	"os/exec"
	"strings"

	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/sopsrule"
)

// DecryptAll loads managed values and reports failures per file. When two files
// define different values for the same ref, the last value wins and the third
// return lists the conflicting files. Identical values do not count as a conflict.
// The dropped value can no longer be injected or redacted.
func DecryptAll(secrets config.SecretConfig, keys *KeyHolder) (map[string]string, []string, map[string]string) {
	values := map[string]string{}
	// Every file that defined each ref, and whether any two of them disagreed
	// about its value.
	definedIn := map[string][]string{}
	disagreed := map[string]bool{}
	paths, errors, _ := Resolve(secrets.Patterns)

	// Fixed rather than inherited: the binary that decrypts every managed file
	// must not depend on the environment the keeper unit was started with.
	// argv[0] is a bare "sops", resolved against this PATH below.
	env := config.SopsEnv()
	// The path, never the material: SOPS_AGE_KEY would put the key in the child's
	// environment block, visible in /proc/<pid>/environ.
	if path := keys.Path(); path != "" {
		env = append(env, "SOPS_AGE_KEY_FILE="+path)
	}

	// One budget across the whole set as well as one per file: otherwise the reply
	// is bounded only by len(paths) * decryptTimeout, which no caller knows in
	// advance, and a large enough store would time out on the broker's side while
	// this was still working. Files past the budget report as failures.
	overall, cancelAll := context.WithTimeout(context.Background(), decryptBudget)
	defer cancelAll()

	for _, path := range paths {
		argv := make([]string, 0, len(secrets.DecryptCommand))
		for _, a := range secrets.DecryptCommand {
			argv = append(argv, strings.ReplaceAll(a, "{file}", path))
		}
		if len(argv) == 0 {
			errors = append(errors, path+" not decrypted: [secret] decrypt_command is empty")
			continue
		}

		bin, err := config.SopsExecutable(argv[0])
		if err != nil {
			errors = append(errors, fmt.Sprintf("%s not decrypted: %v", path, err))
			continue
		}
		ctx, cancel := context.WithTimeout(overall, decryptTimeout)
		cmd := exec.CommandContext(ctx, bin, argv[1:]...)
		cmd.Env = env
		stdout, err := cmd.Output()
		cancel()

		if err != nil {
			// One line: it goes into `faramir status`, `doctor` and the refusal a
			// brokered command gets.
			var stderr []byte
			if exitErr, ok := goerrors.AsType[*exec.ExitError](err); ok {
				stderr = exitErr.Stderr
			}
			errors = append(errors, keys.scrub(fmt.Sprintf("%s not decrypted: %v",
				path, sopsrule.FailedLine(stderr, err))))
			continue
		}

		tree, err := decodeJSON(stdout)
		if err != nil {
			errors = append(errors, fmt.Sprintf("%s not decrypted: output is not JSON: %v", path, err))
			continue
		}
		for ref, value := range Flatten(tree) {
			// Only a ref two files disagree about is shadowed. Two files holding the
			// same value lose nothing: the one that does not win is byte for byte
			// the one that does, so it is in the redactor and injected by the same
			// ref, and reporting it would fail a converge on a host with nothing
			// wrong with it.
			if existing, ok := values[ref]; ok && existing != value {
				log.Printf("secret ref %s defined more than once; last wins", ref)
				disagreed[ref] = true
			}
			definedIn[ref] = append(definedIn[ref], path)
			values[ref] = value
		}
	}
	// Named by the files rather than by a count: the repair is to take the ref
	// out of one of them, so the operator needs to know which two.
	shadowed := map[string]string{}
	for ref := range disagreed {
		// Every file that defines it, not only the two that differed: the repair is
		// to take the ref out of one of them, so the operator needs the whole list.
		shadowed[ref] = "defined differently in " + strings.Join(definedIn[ref], " and ") +
			"; the last one read wins and the other value is not redacted"
	}
	return values, errors, shadowed
}

// decodeJSON decodes one document with its numbers kept as written: float64
// holds an integer exactly only up to 2^53.
func decodeJSON(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var tree any
	if err := decoder.Decode(&tree); err != nil {
		return nil, err
	}
	if decoder.More() {
		return nil, goerrors.New("more than one JSON document")
	}
	return tree, nil
}
