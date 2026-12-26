package agentcfg

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// Pi Roam's device policy: files of root's that apply to every Pi on the
// machine, whatever account or config directory it runs with.
const (
	piRoamPolicyDir = "/etc/pi"
	// PiRoamPolicy is faramir's own file in it. Every plugin in a folder a policy
	// lists is required.
	PiRoamPolicy = piRoamPolicyDir + "/pi.d/faramir.json"
)

// PiRoamPolicyDirs are the directories the policy file may have been the reason
// for, innermost first.
func PiRoamPolicyDirs() []string {
	return []string{filepath.Dir(PiRoamPolicy), piRoamPolicyDir}
}

// PiRoamPolicyConflicts names the other policy files that leave faramir's plugin
// or their own out. Pi Roam reads pi.json, then pi.d by name, and takes
// plugins.sources from the last file that sets it rather than joining them. So
// the one file that may set it is one read after faramir's that lists its folder.
func PiRoamPolicyConflicts() []string {
	var out []string
	for _, path := range otherPiRoamPolicies() {
		sources, err := piRoamSources(path)
		switch {
		case err != nil:
			out = append(out, fmt.Sprintf("%s: cannot tell whether it sets plugins.sources: %v", path, err))
		case sources == nil, slices.Contains(sources, piRoamSource) &&
			path > filepath.Join(System.Root, PiRoamPolicy):
		default:
			out = append(out, fmt.Sprintf("%s: sets plugins.sources, which Pi Roam takes from one file only\n"+
				"  move that setting to a file in %s that sorts after %s, and add %q to it",
				path, filepath.Dir(PiRoamPolicy), filepath.Base(PiRoamPolicy), piRoamSource))
		}
	}
	return out
}

// PiRoamPoliciesNamingFaramir are the operator's policy files that list
// faramir's folder. Pi Roam does not start while one names a folder that is gone.
func PiRoamPoliciesNamingFaramir() []string {
	var out []string
	for _, path := range otherPiRoamPolicies() {
		if sources, err := piRoamSources(path); err == nil && slices.Contains(sources, piRoamSource) {
			out = append(out, path)
		}
	}
	return out
}

// otherPiRoamPolicies is every policy file but faramir's.
func otherPiRoamPolicies() []string {
	dir := filepath.Join(System.Root, piRoamPolicyDir)
	// The pattern is a constant, so the only error Glob has cannot occur.
	paths, _ := filepath.Glob(filepath.Join(dir, "pi.d", "*.json"))
	return slices.DeleteFunc(append([]string{filepath.Join(dir, "pi.json")}, paths...), func(path string) bool {
		return path == filepath.Join(System.Root, PiRoamPolicy)
	})
}

// piRoamSources is one policy file's plugins.sources, nil where it sets none.
func piRoamSources(path string) ([]string, error) {
	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var policy struct {
		Plugins struct {
			Sources []string `json:"sources"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(body, &policy); err != nil {
		return nil, err
	}
	return policy.Plugins.Sources, nil
}
