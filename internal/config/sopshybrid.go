package config

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// RequireHybridSops checks the executable the keeper will use.
func RequireHybridSops() error {
	sops, err := SopsExecutable("sops")
	if err != nil {
		return fmt.Errorf("a hybrid keeper key requires SOPS 3.12.1 or newer: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sops, "--version")
	cmd.Env = SopsEnv()
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("check SOPS version for a hybrid keeper key: %w", err)
	}
	if !supportsHybridSops(string(out)) {
		return errors.New("a hybrid keeper key requires SOPS 3.12.1 or newer")
	}
	return nil
}

func supportsHybridSops(output string) bool {
	fields := strings.Fields(output)
	if len(fields) < 2 || fields[0] != "sops" {
		return false
	}
	var major, minor, patch int
	n, err := fmt.Sscanf(fields[1], "%d.%d.%d", &major, &minor, &patch)
	return err == nil && n == 3 && (major > 3 || major == 3 && (minor > 12 || minor == 12 && patch >= 1))
}
