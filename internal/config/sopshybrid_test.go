package config

import "testing"

func TestHybridKeeperSopsVersion(t *testing.T) {
	for _, tc := range []struct {
		output string
		want   bool
	}{
		{"sops 3.11.0", false},
		{"sops 3.12.0", false},
		{"sops 3.12.1", true},
		{"sops 3.13.3\n", true},
		{"sops 4.0.0", true},
		{"sops unknown", false},
		{"unexpected output", false},
	} {
		if got := supportsHybridSops(tc.output); got != tc.want {
			t.Errorf("supportsHybridSops(%q) = %v, want %v", tc.output, got, tc.want)
		}
	}
}
