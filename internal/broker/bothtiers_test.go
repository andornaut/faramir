package broker

import (
	"testing"

	"github.com/andornaut/faramir/internal/denyrules"
	"github.com/andornaut/faramir/internal/denyrules/denytest"
)

// The guard is held to the same rows in its own package, so the two tiers
// give one answer for each.
func TestTheBrokerAnswersTheSharedRows(t *testing.T) {
	check := newDeclaredCheck(denyrules.ActionRules())
	for _, row := range denytest.SwitchUser {
		if _, refused := check.refuses([]string{"sh", "-c", row.Line}, "/tmp"); refused != row.Refused {
			t.Errorf("refused = %v, want %v: %q", refused, row.Refused, row.Line)
		}
	}
}
