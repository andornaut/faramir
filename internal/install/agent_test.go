package install

import (
	"os/user"
	"strconv"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/agentcfg"
)

// A tree recorded for an account that is gone is written for the operator, and
// the run says so.
func TestATreeRecordedForAMissingAccountIsReported(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(me.Uid)
	gid, _ := strconv.Atoi(me.Gid)
	for _, tc := range []struct {
		account string
		warned  bool
	}{
		{"", false},
		{me.Username, false},
		{"faramir-no-such-account", true},
	} {
		r := &runner{opts: Options{AgentUser: me.Username}, operatorUID: uid, operatorGID: gid}
		gotUID, gotGID := r.treeOwner(agentcfg.EnrolledTree{Dir: "/srv/project", AgentUser: tc.account})
		if gotUID != uid || gotGID != gid {
			t.Errorf("%q: owner %d:%d, want %d:%d", tc.account, gotUID, gotGID, uid, gid)
		}
		warnings := strings.Join(r.report.Warnings, "\n")
		if warned := strings.Contains(warnings, "does not resolve"); warned != tc.warned {
			t.Errorf("%q: warned = %v, want %v: %s", tc.account, warned, tc.warned, warnings)
		}
	}
}
