package doctor

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/protocol"
)

// The broker declining to run the probe is a statement about the value set, not
// about the agent. Reported as the agent's own answer it becomes a failure
// against a host whose agent is fine, and the plain answers must keep working
// when an error is present, ssh-add exiting non-zero on an empty agent.
func TestTheSSHProbeTellsARefusalFromAnAnswer(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  string
		err  error
		want sshProbeResult
	}{
		{
			name: "the agent answered",
			out:  "256 SHA256:abc faramir broker on host (ED25519)\n",
			want: sshProbeHasKey,
		},
		{
			name: "the agent answered despite a non-zero exit",
			out:  "256 SHA256:abc faramir broker on host (ED25519)\n",
			err:  errors.New("exit status 1"),
			want: sshProbeHasKey,
		},
		{
			name: "the broker refused the probe",
			err:  errors.New("faramir: " + protocol.CodeNoSecrets + ": the broker does not hold every managed value"),
			want: sshProbeRefused,
		},
		{
			name: "the agent holds nothing",
			out:  "The agent has no identities.\n",
			err:  errors.New("exit status 1"),
			want: sshProbeEmpty,
		},
		{
			name: "nothing answered",
			err:  errors.New("exit status 2"),
			want: sshProbeUnreachable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifySSHProbe(tc.out, tc.err); got != tc.want {
				t.Errorf("classifySSHProbe = %v, want %v", got, tc.want)
			}
		})
	}
}

// A broker probe that never ran says nothing about the value set, so the ssh
// agent check has to run rather than report a broker holding values as one
// holding none. A broker that answered nothing is the opposite: the probe
// sends a brokered command, so there is no answer to be had, and reporting it
// as an agent that could not be reached fails a stopped install over a check
// about something else.
func TestWhatSkipsTheSSHAgentProbe(t *testing.T) {
	const running = "1.2.3"
	for _, tc := range []struct {
		name    string
		serves  brokerServes
		version string
		want    string
	}{
		{
			name:    "a broker known to serve nothing",
			serves:  servesNothing,
			version: running,
			want:    sshAgentRefused,
		},
		{
			name:   "a broker that answered nothing",
			serves: servesUnknown,
			want:   sshAgentUnanswered,
		},
		{
			name:    "a broker probe that never ran",
			serves:  servesUnknown,
			version: running,
			want:    "",
		},
		{
			name:    "a broker known to serve values",
			serves:  servesValues,
			version: running,
			want:    "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := skipSSHProbe(tc.serves, tc.version); got != tc.want {
				t.Errorf("skipSSHProbe = %q, want %q", got, tc.want)
			}
		})
	}

	// An install writes an [ssh] key on every run, minting one whether or not the
	// host turns out to need it, so an empty one is an edit rather than a host
	// that arranges SSH some other way. Nothing else would report it: the broker
	// comes up and every other check passes, and the first thing to notice is a
	// brokered command failing against a managed host.
	var noKey Report
	diagnoseSSHAgent(&noKey, Options{}, &config.Config{}, servesUnknown)
	if len(noKey.Findings) != 1 || noKey.Findings[0].Status != StatusFailed {
		t.Fatalf("no [ssh] key: got %+v", noKey.Findings)
	}
	if noKey.NotAsked != 0 {
		t.Errorf("NotAsked = %d, want 0 for a check that was answered", noKey.NotAsked)
	}
	if !strings.Contains(noKey.Findings[0].Detail, "the config") {
		t.Errorf("an unloaded path is rendered into the message: %s", noKey.Findings[0].Detail)
	}

	// A config that did not load is a different answer: which key the broker
	// lends is then unknown rather than absent.
	var noConfig Report
	diagnoseSSHAgent(&noConfig, Options{}, nil, servesUnknown)
	if noConfig.NotAsked != 1 || noConfig.Failed {
		t.Errorf("a config that did not load: got %+v, failed=%v",
			noConfig.Findings, noConfig.Failed)
	}
}

// The brokered command check runs a command rather than reading a mode, so
// every state where the command cannot be sent has to be a skip. Run anyway it
// reports a broker that is refusing or not running as a boundary that does not
// hold.
func TestTheBrokeredCommandIsSkippedWhenItCannotBeSent(t *testing.T) {
	const running = "1.2.3"
	for _, tc := range []struct {
		name    string
		serves  brokerServes
		version string
	}{
		{name: "a broker known to serve nothing", serves: servesNothing, version: running},
		{name: "a --check that did not report", serves: servesUnknown, version: running},
		{name: "a broker that answered nothing", serves: servesValues},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var report Report
			diagnoseBrokered(&report, Options{BrokerVersion: tc.version}, &config.Config{}, tc.serves)
			if len(report.Findings) != 1 || report.Findings[0].Status != StatusWarn {
				t.Fatalf("got %+v", report.Findings)
			}
			if report.NotAsked != 1 {
				t.Errorf("NotAsked = %d, want the skipped check counted", report.NotAsked)
			}
			if report.Failed {
				t.Error("report.Failed = true, want a skip rather than an exit code")
			}
		})
	}
}

// A refusal is the answer against a broker holding nothing and a contradiction
// against one --check found holding values. Reported as a skip in the second
// case it repeats a claim --check disproved and names no fault to fix.
func TestARefusalFromABrokerHoldingValuesIsAFailure(t *testing.T) {
	cfg := &config.Config{}
	cfg.Ssh.Key = "/etc/faramir/id_ed25519"
	refusal := errors.New("faramir: " + protocol.CodeNoSecrets + ": the broker does not hold every managed value")

	var contradicted Report
	reportSSHProbe(&contradicted, cfg, servesValues, "", refusal)
	if len(contradicted.Findings) != 1 || contradicted.Findings[0].Status != StatusFailed {
		t.Fatalf("--check read every file and the daemon refuses: got %+v", contradicted.Findings)
	}
	if contradicted.NotAsked != 0 {
		t.Errorf("NotAsked = %d, want 0: the probe was put and answered", contradicted.NotAsked)
	}

	// Without root --check does not report, so a refusal is the only word on the
	// value set and stands as the reason the probe went unanswered.
	var unestablished Report
	reportSSHProbe(&unestablished, cfg, servesUnknown, "", refusal)
	if len(unestablished.Findings) != 1 || unestablished.Findings[0].Detail != sshAgentRefused {
		t.Fatalf("no --check report to contradict: got %+v", unestablished.Findings)
	}
	if unestablished.NotAsked != 1 {
		t.Errorf("NotAsked = %d, want the unanswered check counted", unestablished.NotAsked)
	}
}

// A probe that never returns is stopped at its deadline and reported as a
// question that went unanswered, not as an agent that holds no key.
func TestAProbeThatNeverReturnsIsUnaskedNotAFailure(t *testing.T) {
	limit := operatorProbeLimit
	operatorProbeLimit = 200 * time.Millisecond
	t.Cleanup(func() { operatorProbeLimit = limit })

	started := time.Now()
	out, err := asOperator(Options{}, "sleep", "5")
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("the probe ran for %s, past its %s limit", elapsed, operatorProbeLimit)
	}

	var report Report
	reportSSHProbe(&report, &config.Config{}, servesValues, out, err)
	finding := findingFor(t, report, "ssh agent")
	if finding.Status != StatusWarn || report.NotAsked != 1 {
		t.Errorf("status = %v, not asked = %d, want one unasked warning: %s",
			finding.Status, report.NotAsked, finding.Detail)
	}
	if !strings.Contains(finding.Detail, "timed out") {
		t.Errorf("the finding does not say the probe timed out: %s", finding.Detail)
	}
}
