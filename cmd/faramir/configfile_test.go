package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/brokerclient"
)

// It names the config file. A directory is refused rather than read as one, or
// FARAMIR_CONFIG=/etc/faramir would make the install /etc.
func TestAnEnvironmentConfigNamingADirectoryIsRefused(t *testing.T) {
	t.Setenv("FARAMIR_CONFIG", t.TempDir())
	if got, err := findConfigFile(brokerclient.Status{}); err == nil {
		t.Errorf("a directory resolved to %q instead of being refused", got)
	}
}

// A unit naming no config is a host nothing can be asked about: no broker
// answering and no unit naming a file is not the compiled-in default, it is an
// install this command cannot find.
func TestAUnitWithoutTheVariableIsAnError(t *testing.T) {
	withUnit(t, "[Service]\nUser=faramir-broker\n")
	if got, err := findConfigFile(brokerclient.AskStatus(socketDefault())); err == nil {
		t.Errorf("findConfigFile invented %q from a unit that names no config", got)
	}
}

// The daemons must not ask the broker which config to load: each is a process
// that may be about to bind that socket, and connecting to it would activate
// the installed daemon and leave the two contending for the path. A client
// command asks and takes the answer, which is what makes this observable.
func TestADaemonDoesNotAskTheBroker(t *testing.T) {
	live := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(live, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	unit := "/home/op/.config/faramir/config.toml"
	withUnit(t, "[Service]\nUser=faramir-broker\nEnvironment=FARAMIR_CONFIG="+unit+"\n")
	t.Setenv("FARAMIR_SOCKET", statusBroker(t, live))

	got, err := findConfigFile(brokerclient.AskStatus(socketDefault()))
	if err != nil {
		t.Fatalf("findConfigFile: %v", err)
	}
	if got != live {
		t.Errorf("the client ladder = %q, want the running broker's own answer %q", got, live)
	}
	got, err = findConfigFile(brokerclient.Status{})
	if err != nil {
		t.Fatalf("findConfigFile: %v", err)
	}
	if got != unit {
		t.Errorf("the daemon ladder = %q, want the unit's %q: a daemon asked the "+
			"socket it may be about to bind", got, unit)
	}
}

// withUnit points the fallback at a fixture and restores it afterwards.
func withUnit(t *testing.T, body string) {
	t.Helper()
	unit := filepath.Join(t.TempDir(), "faramir-broker.service")
	if err := os.WriteFile(unit, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	original := brokerUnit
	brokerUnit = unit
	t.Cleanup(func() { brokerUnit = original })
	t.Setenv("FARAMIR_CONFIG", "")
	// A socket nothing is listening on, so the unit is what is left and a live
	// install on the host cannot decide this.
	t.Setenv("FARAMIR_SOCKET", filepath.Join(t.TempDir(), "absent.sock"))
}

func TestConfigDiscoveryDoesNotFallBackPastAnUnreadableDropIn(t *testing.T) {
	withUnit(t, "[Service]\nEnvironment=FARAMIR_CONFIG=/etc/faramir/config.toml\n")
	if err := os.Mkdir(brokerUnit+".d", 0o755); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(brokerUnit+".d", "10-unreadable.conf")
	if err := os.Symlink(t.TempDir(), bad); err != nil {
		t.Fatal(err)
	}
	if path, err := configFileFrom(brokerclient.Status{}); err == nil || path != "" ||
		!strings.Contains(err.Error(), bad) {
		t.Errorf("configFileFrom = %q, %v; want the drop-in error", path, err)
	}
	if file, err := initConfigFile("", socketDefault()); err == nil || file != "" ||
		!strings.Contains(err.Error(), bad) {
		t.Errorf("initConfigFile = %q, %v; want the drop-in error rather than the default", file, err)
	}
	if file, err := uninstallConfigFile(socketDefault()); err == nil || file != "" ||
		!strings.Contains(err.Error(), bad) {
		t.Errorf("uninstallConfigFile = %q, %v; want the drop-in error", file, err)
	}
}

func TestUninstallCanResumeAfterUnitRemoval(t *testing.T) {
	withUnit(t, "")
	if err := os.Remove(brokerUnit); err != nil {
		t.Fatal(err)
	}
	if file, err := uninstallConfigFile(socketDefault()); err != nil || file != "" {
		t.Errorf("uninstallConfigFile = %q, %v; want default paths", file, err)
	}
}

func TestConfigDiscoveryKeepsItsExplicitAndBrokerPrecedence(t *testing.T) {
	withUnit(t, "[Service]\nEnvironment=\"FARAMIR_CONFIG=/unterminated\n")
	const want = "/from/broker/config.toml"
	if got, err := configFileFrom(brokerclient.Status{ConfigFile: want}); err != nil || got != want {
		t.Errorf("configFileFrom = %q, %v; want the broker's answer", got, err)
	}
	t.Setenv("FARAMIR_CONFIG", want)
	if got, err := findConfigFile(brokerclient.Status{}); err != nil || got != want {
		t.Errorf("findConfigFile = %q, %v; want the explicit environment", got, err)
	}
	if got, err := initConfigFile("/explicit", socketDefault()); err != nil || got != "/explicit/config.toml" {
		t.Errorf("initConfigFile = %q, %v; want the explicit flag", got, err)
	}
}
