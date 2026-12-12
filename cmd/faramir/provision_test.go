package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/socktest"
)

// statusBroker answers the status op naming the given config file, the body
// being JSON carried as a string in output.
func statusBroker(t *testing.T, configFile string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"config": configFile})
	if err != nil {
		t.Fatal(err)
	}
	return socktest.AnsweringBroker(t, map[string]any{"exit_code": 0, "output": string(body)})
}

// The compiled-in default is only right for a host that took it, so the broker
// is asked instead.
func TestResolveConfigFileAsksTheBroker(t *testing.T) {
	socket := statusBroker(t, "/home/op/.config/faramir/custom.toml")
	t.Setenv("FARAMIR_CONFIG", "")
	got, err := resolveConfigFile(socket)
	if err != nil {
		t.Fatalf("resolveConfigFile: %v", err)
	}
	if got != "/home/op/.config/faramir/custom.toml" {
		t.Errorf("resolveConfigFile = %q, want /home/op/.config/faramir/custom.toml", got)
	}
}

// The way out for a host whose broker is down and whose unit is gone. No
// command takes a directory, so this is the only thing an operator can say,
// and it is the same variable the units give the daemons.
func TestResolveConfigFilePrefersTheEnvironment(t *testing.T) {
	socket := statusBroker(t, "/home/op/.config/faramir/custom.toml")
	t.Setenv("FARAMIR_CONFIG", "/etc/elsewhere/config.toml")
	got, err := resolveConfigFile(socket)
	if err != nil {
		t.Fatalf("resolveConfigFile: %v", err)
	}
	if got != "/etc/elsewhere/config.toml" {
		t.Errorf("resolveConfigFile = %q, want the environment to win", got)
	}
}

// pointBrokerUnit aims the unit step of the ladder at a fixture, so a test
// about a later step is not answered by this host's own install.
func pointBrokerUnit(t *testing.T, body string) {
	t.Helper()
	unit := filepath.Join(t.TempDir(), "faramir-broker.service")
	if body != "" {
		if err := os.WriteFile(unit, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	original := brokerUnit
	brokerUnit = unit
	t.Cleanup(func() { brokerUnit = original })
}

// The step between a silent broker and the default: a broker that is not
// running was still installed to load something, and its unit says what.
func TestResolveConfigFileReadsTheUnitWhenTheBrokerIsSilent(t *testing.T) {
	pointBrokerUnit(t, "[Service]\nUser=faramir-broker\n"+
		"Environment=FARAMIR_CONFIG=/home/op/.config/faramir/custom.toml\n")
	t.Setenv("FARAMIR_CONFIG", "")
	missing := filepath.Join(t.TempDir(), "absent.sock")
	got, err := resolveConfigFile(missing)
	if err != nil {
		t.Fatalf("resolveConfigFile: %v", err)
	}
	if got != "/home/op/.config/faramir/custom.toml" {
		t.Errorf("resolveConfigFile = %q, want the file the unit names", got)
	}
}

// Nothing listening and no unit is a host with no install. The compiled-in
// default is not the answer: it is a guess, and a command that acted on it
// would report on, or delete, a directory that is not this host's install.
func TestResolveConfigFileFailsWhenNothingAnswers(t *testing.T) {
	pointBrokerUnit(t, "")
	t.Setenv("FARAMIR_CONFIG", "")
	missing := filepath.Join(t.TempDir(), "absent.sock")
	if _, err := resolveConfigFile(missing); err == nil {
		t.Error("a host with no broker, no unit and no environment resolved a " +
			"directory; nothing knows which install that would be")
	}
}

// A broker that answers with something else is the same as one that does not.
func TestResolveConfigFileFailsWhenTheBrokerNamesNoConfig(t *testing.T) {
	pointBrokerUnit(t, "")
	t.Setenv("FARAMIR_CONFIG", "")
	socket := statusBroker(t, "")
	if _, err := resolveConfigFile(socket); err == nil {
		t.Error("a status naming no config resolved a directory")
	}
}

// init is the exception: a host with no install has no broker to ask and no
// unit to read, which is the case init is for.
func TestInitConfigFileFallsBackToTheDefault(t *testing.T) {
	pointBrokerUnit(t, "")
	t.Setenv("FARAMIR_CONFIG", "")
	missing := filepath.Join(t.TempDir(), "absent.sock")
	if got, err := initConfigFile("", missing); err != nil || got != config.DefaultConfigPath {
		t.Errorf("initConfigFile = %q, %v, want %q", got, err, config.DefaultConfigPath)
	}
	if got, err := initConfigFile("/etc/elsewhere", missing); err != nil || got != "/etc/elsewhere/config.toml" {
		t.Errorf("initConfigFile = %q, %v, want the flag to win", got, err)
	}
}

// The unit and its drop-ins, in the order systemd reads them. init refuses a
// config move against the same reader, so a resolver that stopped at the main
// unit would hand init a directory init then refuses as a move: the operator
// passed no --config-dir, and the only way past would be --repoint-config, which
// moves the daemons the other way.
func TestTheUnitReaderTakesTheDropInTheDaemonsLoad(t *testing.T) {
	pointBrokerUnit(t, "[Service]\nUser=faramir-broker\n"+
		"Environment=FARAMIR_CONFIG=/etc/faramir/config.toml\n")
	if err := os.Mkdir(brokerUnit+".d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brokerUnit+".d", "10-moved.conf"),
		[]byte("[Service]\nEnvironment=FARAMIR_CONFIG=/srv/faramir/config.toml\n"),
		0o644); err != nil {
		t.Fatal(err)
	}

	if got, err := unitConfigFile(); err != nil || got != "/srv/faramir/config.toml" {
		t.Errorf("unitConfigFile = %q, %v, want the drop-in's path", got, err)
	}
	t.Setenv("FARAMIR_CONFIG", "")
	missing := filepath.Join(t.TempDir(), "absent.sock")
	got, err := resolveConfigFile(missing)
	if err != nil {
		t.Fatalf("resolveConfigFile: %v", err)
	}
	if got != "/srv/faramir/config.toml" {
		t.Errorf("resolveConfigFile = %q, want the file the daemons load", got)
	}
}
