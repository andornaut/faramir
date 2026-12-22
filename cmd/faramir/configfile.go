package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/andornaut/faramir/internal/brokerclient"
	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/hostunit"
)

// brokerUnit records the config the daemons loaded. A variable so a test can
// point it at a fixture, and taken from install rather than written out again:
// init refuses a config move against the same file.
var brokerUnit = hostunit.Path(hostunit.BrokerUnit)

// unitConfigFile reads the config path out of the broker's unit and its
// drop-ins, or "" when no unit or assignment names one. Unreadable files and
// unsupported declarations are errors, so discovery cannot silently select
// another install. The same reader guards init against a config move.
func unitConfigFile() (string, error) {
	return hostunit.ConfigFile(brokerUnit)
}

// configFileFrom prefers the exact file reported by the broker over the unit.
// Neither answering is an error rather than the compiled-in default. A caller
// cannot be expected to know where the config lives, and the default is a
// guess: acting on the wrong install is worse than saying which install could
// not be found.
func configFileFrom(st brokerclient.Status) (string, error) {
	if st.ConfigFile != "" {
		return st.ConfigFile, nil
	}
	path, err := unitConfigFile()
	if err != nil {
		return "", err
	}
	if path != "" {
		return path, nil
	}
	return "", errNoInstall
}

// findConfigFile is configFileFrom with $FARAMIR_CONFIG in front of it, which
// is the whole ladder every command but init climbs. The same variable the
// daemons are given by their units and the one config.Load reads: not a way for
// a caller to name an install it happens to know about, but the way out of the
// case configFileFrom ends in, a host whose broker is down and whose unit is
// gone still having an operator who can say where the config is.
func findConfigFile(st brokerclient.Status) (string, error) {
	path := os.Getenv("FARAMIR_CONFIG")
	if path == "" {
		return configFileFrom(st)
	}
	// The file, not the directory it is in. The flag this replaced took a
	// directory, so an operator migrating writes FARAMIR_CONFIG=/etc/faramir by
	// hand, and reading it as a file would make the install /etc: `block add`
	// would then write a new /etc/config.toml, which is the wrong install this
	// whole ladder exists to refuse.
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return "", fmt.Errorf("FARAMIR_CONFIG=%s is a directory, not a config file", path)
	}
	return path, nil
}

// errNoInstall names both places that were asked, so the operator knows which
// one to repair rather than which directory to pass.
var errNoInstall = fmt.Errorf("no install found: the broker did not answer and %s "+
	"names no config file. Set FARAMIR_CONFIG to the config file", brokerUnit)

func resolveConfigFile(socketPath string) (string, error) {
	return findConfigFile(brokerclient.AskStatus(socketPath))
}

// Listings must distinguish a missing file from an empty configuration.
func installedConfigFile(socketPath string) (string, error) {
	path, err := resolveConfigFile(socketPath)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("config not found: %s", path)
	}
	return path, nil
}

// initConfigFile is where init provisions to. Unlike every other command this
// one takes a flag and falls back to the compiled-in default: a host with no
// install has no broker to ask and no unit to read, which is the case init is
// for, and it is the one command whose caller does decide where the config
// goes.
//
// configFileFrom rather than findConfigFile, so $FARAMIR_CONFIG is not a step.
// It is a variable an operator exports for a shell and `sudo -E` carries
// through, and a leftover from an earlier command must not be what decides
// where a host is provisioned.
func initConfigFile(explicit, socketPath string) (string, error) {
	if explicit != "" {
		return config.FileIn(explicit), nil
	}
	path, err := configFileFrom(brokerclient.AskStatus(socketPath))
	if err == nil {
		return path, nil
	}
	if !errors.Is(err, errNoInstall) {
		return "", err
	}
	return config.DefaultConfigPath, nil
}

// loadResolved finds this host's config and loads it. The resolution failure is
// returned as the load failure: both say this command has no install to act on,
// and every caller prints them the same way.
//
// The same ladder the commands that act on the install climb, ending the same
// way, or a host whose config moved and whose unit is gone would have `faramir
// logs` read one install while `faramir block ls` refused to guess at another.
func loadResolved(socketPath string) (*config.Config, error) {
	path, err := findConfigFile(brokerclient.AskStatus(socketPath))
	if err != nil {
		return nil, err
	}
	return config.Load(path)
}

// loadDaemonConfig is loadResolved for the three daemon entry points, which
// under systemd are pointed at their config by FARAMIR_CONFIG in the unit.
//
// The running broker is not a step here, unlike loadResolved: this process may
// be about to bind the broker's own socket, and connecting to it would
// socket-activate the installed daemon and leave the two contending for the
// path. The unit answers the same question without the round trip.
func loadDaemonConfig() (*config.Config, error) {
	// A zero status rather than one asked for, which is what skips the broker:
	// there is no separate ladder here, only one with its first rung unclimbed.
	path, err := findConfigFile(brokerclient.Status{})
	if err != nil {
		return nil, err
	}
	return config.Load(path)
}
