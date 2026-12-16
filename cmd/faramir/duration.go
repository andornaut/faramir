package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// durationSeconds accepts bare seconds and Go durations. It rejects fractional
// seconds because the broker stores whole seconds.
func durationSeconds(flag, value string) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, nil
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		return seconds, checkSeconds(flag, seconds)
	}
	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not a duration (90s, 5m) or a number of seconds", flag, value)
	}
	if d%time.Second != 0 {
		return 0, fmt.Errorf("%s: %q is not whole seconds", flag, value)
	}
	seconds := int(d / time.Second)
	return seconds, checkSeconds(flag, seconds)
}

// asDuration spells a default for --help. The defaults are kept in seconds,
// being what the config stores, and printing one as a bare number beside a
// flag that takes a duration is how a caller learns the wrong spelling.
func asDuration(seconds int) string {
	return (time.Duration(seconds) * time.Second).String()
}

// checkSeconds refuses a negative duration. Zero is not refused: it is how
// every one of these flags says "no value of my own", which the broker and the
// config read as their own default.
func checkSeconds(flag string, seconds int) error {
	if seconds < 0 {
		return fmt.Errorf("%s must not be negative", flag)
	}
	return nil
}
