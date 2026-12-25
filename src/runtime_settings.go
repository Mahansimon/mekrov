package main

import (
	"fmt"
	"time"
)

// Zero preserves the 0.2.0-rc1 defaults for existing config files.
func secondsSetting(n, fallback int) time.Duration {
	if n == 0 {
		n = fallback
	}
	return time.Duration(n) * time.Second
}
func connectTimeout(c Config) time.Duration   { return secondsSetting(c.ConnectTimeoutSec, 10) }
func handshakeTimeout(c Config) time.Duration { return secondsSetting(c.ConnectTimeoutSec, 8) }
func healthInterval(c Config) time.Duration   { return secondsSetting(c.HealthIntervalSec, 2) }
func healthTimeout(c Config) time.Duration    { return secondsSetting(c.HealthTimeoutSec, 2) }
func keepalivePeriod(c Config) time.Duration  { return secondsSetting(c.KeepaliveSec, 10) }
func validateRuntimeSettings(c Config) error {
	for _, f := range []struct {
		name            string
		value, min, max int
	}{
		{"connect timeout", c.ConnectTimeoutSec, 3, 120},
		{"health interval", c.HealthIntervalSec, 1, 60},
		{"health timeout", c.HealthTimeoutSec, 1, 60},
		{"keepalive interval", c.KeepaliveSec, 2, 60},
	} {
		if f.value != 0 && (f.value < f.min || f.value > f.max) {
			return fmt.Errorf("%s must be between %d and %d seconds", f.name, f.min, f.max)
		}
	}
	return nil
}
