package main

import (
	"testing"
	"time"
)

func TestRuntimeSettingsDefaultsAndValidation(t *testing.T) {
	var c Config
	if connectTimeout(c) != 10*time.Second || healthInterval(c) != 2*time.Second || healthTimeout(c) != 2*time.Second || keepalivePeriod(c) != 10*time.Second {
		t.Fatal("legacy defaults changed")
	}
	c.ConnectTimeoutSec = 30
	c.KeepaliveSec = 15
	c.HealthIntervalSec = 5
	c.HealthTimeoutSec = 10
	if e := validateRuntimeSettings(c); e != nil {
		t.Fatal(e)
	}
	if connectTimeout(c) != 30*time.Second || keepalivePeriod(c) != 15*time.Second || healthInterval(c) != 5*time.Second || healthTimeout(c) != 10*time.Second {
		t.Fatal("configured values ignored")
	}
	c.KeepaliveSec = 1
	if validateRuntimeSettings(c) == nil {
		t.Fatal("accepted out-of-range option")
	}
}

func TestConfiguredKeepaliveReachesCarriers(t *testing.T) {
	c := Config{KeepaliveSec: 17, ConnectTimeoutSec: 25}
	if yamConfig(c).KeepAliveInterval != 17*time.Second {
		t.Fatal("yamux keepalive not applied")
	}
	q := qConfig(false, c)
	if q.KeepAlivePeriod != 17*time.Second || q.HandshakeIdleTimeout != 25*time.Second || q.MaxIdleTimeout < 51*time.Second {
		t.Fatal("QUIC tuning not applied")
	}
}
