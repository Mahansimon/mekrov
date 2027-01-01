package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"math/big"
	"sync"
)

var connectionInstallXDI = installXDI
var connectionRemoveXDI = removeXDI
var connectionCurrentXDIPID = xdiCurrentPID

// Logical ICMP identifiers do not occupy TCP or UDP sockets. Pick a fresh
// identifier independently of the test TCP port range and transmit the same
// value to both hosts in the pairing plan. installXDI still checks for a
// concurrent collision under its manager lock and never replaces an instance.
func pickXDITestLogicalID(extra ...int) (int, error) {
	occupied := make(map[int]bool)
	for _, id := range extra {
		if id != 0 {
			occupied[id] = true
		}
	}
	for _, name := range xdiNames() {
		c, err := loadXDI(name)
		if err != nil {
			return 0, fmt.Errorf("cannot inspect xDiRvs logical IDs: %w", err)
		}
		occupied[c.Control] = true
	}
	start, err := rand.Int(rand.Reader, big.NewInt(xdiTestLogicalIDCount))
	if err != nil {
		return 0, err
	}
	return chooseXDITestLogicalID(xdiTestLogicalIDMin+int(start.Int64()), occupied)
}

const xdiTestLogicalIDMin = 1024
const xdiTestLogicalIDCount = 65536 - xdiTestLogicalIDMin

func chooseXDITestLogicalID(start int, occupied map[int]bool) (int, error) {
	if start < xdiTestLogicalIDMin || start > 65535 {
		return 0, errors.New("invalid xDiRvs temporary logical ID start")
	}
	for i := 0; i < xdiTestLogicalIDCount; i++ {
		id := xdiTestLogicalIDMin + (start-xdiTestLogicalIDMin+i)%xdiTestLogicalIDCount
		if !occupied[id] {
			return id, nil
		}
	}
	return 0, errors.New("no unused xDiRvs temporary logical ID available")
}

func init() { connectionXDIStarter = startXDIConnectionCase }
func startXDIConnectionCase(ctx context.Context, p connectionPlan, c connectionCase, role string) (func() error, func() error, error) {
	if e := ctx.Err(); e != nil {
		return nil, nil, e
	}
	ctrl, pub, target := connectionPorts(p, c)
	if id := connectionXDILogicalID(p, c); id != 0 {
		if id < xdiTestLogicalIDMin || id > 65535 {
			return nil, nil, errors.New("invalid xDiRvs Connection Test logical ID")
		}
		ctrl = id
	}
	name := p.ID + "-" + c.ID
	host := p.Host
	if p.XDIPeerIP != "" {
		host = p.XDIPeerIP
	}
	if !xdiIP(host, false) {
		return nil, nil, errors.New("xDiRvs Connection Test requires the literal Iran server IP (not a DNS name)")
	}
	conf := XDIConfig{Name: name, Role: role, Host: host, Control: ctrl, Published: pub, Target: target, Protocol: c.Protocol, Token: base64.RawURLEncoding.EncodeToString(connectionKey(p, c, "carrier")), TargetHost: "127.0.0.1", Preset: p.XDIPreset, ICMPGuard: p.XDIGuard}
	if role == "server" {
		conf.PublishHost = "127.0.0.1"
	} // isolated echo probe, never public
	if !c.XDI || (c.Protocol != "tcp" && c.Protocol != "udp") {
		return nil, nil, errors.New("unsupported xDiRvs Connection Test case")
	}
	if e := connectionInstallXDI(conf, true); e != nil {
		return nil, nil, fmt.Errorf("xDiRvs %s test (logical ID %d): %w", role, ctrl, e)
	}
	var once sync.Once
	var cleanupErr error
	close := func() error {
		once.Do(func() {
			if cleanupErr = connectionRemoveXDI(name); cleanupErr != nil {
				log.Printf("xDiRvs temporary cleanup %s failed: %v", name, cleanupErr)
			}
		})
		return cleanupErr
	}
	if e := ctx.Err(); e != nil {
		close()
		return nil, nil, errors.Join(e, cleanupErr)
	}
	failed := func() error {
		// Disconnected/Waiting is not definitive failure during peer startup.
		// The actual authenticated application probe establishes success.
		if connectionCurrentXDIPID(name) == "" {
			return fmt.Errorf("xDiRvs test service %s is not running", name)
		}
		return nil
	}
	return close, failed, nil
}
