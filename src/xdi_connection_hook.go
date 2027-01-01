package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"sync"
)

var connectionInstallXDI = installXDI
var connectionRemoveXDI = removeXDI
var connectionCurrentXDIPID = xdiCurrentPID

func init() { connectionXDIStarter = startXDIConnectionCase }
func startXDIConnectionCase(ctx context.Context, p connectionPlan, c connectionCase, role string) (func() error, func() error, error) {
	if e := ctx.Err(); e != nil {
		return nil, nil, e
	}
	ctrl, pub, target := connectionPorts(p, c)
	name := p.ID + "-" + c.ID
	conf := XDIConfig{Name: name, Role: role, Host: p.Host, Control: ctrl, Published: pub, Target: target, Protocol: c.Protocol, Token: base64.RawURLEncoding.EncodeToString(connectionKey(p, c, "carrier")), TargetHost: "127.0.0.1", Preset: "turbo"}
	if role == "server" {
		conf.PublishHost = "127.0.0.1"
	} // isolated echo probe, never public
	if c.ID != "xdi-rvs" || c.Protocol != "tcp" {
		return nil, nil, errors.New("unsupported xDiRvs Connection Test case")
	}
	if e := connectionInstallXDI(conf, true); e != nil {
		return nil, nil, e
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
