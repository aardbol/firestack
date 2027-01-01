// Copyright (c) 2027 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package backend

const (
	// NETBIRD is the proxy type for embedded NetBird peers.
	NETBIRD = "netbird"
)

// NetBirdConfig carries options for creating and logging into an embedded
// NetBird client. Fields are unexported; use the Set and getter methods.
type NetBirdConfig struct {
	deviceName    string
	setupKey      string
	jwtToken      string
	privateKey    string
	managementURL string
	configPath    string
	statePath     string
	blockInbound  bool
	disableIPv6   bool
}

func NewNetBirdConfig() *NetBirdConfig { return &NetBirdConfig{} }

func (c *NetBirdConfig) SetDeviceName(v string) { c.deviceName = v }
func (c *NetBirdConfig) DeviceName() string     { return c.deviceName }

func (c *NetBirdConfig) SetSetupKey(v string) { c.setupKey = v }
func (c *NetBirdConfig) SetupKey() string     { return c.setupKey }

func (c *NetBirdConfig) SetJWTToken(v string) { c.jwtToken = v }
func (c *NetBirdConfig) JWTToken() string     { return c.jwtToken }

func (c *NetBirdConfig) SetPrivateKey(v string) { c.privateKey = v }
func (c *NetBirdConfig) PrivateKey() string     { return c.privateKey }

func (c *NetBirdConfig) SetManagementURL(v string) { c.managementURL = v }
func (c *NetBirdConfig) ManagementURL() string     { return c.managementURL }

func (c *NetBirdConfig) SetConfigPath(v string) { c.configPath = v }
func (c *NetBirdConfig) ConfigPath() string     { return c.configPath }

func (c *NetBirdConfig) SetStatePath(v string) { c.statePath = v }
func (c *NetBirdConfig) StatePath() string     { return c.statePath }

func (c *NetBirdConfig) SetBlockInbound(v bool) { c.blockInbound = v }
func (c *NetBirdConfig) BlockInbound() bool     { return c.blockInbound }

func (c *NetBirdConfig) SetDisableIPv6(v bool) { c.disableIPv6 = v }
func (c *NetBirdConfig) DisableIPv6() bool     { return c.disableIPv6 }

// NetBirdLogin is an in-progress interactive SSO login.
type NetBirdLogin interface {
	UserCode() string
	VerificationURI() string
	VerificationURIComplete() string
	ExpiresIn() int32
	Interval() int32
	Await() (string, error)
	Close() error
}
