// Copyright (c) 2027 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package ipn

import (
	x "github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/log"
)

type netBirdIFaceDiscover func() string

func (f netBirdIFaceDiscover) IFaces() (string, error) {
	return f(), nil
}

func netBirdConfigFromBackend(c *x.NetBirdConfig) *NetBirdConfig {
	if c == nil {
		return nil
	}
	return &NetBirdConfig{
		DeviceName:    c.DeviceName(),
		SetupKey:      c.SetupKey(),
		JWTToken:      c.JWTToken(),
		PrivateKey:    c.PrivateKey(),
		ManagementURL: c.ManagementURL(),
		ConfigPath:    c.ConfigPath(),
		StatePath:     c.StatePath(),
		BlockInbound:  c.BlockInbound(),
		DisableIPv6:   c.DisableIPv6(),
	}
}

// AddNetBirdProxy implements x.Proxies.
func (pxr *proxifier) AddNetBirdProxy(id string, cfg *x.NetBirdConfig) (x.Proxy, error) {
	defer core.Recover(core.Exit11, "pxr.AddNetBirdProxy."+id)

	if len(id) <= 0 || cfg == nil {
		return nil, errAddProxy
	}
	ncfg := netBirdConfigFromBackend(cfg)
	if pxr.netbirdIFaces != nil {
		ncfg.IFaceDiscover = netBirdIFaceDiscover(pxr.netbirdIFaces)
	}
	p, err := NewNetBirdProxy(pxr.ctx, id, pxr.ctl, ncfg)
	if err != nil {
		return nil, err
	}
	if !pxr.add(p) {
		_ = p.Stop()
		return nil, errAddProxy
	}
	log.I("proxy: netbird: added %s", id)
	return p, nil
}
