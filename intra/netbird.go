// Copyright (c) 2027 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"context"
	"errors"
	"time"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/netbirdio/netbird/client/embed"
)

const (
	netbirdAuthTimeout = 30 * time.Second
	netbirdWaitTimeout = 6 * time.Minute
)

func netBirdEmbedOptions(cfg *x.NetBirdConfig) embed.Options {
	return embed.Options{
		DeviceName:    cfg.DeviceName(),
		ManagementURL: cfg.ManagementURL(),
		ConfigPath:    cfg.ConfigPath(),
		StatePath:     cfg.StatePath(),
		BlockInbound:  cfg.BlockInbound(),
		DisableIPv6:   cfg.DisableIPv6(),
		LogLevel:      "warn",
	}
}

// NetBirdIsSSOSupported reports whether the management server supports SSO.
func NetBirdIsSSOSupported(cfg *x.NetBirdConfig) (bool, error) {
	if cfg == nil {
		return false, errors.New("netbird: nil config")
	}
	client, err := embed.New(netBirdEmbedOptions(cfg))
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), netbirdAuthTimeout)
	defer cancel()
	return client.IsSSOSupported(ctx)
}

// NetBirdIsLoginRequired reports whether the peer needs interactive login.
func NetBirdIsLoginRequired(cfg *x.NetBirdConfig) (bool, error) {
	if cfg == nil {
		return false, errors.New("netbird: nil config")
	}
	client, err := embed.New(netBirdEmbedOptions(cfg))
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), netbirdAuthTimeout)
	defer cancel()
	return client.IsLoginRequired(ctx)
}

// NetBirdStartLogin begins an interactive SSO login. The returned login exposes
// the URL/code to show the user; call Await to complete it and Close when done.
func NetBirdStartLogin(cfg *x.NetBirdConfig) (x.NetBirdLogin, error) {
	if cfg == nil {
		return nil, errors.New("netbird: nil config")
	}
	client, err := embed.New(netBirdEmbedOptions(cfg))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), netbirdAuthTimeout)
	defer cancel()
	login, err := client.StartSSOLogin(ctx)
	if err != nil {
		return nil, err
	}
	return &netbirdLogin{login: login}, nil
}

type netbirdLogin struct {
	login *embed.SSOLogin
}

func (l *netbirdLogin) UserCode() string {
	return l.login.Info().UserCode
}

func (l *netbirdLogin) VerificationURI() string {
	return l.login.Info().VerificationURI
}

func (l *netbirdLogin) VerificationURIComplete() string {
	return l.login.Info().VerificationURIComplete
}

func (l *netbirdLogin) ExpiresIn() int32 {
	return int32(l.login.Info().ExpiresIn)
}

func (l *netbirdLogin) Interval() int32 {
	return int32(l.login.Info().Interval)
}

func (l *netbirdLogin) Await() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), netbirdWaitTimeout)
	defer cancel()
	return l.login.Wait(ctx)
}

func (l *netbirdLogin) Close() error {
	return l.login.Close()
}
