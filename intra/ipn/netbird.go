// Copyright (c) 2027 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package ipn

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/dialers"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/protect"
	"github.com/netbirdio/netbird/client/embed"
)

const (
	NETBIRD = "netbird"

	netbirdStartTimeout = 30 * time.Second
	netbirdDialTimeout  = 30 * time.Second
	netbirdStopTimeout  = 15 * time.Second
)

type nbClient interface {
	Dial(ctx context.Context, network, address string) (net.Conn, error)
	DNSInfo() (embed.DNSInfo, error)
	Routes() ([]string, error)
	RunErr() error
	Stop(ctx context.Context) error
}

// NetBirdConfig contains the options needed to start an embedded NetBird client.
type NetBirdConfig struct {
	DeviceName            string
	SetupKey              string
	JWTToken              string
	PrivateKey            string
	ManagementURL         string
	ConfigPath            string
	StatePath             string
	BlockInbound          bool
	DisableIPv6           bool
	IFaceDiscover         embed.IFaceDiscover
	NetworkChangeListener embed.NetworkChangeListener
}

type netbird struct {
	NoProxy

	id   string
	addr string

	ctx  context.Context
	done context.CancelFunc

	client nbClient

	hdl  uint64
	dhdl uint64

	status   atomic.Int32
	lastdial atomic.Int64
	lastaddr atomic.Pointer[string]

	routes   atomic.Pointer[[]netip.Prefix]
	routesAt atomic.Int64
}

var _ Proxy = (*netbird)(nil)

// NewNetBirdProxy starts an embedded NetBird client and returns it as a proxy.
func NewNetBirdProxy(pctx context.Context, id string, ctl protect.Controller, cfg *NetBirdConfig) (*netbird, error) {
	if cfg == nil {
		return nil, errMissingProxyOpt
	}
	if pctx == nil {
		pctx = context.Background()
	}
	setNetbirdProtect(ctl, id)

	opts := embed.Options{
		DeviceName:            cfg.DeviceName,
		SetupKey:              cfg.SetupKey,
		JWTToken:              cfg.JWTToken,
		PrivateKey:            cfg.PrivateKey,
		ManagementURL:         cfg.ManagementURL,
		ConfigPath:            cfg.ConfigPath,
		StatePath:             cfg.StatePath,
		BlockInbound:          cfg.BlockInbound,
		DisableIPv6:           cfg.DisableIPv6,
		IFaceDiscover:         cfg.IFaceDiscover,
		NetworkChangeListener: cfg.NetworkChangeListener,
		LogLevel:              "warn",
	}
	client, err := embed.New(opts)
	if err != nil {
		log.E("proxy: netbird: new(%s): %v", id, err)
		return nil, err
	}

	startCtx, cancel := context.WithTimeout(pctx, netbirdStartTimeout)
	defer cancel()
	if err := client.Start(startCtx); err != nil {
		log.E("proxy: netbird: start(%s): %v", id, err)
		return nil, err
	}

	addr := cfg.ManagementURL
	if addr == "" {
		addr = "https://api.netbird.io:443"
	}
	return newNetBirdProxyWithClient(pctx, id, addr, client)
}

func newNetBirdProxyWithClient(pctx context.Context, id, addr string, client nbClient) (*netbird, error) {
	if client == nil {
		return nil, errMissingProxyOpt
	}
	if pctx == nil {
		pctx = context.Background()
	}
	ctx, done := context.WithCancel(pctx)
	h := &netbird{
		id:     id,
		addr:   addr,
		ctx:    ctx,
		done:   done,
		client: client,
	}
	h.status.Store(TOK)
	h.setSince(now())
	h.hdl = core.Loc(h)
	h.dhdl = core.Loc(h)
	h.refreshRoutes(true)
	log.I("proxy: netbird: created %s (%s)", id, addr)
	return h, nil
}

const netbirdRoutesTTL = 30 * time.Second

func (h *netbird) refreshRoutes(force bool) []netip.Prefix {
	nowms := now()
	if !force {
		if cur := h.routes.Load(); cur != nil && len(*cur) > 0 &&
			nowms-h.routesAt.Load() < netbirdRoutesTTL.Milliseconds() {
			return *cur
		}
	}
	raw, err := h.client.Routes()
	if err != nil {
		log.W("proxy: netbird: %s routes: %v", h.id, err)
		if cur := h.routes.Load(); cur != nil {
			return *cur
		}
		return nil
	}
	prefixes := make([]netip.Prefix, 0, len(raw))
	seen := make(map[netip.Prefix]struct{}, len(raw))
	for _, s := range raw {
		var pref netip.Prefix
		if p, perr := netip.ParsePrefix(s); perr == nil {
			pref = p.Masked()
		} else if a, aerr := netip.ParseAddr(s); aerr == nil {
			a = a.Unmap()
			bits := 128
			if a.Is4() {
				bits = 32
			}
			pref = netip.PrefixFrom(a, bits)
		} else {
			continue
		}
		if _, ok := seen[pref]; ok {
			continue
		}
		seen[pref] = struct{}{}
		prefixes = append(prefixes, pref)
	}
	sort.Slice(prefixes, func(i, j int) bool {
		return prefixes[i].Bits() > prefixes[j].Bits()
	})
	h.routes.Store(&prefixes)
	h.routesAt.Store(nowms)
	return prefixes
}

func (h *netbird) matchRoute(ip netip.Addr) (netip.Prefix, bool) {
	ip = ip.Unmap()
	for _, p := range h.refreshRoutes(false) {
		if p.Contains(ip) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// Contains implements x.Router. Only NetBird overlay and routed prefixes are claimed.
func (h *netbird) Contains(_, ippOrCidr string) bool {
	p, err := core.IP2Cidr2(ippOrCidr)
	if err != nil {
		return false
	}
	_, ok := h.matchRoute(p.Addr())
	return ok
}

// Next implements x.Router.
func (h *netbird) Next(_, ippOrCidr string) (string, error) {
	p, err := core.IP2Cidr2(ippOrCidr)
	if err != nil {
		return "", err
	}
	if route, ok := h.matchRoute(p.Addr()); ok {
		return route.String(), nil
	}
	return "", syscall.EHOSTUNREACH
}

// Reaches implements x.Router.
func (h *netbird) Reaches(hostportOrIPPortCsv string) bool {
	if len(hostportOrIPPortCsv) <= 0 {
		return true
	}
	ips := dialers.For(hostportOrIPPortCsv)
	return slices.ContainsFunc(ips, func(ip netip.Addr) bool {
		_, ok := h.matchRoute(ip)
		return ok
	})
}

// Self implements x.Router.
func (h *netbird) Self(string) bool { return false }

// Handle implements Proxy.
func (h *netbird) Handle() uint64 { return h.hdl }

// DialerHandle implements Proxy.
func (h *netbird) DialerHandle() uint64 { return h.dhdl }

// ID implements x.Proxy.
func (h *netbird) ID() string { return h.id }

// Type implements x.Proxy.
func (h *netbird) Type() string { return NETBIRD }

// Router implements x.Proxy.
func (h *netbird) Router() x.Router { return h }

// GetAddr implements x.Proxy.
func (h *netbird) GetAddr() string { return h.addr }

// DNS implements x.Proxy.
func (h *netbird) DNS() string {
	info, err := h.client.DNSInfo()
	if err != nil || info.IP == "" {
		return nodns
	}
	port := info.Port
	if port <= 0 {
		port = 53
	}
	return net.JoinHostPort(info.IP, strconv.Itoa(port))
}

// DNSSearchDomains implements Proxy.
func (h *netbird) DNSSearchDomains() []string {
	info, err := h.client.DNSInfo()
	if err != nil {
		return nil
	}
	return append([]string(nil), info.SearchDomains...)
}

// Dial implements Proxy.
func (h *netbird) Dial(network, addr string) (protect.Conn, error) {
	if err := candial(&h.status); err != nil {
		return nil, err
	}
	h.lastdial.Store(now())

	ctx, cancel := context.WithTimeout(h.ctx, netbirdDialTimeout)
	defer cancel()
	c, err := h.client.Dial(ctx, network, addr)
	if err == nil && c != nil {
		if a, ok := laddr(c); ok {
			h.lastaddr.Store(&a)
		}
	}
	if err != nil {
		log.W("proxy: netbird: %s dial(%s) %s => %s: %v", h.id, network, h.GetAddr(), addr, err)
	}
	localDialStatus(&h.status, err)
	return c, err
}

// DialBind implements Proxy.
func (h *netbird) DialBind(network, _, remote string) (protect.Conn, error) {
	return h.Dial(network, remote)
}

// Dialer implements Proxy.
func (h *netbird) Dialer() protect.RDialer { return h }

// Status implements x.Proxy.
func (h *netbird) Status() int32 {
	st := h.status.Load()
	if st == END || st == TPU {
		return st
	}
	if h.client.RunErr() != nil {
		return TKO
	}
	return st
}

// Ping implements x.Proxy.
func (h *netbird) Ping() bool {
	return h.Status() == TOK
}

// Pause implements x.Proxy.
func (h *netbird) Pause() bool {
	st := h.status.Load()
	if st == END {
		return false
	}
	return h.status.CompareAndSwap(st, TPU)
}

// Resume implements x.Proxy.
func (h *netbird) Resume() bool {
	if h.status.Load() != TPU {
		return false
	}
	return h.status.CompareAndSwap(TPU, TOK)
}

// Refresh implements x.Proxy.
func (h *netbird) Refresh() error { return nil }

// Stop implements x.Proxy.
func (h *netbird) Stop() error {
	if h.status.Swap(END) == END {
		return nil
	}
	h.done()
	ctx, cancel := context.WithTimeout(context.Background(), netbirdStopTimeout)
	defer cancel()
	err := h.client.Stop(ctx)
	log.I("proxy: netbird: stopped %s (err=%v)", h.id, err)
	return err
}

// OnProtoChange implements Proxy.
func (h *netbird) OnProtoChange(LinkProps) (string, bool) { return "", false }
