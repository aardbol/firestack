package ipn

import (
	"context"
	"errors"
	"net"
	"testing"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/netbirdio/netbird/client/embed"
)

type fakeNetBirdClient struct {
	dialNetwork string
	dialAddress string
	dialErr     error
	serverConn  net.Conn
	dnsInfo     embed.DNSInfo
	dnsErr      error
	routes      []string
	routesErr   error
	runErr      error
	stopCalls   int
	stopErr     error
}

func (f *fakeNetBirdClient) Dial(_ context.Context, network, address string) (net.Conn, error) {
	f.dialNetwork = network
	f.dialAddress = address
	if f.dialErr != nil {
		return nil, f.dialErr
	}
	client, server := net.Pipe()
	f.serverConn = server
	return client, nil
}

func (f *fakeNetBirdClient) DNSInfo() (embed.DNSInfo, error) {
	return f.dnsInfo, f.dnsErr
}

func (f *fakeNetBirdClient) Routes() ([]string, error) {
	return f.routes, f.routesErr
}

func (f *fakeNetBirdClient) RunErr() error { return f.runErr }

func (f *fakeNetBirdClient) Stop(context.Context) error {
	f.stopCalls++
	return f.stopErr
}

func TestNetBirdProxyMetadataDNSAndDial(t *testing.T) {
	fake := &fakeNetBirdClient{
		dnsInfo: embed.DNSInfo{
			IP:            "100.127.255.254",
			Port:          53,
			SearchDomains: []string{"netbird.cloud", "corp.example"},
		},
	}
	p, err := newNetBirdProxyWithClient(context.Background(), "nb", "https://api.netbird.io:443", fake)
	if err != nil {
		t.Fatalf("newNetBirdProxyWithClient: %v", err)
	}

	var _ Proxy = p
	if p.ID() != "nb" {
		t.Fatalf("ID = %q, want nb", p.ID())
	}
	if p.Type() != NETBIRD {
		t.Fatalf("Type = %q, want %q", p.Type(), NETBIRD)
	}
	if p.Status() != TOK {
		t.Fatalf("Status = %d, want TOK", p.Status())
	}
	if p.DNS() != "100.127.255.254:53" {
		t.Fatalf("DNS = %q, want 100.127.255.254:53", p.DNS())
	}
	domains := p.DNSSearchDomains()
	if len(domains) != 2 || domains[0] != "netbird.cloud" || domains[1] != "corp.example" {
		t.Fatalf("DNSSearchDomains = %v", domains)
	}
	if p.Router() == nil || p.Router() != x.Router(p) {
		t.Fatalf("Router() did not return the proxy itself")
	}
	if p.GetAddr() != "https://api.netbird.io:443" {
		t.Fatalf("GetAddr = %q", p.GetAddr())
	}
	if !p.IP4() || !p.IP6() {
		t.Fatalf("expected dual-stack router")
	}
	if p.Dialer() == nil {
		t.Fatal("Dialer() returned nil")
	}

	conn, err := p.Dial("tcp", "100.125.13.220:22")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	defer fake.serverConn.Close()
	if fake.dialNetwork != "tcp" || fake.dialAddress != "100.125.13.220:22" {
		t.Fatalf("client Dial got %s %s", fake.dialNetwork, fake.dialAddress)
	}

	if _, err := p.DialBind("tcp", "127.0.0.1:12345", "100.125.13.220:443"); err != nil {
		t.Fatalf("DialBind: %v", err)
	}
	if fake.dialAddress != "100.125.13.220:443" {
		t.Fatalf("DialBind client address = %q", fake.dialAddress)
	}
	if fake.serverConn != nil {
		_ = fake.serverConn.Close()
	}
}

func TestNetBirdProxyPauseResumeStop(t *testing.T) {
	fake := &fakeNetBirdClient{}
	p, err := newNetBirdProxyWithClient(context.Background(), "nb", "https://api.netbird.io:443", fake)
	if err != nil {
		t.Fatalf("newNetBirdProxyWithClient: %v", err)
	}

	if !p.Pause() {
		t.Fatal("Pause returned false")
	}
	if p.Status() != TPU {
		t.Fatalf("status after pause = %d, want TPU", p.Status())
	}
	if _, err := p.Dial("tcp", "1.2.3.4:80"); err == nil {
		t.Fatal("Dial while paused unexpectedly succeeded")
	}
	if !p.Resume() {
		t.Fatal("Resume returned false")
	}
	if p.Status() != TOK {
		t.Fatalf("status after resume = %d, want TOK", p.Status())
	}

	if err := p.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if fake.stopCalls != 1 {
		t.Fatalf("client Stop called %d times, want 1", fake.stopCalls)
	}
	if p.Status() != END {
		t.Fatalf("status after stop = %d, want END", p.Status())
	}
	if _, err := p.Dial("tcp", "1.2.3.4:80"); err == nil {
		t.Fatal("Dial after stop unexpectedly succeeded")
	}
}

func TestNetBirdProxyDialErrorMarksNotOK(t *testing.T) {
	fake := &fakeNetBirdClient{dialErr: errors.New("dial failed")}
	p, err := newNetBirdProxyWithClient(context.Background(), "nb", "addr", fake)
	if err != nil {
		t.Fatalf("newNetBirdProxyWithClient: %v", err)
	}
	if _, err := p.Dial("tcp", "1.2.3.4:80"); err == nil {
		t.Fatal("Dial unexpectedly succeeded")
	}
	if p.Status() != TKO {
		t.Fatalf("status after failed dial = %d, want TKO", p.Status())
	}
}

func TestNetBirdProxyNoDNSOnInfoError(t *testing.T) {
	fake := &fakeNetBirdClient{dnsErr: errors.New("not started")}
	p, err := newNetBirdProxyWithClient(context.Background(), "nb", "addr", fake)
	if err != nil {
		t.Fatalf("newNetBirdProxyWithClient: %v", err)
	}
	if got := p.DNS(); got != "" {
		t.Fatalf("DNS = %q, want empty", got)
	}
	if got := p.DNSSearchDomains(); len(got) != 0 {
		t.Fatalf("DNSSearchDomains = %v, want empty", got)
	}
}

func TestNetBirdProxyRouterClaimsOnlyNetbirdRoutes(t *testing.T) {
	fake := &fakeNetBirdClient{routes: []string{"100.125.0.0/16", "10.10.0.0/16"}}
	p, err := newNetBirdProxyWithClient(context.Background(), "nb", "addr", fake)
	if err != nil {
		t.Fatalf("newNetBirdProxyWithClient: %v", err)
	}
	if !p.Contains("", "100.125.13.220") {
		t.Fatal("overlay IP not claimed")
	}
	if p.Contains("", "8.8.8.8") {
		t.Fatal("public IP unexpectedly claimed")
	}
	if got, err := p.Next("", "100.125.13.220"); err != nil || got != "100.125.0.0/16" {
		t.Fatalf("Next = %q, %v; want 100.125.0.0/16", got, err)
	}
	if _, err := p.Next("", "8.8.8.8"); err == nil {
		t.Fatal("Next for public IP unexpectedly succeeded")
	}
	if !p.Reaches("100.125.13.220:22") || p.Reaches("8.8.8.8:443") {
		t.Fatal("Reaches route matching wrong")
	}
}
