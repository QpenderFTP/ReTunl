// ReTunl. Modified 2026-12-15. GPL-3.0-or-later.
package route

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/control"
)

func TestRetunlPath(t *testing.T) {
	a := netip.MustParsePrefix("192.0.2.5/24")
	b := netip.MustParsePrefix("2001:db8::1/64")
	gw := netip.MustParseAddr("192.0.2.1")
	alt := netip.MustParseAddr("192.0.2.2")
	i := control.Interface{Index: 4, Name: "test", MTU: 1500, Flags: net.FlagUp, Addresses: []netip.Prefix{a, b}}
	old := retunlIdentity(&i, []netip.Addr{gw}, nil, false)
	if !old.same(old) {
		t.Fatal("identical path")
	}
	for _, c := range []struct {
		name   string
		modify func(*control.Interface)
		keep   bool
	}{
		{"IPv6 only change, IPv4 tunnel", func(i *control.Interface) { i.Addresses = []netip.Prefix{a} }, true},
		{"reordered", func(i *control.Interface) { i.Addresses = []netip.Prefix{b, a} }, true},
		{"MTU", func(i *control.Interface) { i.MTU = 1400 }, false},
		{"interface", func(i *control.Interface) { i.Index++ }, false},
		{"device", func(i *control.Interface) { i.HardwareAddr = net.HardwareAddr{1, 2, 3, 4, 5, 6} }, false},
		{"address", func(i *control.Interface) { i.Addresses = []netip.Prefix{netip.MustParsePrefix("192.0.2.8/24")} }, false},
		{"link down", func(i *control.Interface) { i.Flags = 0 }, false},
		{"no v4", func(i *control.Interface) { i.Addresses = []netip.Prefix{b} }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			next := i
			c.modify(&next)
			if retunlIdentity(&next, []netip.Addr{gw}, nil, false).same(old) != c.keep {
				t.Fatal("wrong reset decision")
			}
		})
	}
	if retunlIdentity(&i, []netip.Addr{alt}, nil, false).same(old) || retunlIdentity(&i, nil, nil, false).same(old) || (retunlPath{}).same(retunlPath{}) {
		t.Fatal("gateway or unknown route")
	}
	dual := retunlIdentity(&i, []netip.Addr{gw}, nil, true)
	i.Addresses = []netip.Prefix{a}
	if retunlIdentity(&i, []netip.Addr{gw}, nil, true).same(dual) {
		t.Fatal("dual-stack change")
	}
}

type testRetunlRouter struct {
	adapter.Router
	refreshed int
}

func (r *testRetunlRouter) ResetNetwork() { r.refreshed++ }

type testRetunlInbound struct {
	adapter.Inbound
	purged int
}

func (i *testRetunlInbound) InterfaceUpdated(context.Context) { i.purged++ }

type testRetunlInbounds struct {
	adapter.InboundManager
	in *testRetunlInbound
}

func (m testRetunlInbounds) Inbounds() []adapter.Inbound { return []adapter.Inbound{m.in} }

type testRetunlEndpoints struct{ adapter.EndpointManager }

func (testRetunlEndpoints) Endpoints() []adapter.Endpoint { return nil }

type testRetunlOutbounds struct{ adapter.OutboundManager }

func (testRetunlOutbounds) Outbounds() []adapter.Outbound { return nil }

func TestRetunlNetworkUpdate(t *testing.T) {
	// Exercise the real network manager and connection tracker without changing Windows.
	logger := log.NewNOPFactory().Logger()
	ctx := context.Background()
	conns := NewConnectionManager(ctx, logger)
	router := new(testRetunlRouter)
	inbound := new(testRetunlInbound)
	m := &NetworkManager{logger: logger, router: router, connectionManager: conns,
		inbound: testRetunlInbounds{in: inbound}, endpoint: testRetunlEndpoints{}, outbound: testRetunlOutbounds{}}
	prev, mode := retunlRouteLookup, retunlMode
	defer func() { retunlRouteLookup = prev; retunlMode = mode }()
	retunlMode = "ipv4"
	gateway := "192.0.2.1"
	retunlRouteLookup = func(int, bool) ([]netip.Addr, bool) { return []netip.Addr{netip.MustParseAddr(gateway)}, true }
	i := &control.Interface{Index: 90001, MTU: 1500, Flags: net.FlagUp, Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.5/24")}}
	m.updateInterface(ctx, i)
	a, b := net.Pipe()
	defer b.Close()
	conns.TrackConn(a)
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	conns.TrackPacketConn(u)
	for j := 0; j < 4; j++ {
		m.networkResetPending = true
		m.updateInterface(ctx, i)
		if conns.Count() != 2 || inbound.purged != 0 || router.refreshed != j+1 {
			t.Fatal("unchanged path closed streams or skipped DNS refresh")
		}
	}
	gateway = "192.0.2.2"
	m.networkResetPending = true
	m.updateInterface(ctx, i)
	if conns.Count() != 0 || inbound.purged != 1 || router.refreshed != 5 {
		t.Fatal("real change did not fully reset")
	}
}
