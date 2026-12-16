// ReTunl. Modified 2026-12-15. GPL-3.0-or-later.
package route

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/sing/common/control"
)

var retunlMode string

// Unset except for Windows processes explicitly started by ReTunl.
var retunlRouteLookup func(int, bool) ([]netip.Addr, bool)

// A value snapshot, never a pointer into the interface monitor's cache.
type retunlPath struct {
	index, mtu                                int
	name, mac, addresses, gateways, neighbors string
}

func (p retunlPath) same(old retunlPath) bool {
	return p.index > 0 && p == old
}

func retunlSnapshot(i *control.Interface) retunlPath {
	if retunlRouteLookup == nil || i == nil {
		return retunlPath{}
	}
	dual := retunlMode == "dual"
	gw, ok := retunlRouteLookup(i.Index, dual)
	if !ok {
		return retunlPath{}
	}
	return retunlIdentity(i, gw, systemNeighborHardwareAddresses(i.Index, gw), dual)
}

func retunlIdentity(i *control.Interface, gateways []netip.Addr, neighbors map[netip.Addr]net.HardwareAddr, dual bool) retunlPath {
	if i == nil || i.Index <= 0 || i.Flags&net.FlagUp == 0 {
		return retunlPath{}
	}
	var addrs, hops, macs []string
	var hasV4, hasGateway bool
	for _, prefix := range i.Addresses {
		if !prefix.IsValid() {
			continue
		}
		if prefix.Addr().Is4() {
			hasV4 = true
		} else if !dual {
			continue
		}
		addrs = append(addrs, prefix.String())
	}
	for _, gateway := range gateways {
		if !gateway.IsValid() {
			return retunlPath{}
		}
		if gateway.Is4() {
			hasGateway = true
		} else if !dual {
			continue
		}
		hops = append(hops, gateway.String())
		if mac := neighbors[gateway]; len(mac) > 0 {
			macs = append(macs, gateway.String()+"="+mac.String())
		}
	}
	if !hasV4 || !hasGateway {
		return retunlPath{}
	}
	key := func(parts []string) string {
		slices.Sort(parts)
		return strings.Join(slices.Compact(parts), ",")
	}
	return retunlPath{index: i.Index, mtu: i.MTU, name: i.Name, mac: i.HardwareAddr.String(),
		addresses: key(addrs), gateways: key(hops), neighbors: key(macs)}
}
