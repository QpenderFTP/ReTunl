// ReTunl. Modified 2026-12-15. GPL-3.0-or-later.
package route

import (
	"net/netip"
	"os"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func init() {
	switch mode := os.Getenv("RETUNL_SESSION_GUARD"); mode {
	case "ipv4", "dual":
		retunlMode, retunlRouteLookup = mode, retunlWindowsGateways
	}
}

// Keep every equally preferred next hop on the selected interface. A metric
// change alone is harmless if the preferred next hops remain the same.
func retunlWindowsGateways(index int, dual bool) ([]netip.Addr, bool) {
	families := []winipcfg.AddressFamily{windows.AF_INET}
	if dual {
		families = append(families, windows.AF_INET6)
	}
	var result []netip.Addr
	for _, family := range families {
		rows, err := winipcfg.GetIPForwardTable2(family)
		if err != nil {
			return nil, false
		}
		var best []netip.Addr
		metric := ^uint32(0)
		for _, row := range rows {
			if int(row.InterfaceIndex) != index || row.DestinationPrefix.PrefixLength != 0 || row.Metric > metric {
				continue
			}
			if row.Metric < metric {
				best = nil
				metric = row.Metric
			}
			best = append(best, row.NextHop.Addr().Unmap().WithZone(""))
		}
		result = append(result, best...)
	}
	return result, true
}
