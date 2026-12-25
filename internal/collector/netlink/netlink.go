// Package netlink collects host/netns interfaces, routes, policy rules, eBPF hooks, and socket-to-PID mappings.
package netlink

import (
	"context"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	nl "github.com/vishvananda/netlink"
	"github.com/walidkhaddoum/hoptruth/internal/model"
)

var (
	routeTypeNames  = map[int]string{1: "unicast", 2: "local", 3: "broadcast", 6: "blackhole", 7: "unreachable", 8: "prohibit"}
	routeScopeNames = map[nl.Scope]string{nl.SCOPE_UNIVERSE: "global", nl.SCOPE_SITE: "site", nl.SCOPE_LINK: "link", nl.SCOPE_HOST: "host", nl.SCOPE_NOWHERE: "nowhere"}
	routeTableNames = map[int]string{255: "local", 254: "main", 0: "main", 253: "default"}
	linkFlagDefs    = [...]struct {
		bit  net.Flags
		name string
	}{{net.FlagUp, "UP"}, {net.FlagLoopback, "LOOPBACK"}, {net.FlagBroadcast, "BROADCAST"}, {net.FlagMulticast, "MULTICAST"}}
)

// Snapshot holds all netlink and /proc/net state collected for a host or fixture.
type Snapshot struct {
	Ifaces      []model.Iface
	PolicyRules []model.PolicyRouteRule
	Routes      []model.Route
	Sockets     []model.SocketBind
	Conntrack   []model.ConntrackEntry
}

// Collect queries live kernel netlink tables, sysctl rp_filter, conntrack, and /proc sockets.
func Collect(ctx context.Context) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	ifaces, byIndex, err := collectLinksAndAddrs()
	if err != nil {
		return Snapshot{}, err
	}
	rules, err := collectPolicyRules()
	if err != nil {
		return Snapshot{}, err
	}
	routes, err := collectRoutes(byIndex)
	if err != nil {
		return Snapshot{}, err
	}
	sockets, err := collectLiveSockets("/proc")
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Ifaces: ifaces, PolicyRules: rules, Routes: routes, Sockets: sockets, Conntrack: collectConntrack()}, nil
}

func collectLinksAndAddrs() ([]model.Iface, map[int]string, error) {
	links, err := nl.LinkList()
	if err != nil {
		return nil, nil, fmt.Errorf("netlink LinkList: %w", err)
	}
	sysFS := os.DirFS("/proc/sys/net/ipv4/conf")
	readRP := func(iface string) int {
		if !strings.ContainsAny(iface, "/\\.") {
			if b, err := fs.ReadFile(sysFS, iface+"/rp_filter"); err == nil {
				v, _ := strconv.Atoi(strings.TrimSpace(string(b)))
				return v
			}
		}
		return 0
	}
	allRP := readRP("all")
	ifaces, byIndex := make([]model.Iface, 0, len(links)), make(map[int]string, len(links))
	for _, link := range links {
		a := link.Attrs()
		byIndex[a.Index] = a.Name
		iface := model.Iface{Index: a.Index, Name: a.Name, Flags: linkFlags(a.Flags), RPFilter: max(allRP, readRP(a.Name))}
		addrs, _ := nl.AddrList(link, nl.FAMILY_ALL)
		for _, addr := range addrs {
			if p, ok := ipNetToPrefix(addr.IPNet, false); ok {
				iface.Addrs = append(iface.Addrs, p)
			}
		}
		if a.Xdp != nil && a.Xdp.Attached {
			iface.EBPFHooks = append(iface.EBPFHooks, model.EBPFHook{Kind: "xdp", Direction: "xdp", ProgID: a.Xdp.ProgId})
		}
		for i, parent := range [2]uint32{nl.HANDLE_MIN_INGRESS, nl.HANDLE_MIN_EGRESS} {
			filters, _ := nl.FilterList(link, parent)
			for _, flt := range filters {
				iface.EBPFHooks = append(iface.EBPFHooks, model.EBPFHook{Kind: "tc", Direction: [2]string{"ingress", "egress"}[i], ProgName: flt.Type(), ProgID: flt.Attrs().Handle})
			}
		}
		if len(iface.EBPFHooks) > 0 {
			iface.Hooks = []model.HookTag{model.HookOpaqueEBPF}
		}
		ifaces = append(ifaces, iface)
	}
	return ifaces, byIndex, nil
}

func collectPolicyRules() ([]model.PolicyRouteRule, error) {
	nlRules, err := nl.RuleList(nl.FAMILY_ALL)
	if err != nil {
		return nil, fmt.Errorf("netlink RuleList: %w", err)
	}
	out := make([]model.PolicyRouteRule, 0, len(nlRules))
	for i := range nlRules {
		pr := model.PolicyRouteRule{Priority: nlRules[i].Priority, Family: familyName(nlRules[i].Family), InIface: nlRules[i].IifName, OutIface: nlRules[i].OifName, FWMark: nlRules[i].Mark, Invert: nlRules[i].Invert, Table: tableName(nlRules[i].Table)}
		if nlRules[i].Mask != nil {
			pr.FWMask = *nlRules[i].Mask
		}
		pr.Src, _ = ipNetToPrefix(nlRules[i].Src, true)
		pr.Dst, _ = ipNetToPrefix(nlRules[i].Dst, true)
		out = append(out, pr)
	}
	return out, nil
}

func collectRoutes(byIndex map[int]string) ([]model.Route, error) {
	nlRoutes, err := nl.RouteListFiltered(nl.FAMILY_ALL, &nl.Route{Table: 0}, nl.RT_FILTER_TABLE)
	if err != nil {
		return nil, fmt.Errorf("netlink RouteList: %w", err)
	}
	out := make([]model.Route, 0, len(nlRoutes))
	for i := range nlRoutes {
		fam := familyName(nlRoutes[i].Family)
		dst, ok := ipNetToPrefix(nlRoutes[i].Dst, true)
		if !ok {
			dst = defaultPrefix(fam)
		}
		gw, _ := netip.AddrFromSlice(nlRoutes[i].Gw)
		ps, _ := netip.AddrFromSlice(nlRoutes[i].Src)
		out = append(out, model.Route{Family: fam, Table: tableName(nlRoutes[i].Table), Dst: dst, Gateway: gw.Unmap(), PrefSrc: ps.Unmap(), OutIface: byIndex[nlRoutes[i].LinkIndex], Type: routeTypeNames[nlRoutes[i].Type], Scope: routeScopeNames[nlRoutes[i].Scope], Metric: nlRoutes[i].Priority})
	}
	return out, nil
}

func ipNetToPrefix(n *net.IPNet, mask bool) (netip.Prefix, bool) {
	if n == nil || len(n.IP) == 0 {
		return netip.Prefix{}, false
	}
	addr, ok := netip.AddrFromSlice(n.IP)
	ones, bits := n.Mask.Size()
	if !ok || bits == 0 {
		return netip.Prefix{}, false
	}
	if addr = addr.Unmap(); addr.Is4() && bits == 128 {
		ones -= 96
	}
	p := netip.PrefixFrom(addr, ones)
	if mask {
		p = p.Masked()
	}
	return p, true
}

func familyName(f int) string {
	if f == nl.FAMILY_V6 {
		return "ip6"
	}
	return "ip"
}

func tableName(t int) string {
	if s, ok := routeTableNames[t]; ok {
		return s
	}
	return strconv.Itoa(t)
}

func linkFlags(f net.Flags) (out []string) {
	for _, fl := range linkFlagDefs {
		if f&fl.bit != 0 {
			out = append(out, fl.name)
		}
	}
	return out
}
