package trie

import (
	"net/netip"
	"sort"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

type routeTable struct {
	rules      []model.PolicyRouteRule
	byTable    map[string][]model.Route
	rpFilter   map[string]int
	hasDefault map[string]bool
}

func buildRouteTable(snap *model.HostSnapshot) *routeTable {
	rt := &routeTable{
		rules:      append([]model.PolicyRouteRule(nil), snap.PolicyRules...),
		byTable:    make(map[string][]model.Route),
		rpFilter:   make(map[string]int, len(snap.Ifaces)),
		hasDefault: make(map[string]bool),
	}
	sort.SliceStable(rt.rules, func(i, j int) bool { return rt.rules[i].Priority < rt.rules[j].Priority })
	for i := range snap.Ifaces {
		rt.rpFilter[snap.Ifaces[i].Name] = snap.Ifaces[i].RPFilter
	}
	for i := range snap.Routes {
		r := snap.Routes[i]
		if r.Table == "" {
			r.Table = "main"
		}
		rt.byTable[r.Table] = append(rt.byTable[r.Table], r)
		if r.Dst.Bits() == 0 && r.OutIface != "" {
			rt.hasDefault[r.OutIface] = true
		}
	}
	for tbl, list := range rt.byTable {
		sort.SliceStable(list, func(i, j int) bool {
			return list[i].Dst.Bits() > list[j].Dst.Bits() || (list[i].Dst.Bits() == list[j].Dst.Bits() && list[i].Metric < list[j].Metric)
		})
		rt.byTable[tbl] = list
	}
	return rt
}

func (rt *routeTable) lookup(srcIP, dstIP netip.Addr, inIface string) (model.Route, bool) {
	fam := "ip"
	if dstIP.Is6() {
		fam = "ip6"
	}
	for i := range rt.rules {
		pr := &rt.rules[i]
		matched := (!pr.Src.IsValid() || pr.Src.Contains(srcIP)) && (!pr.Dst.IsValid() || pr.Dst.Contains(dstIP)) && (pr.InIface == "" || pr.InIface == inIface)
		if (pr.Family == "" || pr.Family == fam) && matched != pr.Invert {
			if r, ok := rt.lpm(pr.Table, fam, dstIP); ok {
				return r, true
			}
		}
	}
	if r, ok := rt.lpm("local", fam, dstIP); ok {
		return r, true
	}
	return rt.lpm("main", fam, dstIP)
}

func (rt *routeTable) lpm(table, fam string, dstIP netip.Addr) (model.Route, bool) {
	routes := rt.byTable[table]
	for i := range routes {
		r := &routes[i]
		if (r.Family == "" || r.Family == fam) && r.Dst.IsValid() && r.Dst.Contains(dstIP) {
			return *r, true
		}
	}
	return model.Route{}, false
}

func (rt *routeTable) checkRPFilter(srcIP netip.Addr, inIface string) bool {
	mode := rt.rpFilter[inIface]
	if mode == 0 {
		return true
	}
	rev, ok := rt.lookup(netip.Addr{}, srcIP, "")
	return ok && (mode == 2 || rev.OutIface == inIface)
}
