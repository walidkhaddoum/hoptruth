package netlink

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

var defaultPrefixes = [2]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

// CollectFromFixtures loads netlink, sysctl, and /proc/net state from an offline fixture directory.
func CollectFromFixtures(dir string) (Snapshot, error) {
	cleanRoot := filepath.Clean(dir)
	if info, err := os.Lstat(cleanRoot); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return Snapshot{}, fmt.Errorf("fixture dir %q must be an existing non-symlink directory", cleanRoot)
	}
	var rawRules []struct {
		Priority                          int
		FWMark, FWMask                    uint32
		Family, Src, Dst, IIF, OIF, Table string
		Invert                            bool
	}
	var rawRoutes []struct {
		Family, Table, Dst, Gateway, PrefSrc, Dev, Type, Scope string
		Metric                                                 int
	}
	var rawAddrs []struct {
		IfIndex  int
		IfName   string
		Flags    []string
		AddrInfo []struct {
			Local     string
			PrefixLen int
		} `json:"addr_info"`
	}
	var rawLinks []struct {
		IfIndex int
		IfName  string
		Flags   []string
		XDP     *struct {
			Mode int
			Prog *struct {
				ID   uint32
				Name string
			}
		}
		TCFilters []struct {
			Direction, Kind string
			Options         *struct {
				Handle json.RawMessage
				Name   string
			}
		} `json:"tc_filters"`
	}
	var rpMap map[string]int
	var pidMap []struct {
		Inode         uint64
		PID           int
		Comm, Cmdline string
	}
	for _, it := range []struct {
		name string
		dst  any
	}{
		{"ip-rule.json", &rawRules}, {"routes.json", &rawRoutes}, {"sysctl-rp_filter.json", &rpMap},
		{"addrs.json", &rawAddrs}, {"links.json", &rawLinks}, {"pid-map.json", &pidMap},
	} {
		b, err := readBoundedFixture(cleanRoot, it.name, false)
		if err != nil {
			return Snapshot{}, err
		}
		if err := json.Unmarshal(b, it.dst); err != nil {
			return Snapshot{}, fmt.Errorf("%s: %w", it.name, err)
		}
	}
	var snap Snapshot
	for _, r := range rawRules {
		snap.PolicyRules = append(snap.PolicyRules, model.PolicyRouteRule{
			Priority: r.Priority, Family: inferFamily(r.Family, r.Src+r.Dst), Src: parseOptPrefix(r.Src), Dst: parseOptPrefix(r.Dst),
			InIface: r.IIF, OutIface: r.OIF, FWMark: r.FWMark, FWMask: r.FWMask, Invert: r.Invert, Table: r.Table,
		})
	}
	for i := range rawRoutes {
		fam := inferFamily(rawRoutes[i].Family, rawRoutes[i].Dst+rawRoutes[i].Gateway+rawRoutes[i].PrefSrc)
		dst := parseOptPrefix(rawRoutes[i].Dst)
		if !dst.IsValid() {
			dst = defaultPrefix(fam)
		}
		gw, _ := netip.ParseAddr(rawRoutes[i].Gateway)
		ps, _ := netip.ParseAddr(rawRoutes[i].PrefSrc)
		snap.Routes = append(snap.Routes, model.Route{Family: fam, Table: cmp.Or(rawRoutes[i].Table, "main"), Dst: dst, Gateway: gw, PrefSrc: ps, OutIface: rawRoutes[i].Dev, Type: rawRoutes[i].Type, Scope: rawRoutes[i].Scope, Metric: rawRoutes[i].Metric})
	}
	byName := make(map[string]int, len(rawAddrs))
	ensureIface := func(ifIdx int, name string, flags []string) int {
		if idx, ok := byName[name]; ok {
			return idx
		}
		byName[name] = len(snap.Ifaces)
		snap.Ifaces = append(snap.Ifaces, model.Iface{Index: ifIdx, Name: name, Flags: flags, RPFilter: max(rpMap["all"], rpMap[name])})
		return byName[name]
	}
	for _, it := range rawAddrs {
		idx := ensureIface(it.IfIndex, it.IfName, it.Flags)
		for _, ai := range it.AddrInfo {
			if a, err := netip.ParseAddr(ai.Local); err == nil {
				snap.Ifaces[idx].Addrs = append(snap.Ifaces[idx].Addrs, netip.PrefixFrom(a, ai.PrefixLen))
			}
		}
	}
	for _, l := range rawLinks {
		idx := ensureIface(l.IfIndex, l.IfName, l.Flags)
		if l.XDP != nil && l.XDP.Mode != 0 {
			var pid uint32
			var pn string
			if l.XDP.Prog != nil {
				pid, pn = l.XDP.Prog.ID, l.XDP.Prog.Name
			}
			snap.Ifaces[idx].EBPFHooks = append(snap.Ifaces[idx].EBPFHooks, model.EBPFHook{Kind: "xdp", Direction: "xdp", ProgID: pid, ProgName: pn})
		}
		for _, tc := range l.TCFilters {
			h := model.EBPFHook{Kind: "tc", Direction: tc.Direction, ProgName: tc.Kind}
			if tc.Options != nil {
				h.ProgName, h.ProgID = cmp.Or(tc.Options.Name, h.ProgName), parseTCHandle(tc.Options.Handle)
			}
			snap.Ifaces[idx].EBPFHooks = append(snap.Ifaces[idx].EBPFHooks, h)
		}
		if len(snap.Ifaces[idx].EBPFHooks) > 0 {
			snap.Ifaces[idx].Hooks = []model.HookTag{model.HookOpaqueEBPF}
		}
	}
	byInode := make(map[uint64]pidMeta, len(pidMap))
	for _, p := range pidMap {
		byInode[p.Inode] = pidMeta{pid: p.PID, comm: p.Comm, cmdline: p.Cmdline}
	}
	for _, sp := range []struct {
		file, proto string
		opt         bool
	}{{"proc-net-tcp", "tcp", false}, {"proc-net-tcp6", "tcp6", false}, {"proc-net-udp", "udp", false}, {"proc-net-udp6", "udp6", false}, {"proc-net-raw", "raw", true}} {
		data, err := readBoundedFixture(cleanRoot, sp.file, sp.opt)
		if err != nil {
			return Snapshot{}, err
		}
		if len(data) == 0 {
			continue
		}
		binds, err := ParseProcNet(bytes.NewReader(data), sp.proto, "")
		if err != nil {
			return Snapshot{}, fmt.Errorf("%s: %w", sp.file, err)
		}
		for i := range binds {
			if m, ok := byInode[binds[i].Inode]; ok {
				binds[i].PID, binds[i].Comm, binds[i].Cmdline = m.pid, m.comm, m.cmdline
			}
		}
		snap.Sockets = append(snap.Sockets, binds...)
	}
	if ctData, err := readBoundedFixture(cleanRoot, "conntrack.txt", true); err != nil {
		return Snapshot{}, err
	} else if len(ctData) > 0 {
		if snap.Conntrack, err = ParseConntrackText(bytes.NewReader(ctData)); err != nil {
			return Snapshot{}, fmt.Errorf("conntrack.txt: %w", err)
		}
	}
	return snap, nil
}

func readBoundedFixture(dir, name string, optional bool) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(name)
	if err != nil && optional && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("fixture file %q must be a regular non-symlink file", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxProcFileBytes+1))
	if err == nil && int64(len(b)) > maxProcFileBytes {
		return nil, ErrInputTooLarge
	}
	return b, err
}

func parseTCHandle(raw json.RawMessage) uint32 {
	var n uint32
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	_ = json.Unmarshal(raw, &s)
	v, _ := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 32)
	return uint32(v)
}

func inferFamily(fam, hint string) string {
	if fam == "inet6" || fam == "ip6" || strings.Contains(hint, ":") {
		return "ip6"
	}
	return "ip"
}
func defaultPrefix(fam string) netip.Prefix {
	if fam == "ip6" {
		return defaultPrefixes[1]
	}
	return defaultPrefixes[0]
}
func parseOptPrefix(s string) netip.Prefix {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked()
	} else if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen())
	}
	return netip.Prefix{}
}
