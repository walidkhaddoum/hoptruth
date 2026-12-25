package trie

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/walidkhaddoum/hoptruth/internal/collector/container"
	"github.com/walidkhaddoum/hoptruth/internal/collector/netfilter"
	"github.com/walidkhaddoum/hoptruth/internal/collector/netlink"
	"github.com/walidkhaddoum/hoptruth/internal/model"
)

func loadSnapshot(t testing.TB, scenario string) model.HostSnapshot {
	t.Helper()
	dir := filepath.Join("..", "..", "..", "testdata", "host-snapshot", scenario)
	rs, err := netfilter.CollectFromFixtures(dir)
	if err != nil {
		t.Fatalf("netfilter(%s): %v", scenario, err)
	}
	nlSnap, err := netlink.CollectFromFixtures(dir)
	if err != nil {
		t.Fatalf("netlink(%s): %v", scenario, err)
	}
	ctrSnap, err := container.CollectFromFixtures(dir)
	if err != nil {
		t.Fatalf("container(%s): %v", scenario, err)
	}
	return model.HostSnapshot{
		Ruleset:     rs,
		Ifaces:      nlSnap.Ifaces,
		PolicyRules: nlSnap.PolicyRules,
		Routes:      nlSnap.Routes,
		Sockets:     nlSnap.Sockets,
		Conntrack:   nlSnap.Conntrack,
		Networks:    ctrSnap.Networks,
		Containers:  ctrSnap.Containers,
	}
}

func TestSolveVulnerableHardenedAndLiveLab(t *testing.T) {
	vuln := loadSnapshot(t, "vulnerable")
	findings, stats := Solve(&vuln)
	if stats.CriticalCount < 1 || stats.HighCount < 1 {
		t.Fatalf("expected >=1 CRITICAL and >=1 HIGH findings in vulnerable snapshot, got %+v", stats)
	}
	var got8080Bypass, gotSockCrit, gotEBPF, gotLateral bool
	for i := range findings {
		f := &findings[i]
		if f.Category == "dnat_ufw_bypass" && f.DstPort == 8080 && f.Severity == model.SeverityHigh {
			if f.Path != nil && f.Path.BypassedUFW && strings.Contains(f.Path.Summary, "PREROUTING") && strings.Contains(f.Path.Summary, "FORWARD") && strings.Contains(f.Path.Summary, "PID 4812") {
				got8080Bypass = true
			}
		}
		if f.Category == "docker_sock_exposure" && f.Severity == model.SeverityCritical && f.Path != nil && f.Path.ReachesHostRoot && strings.Contains(f.Path.Summary, "docker.sock (RW)") {
			if !strings.Contains(f.Title, "192.0.2.10:9000") || strings.Contains(f.Title, "192.0.2.0:9000") {
				t.Fatalf("expected CRITICAL title to contain unmasked host IP 192.0.2.10:9000, got %q", f.Title)
			}
			gotSockCrit = true
		}
		if f.Category == "lateral_icc" {
			gotLateral = true
		}
		if f.Category == "opaque_ebpf" && f.Target == "veth-ht-ebpf" && f.Severity == model.SeverityInfo {
			gotEBPF = true
		}
	}
	if !got8080Bypass || !gotSockCrit || !gotEBPF || gotLateral {
		t.Fatalf("vulnerable checks failed: bypass8080=%v sockCrit=%v ebpf=%v lateral=%v", got8080Bypass, gotSockCrit, gotEBPF, gotLateral)
	}

	hard := loadSnapshot(t, "hardened")
	_, hStats := Solve(&hard)
	if hStats.CriticalCount != 0 || hStats.HighCount != 0 {
		t.Fatalf("expected 0 critical/high in hardened snapshot, got %+v", hStats)
	}

	live := loadSnapshot(t, "live-lab")
	lFindings, _ := Solve(&live)
	var gotLabBypass, gotLabEBPF bool
	for i := range lFindings {
		f := &lFindings[i]
		if f.Category == "dnat_ufw_bypass" && f.DstPort == 8080 && f.Path != nil &&
			strings.Contains(f.Path.Summary, "PREROUTING") && strings.Contains(f.Path.Summary, "FORWARD") && strings.Contains(f.Path.Summary, "python3") {
			gotLabBypass = true
		}
		if f.Category == "opaque_ebpf" && f.Target == "ht-veth1" {
			gotLabEBPF = true
		}
	}
	if !gotLabBypass || !gotLabEBPF {
		t.Fatalf("live-lab checks failed: bypass=%v ebpf=%v findings=%+v", gotLabBypass, gotLabEBPF, lFindings)
	}
}

func TestSolveRPFilterAndConntrackNewOnly(t *testing.T) {
	snap := loadSnapshot(t, "vulnerable")
	// Remove default route on eth0 while keeping rp_filter=1 -> strict rp_filter blocks 198.51.100.1.
	var noDefault []model.Route
	for _, r := range snap.Routes {
		if r.Dst.Bits() > 0 {
			noDefault = append(noDefault, r)
		}
	}
	snap.Routes = noDefault
	rt := buildRouteTable(&snap)
	if rt.checkRPFilter(netip.MustParseAddr("198.51.100.1"), "eth0") {
		t.Fatal("expected strict rp_filter=1 to reject source without reverse route via eth0")
	}

	// Verify ESTABLISHED-only rules never permit NEW inbound packets.
	establishedOnly := model.HostSnapshot{
		Ruleset: model.Ruleset{
			Chains: []model.ChainInfo{{Backend: "iptables", Family: model.FamilyIP, Table: "filter", Name: "INPUT", Hook: model.HookInput, Priority: 0, Policy: model.ActionDrop}},
			Rules: []model.PolicyRule{{
				Backend: "iptables", Family: model.FamilyIP, Table: "filter", Chain: "INPUT", Hook: model.HookInput,
				Order: 0, Proto: "tcp", DstPorts: []model.PortRange{{Start: 8080, End: 8080}},
				CTState: []string{"RELATED", "ESTABLISHED"}, Action: model.ActionAccept,
			}},
		},
		Ifaces:  []model.Iface{{Index: 2, Name: "eth0", Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")}, RPFilter: 0}},
		Routes:  []model.Route{{Family: "ip", Table: "main", Dst: netip.MustParsePrefix("0.0.0.0/0"), OutIface: "eth0"}},
		Sockets: []model.SocketBind{{Proto: "tcp", LocalAddr: netip.MustParseAddr("0.0.0.0"), LocalPort: 8080, State: "LISTEN", PID: 10, Comm: "app"}},
	}
	f, _ := Solve(&establishedOnly)
	if len(f) != 0 {
		t.Fatalf("expected 0 findings for ESTABLISHED-only INPUT rule, got %+v", f)
	}

	// Verify foreign-netns 0.0.0.0 bind matches FORWARD DNAT without polluting host INPUT.
	ctrBind := model.SocketBind{Proto: "tcp", LocalAddr: netip.MustParseAddr("0.0.0.0"), LocalPort: 8080, State: "LISTEN", PID: 99, Comm: "app", NetNS: "net:[2000]"}
	if _, ok := findSocket([]model.SocketBind{ctrBind}, "tcp", netip.MustParseAddr("192.0.2.10"), 8080, true, 0); ok {
		t.Fatal("foreign-netns 0.0.0.0 bind must not match host INPUT")
	}
	if got, ok := findSocket([]model.SocketBind{ctrBind}, "tcp", netip.MustParseAddr("10.200.2.2"), 8080, false, 99); !ok || got.PID != 99 {
		t.Fatalf("expected foreign-netns 0.0.0.0 bind to match FORWARD DNAT, got ok=%v bind=%+v", ok, got)
	}
}

func TestSolveLateralICCAndIsolation(t *testing.T) {
	// Two containers on an enable_icc=true bridge with FORWARD ACCEPT -> lateral_icc MEDIUM (score 35).
	snap := model.HostSnapshot{
		Ruleset: model.Ruleset{
			Chains: []model.ChainInfo{{Backend: "iptables", Family: model.FamilyIP, Table: "filter", Name: "FORWARD", Hook: model.HookForward, Policy: model.ActionDrop}},
			Rules: []model.PolicyRule{
				{Backend: "iptables", Family: model.FamilyIP, Table: "filter", Chain: "FORWARD", Hook: model.HookForward, Order: 0, InIface: "br-open", OutIface: "br-open", Action: model.ActionAccept},
			},
		},
		Networks: []model.Network{
			{ID: "net1", Name: "open-net", Driver: "bridge", BridgeName: "br-open", EnableICC: true, Subnets: []netip.Prefix{netip.MustParsePrefix("172.31.0.0/24")}},
		},
		Containers: []model.ContainerInfo{
			{ID: "c1", Name: "web", Running: true, PID: 101, Endpoints: []model.ContainerNetEndpoint{{NetworkID: "net1", NetworkName: "open-net", IP: netip.MustParseAddr("172.31.0.2")}}},
			{ID: "c2", Name: "db", Running: true, PID: 102, Endpoints: []model.ContainerNetEndpoint{{NetworkID: "net1", NetworkName: "open-net", IP: netip.MustParseAddr("172.31.0.3")}}},
		},
		Sockets: []model.SocketBind{{Proto: "tcp", LocalAddr: netip.MustParseAddr("0.0.0.0"), LocalPort: 5432, State: "LISTEN", PID: 102, NetNS: "net:[102]"}},
	}
	f, _ := Solve(&snap)
	if len(f) != 1 || f[0].Category != "lateral_icc" || f[0].Severity != model.SeverityMedium || f[0].Path.BlastScore != 35 || f[0].Target != "open-net" || f[0].SrcScope != "bridge:open-net" || !strings.Contains(f[0].Path.Summary, "db, web") {
		t.Fatalf("expected 1 collapsed lateral_icc MEDIUM (score 35) for open-net, got %+v", f)
	}

	// Non-escalating pairs across 3 containers still collapse to 1 network summary; escalating dst keeps its pair finding.
	snap.Containers = append(snap.Containers,
		model.ContainerInfo{ID: "c3", Name: "worker", Running: true, PID: 103, Endpoints: []model.ContainerNetEndpoint{{NetworkID: "net1", NetworkName: "open-net", IP: netip.MustParseAddr("172.31.0.4")}}},
		model.ContainerInfo{ID: "c4", Name: "admin", Running: true, PID: 104, DockerSockRW: true, Endpoints: []model.ContainerNetEndpoint{{NetworkID: "net1", NetworkName: "open-net", IP: netip.MustParseAddr("172.31.0.5")}}},
	)
	snap.Sockets = append(snap.Sockets,
		model.SocketBind{Proto: "tcp", LocalAddr: netip.MustParseAddr("0.0.0.0"), LocalPort: 8080, State: "LISTEN", PID: 103, NetNS: "net:[103]"},
		model.SocketBind{Proto: "tcp", LocalAddr: netip.MustParseAddr("0.0.0.0"), LocalPort: 9000, State: "LISTEN", PID: 104, NetNS: "net:[104]"},
	)
	fMix, _ := Solve(&snap)
	var collapsedCnt, critPairCnt int
	for i := range fMix {
		if fMix[i].Category == "lateral_icc" && fMix[i].Severity == model.SeverityMedium && fMix[i].Target == "open-net" {
			collapsedCnt++
		}
		if fMix[i].Category == "lateral_icc" && fMix[i].Severity == model.SeverityCritical && strings.Contains(fMix[i].Target, "->admin:9000") {
			critPairCnt++
		}
	}
	if collapsedCnt != 1 || critPairCnt != 3 || len(fMix) != 4 {
		t.Fatalf("expected 1 collapsed MEDIUM + 3 escalating CRITICAL pairs (4 total), got collapsed=%d crit=%d total=%d: %+v", collapsedCnt, critPairCnt, len(fMix), fMix)
	}

	// Flip enable_icc=false -> 0 phantom lateral paths.
	snap.Networks[0].EnableICC = false
	f2, _ := Solve(&snap)
	if len(f2) != 0 {
		t.Fatalf("expected 0 lateral paths with enable_icc=false, got %+v", f2)
	}
}

func BenchmarkSolveVulnerable(b *testing.B) {
	snap := loadSnapshot(b, "vulnerable")
	b.ResetTimer()
	for b.Loop() {
		_, _ = Solve(&snap)
	}
}

func BenchmarkSolve500RulesMultiBridge(b *testing.B) {
	snap := loadSnapshot(b, "vulnerable")
	for i := range 450 {
		octet := byte((i % 200) + 1)
		port := uint16(20000 + i)
		snap.Ruleset.Rules = append(snap.Ruleset.Rules, model.PolicyRule{
			Backend:     "iptables",
			Family:      model.FamilyIP,
			Table:       "filter",
			Chain:       "DOCKER-USER",
			Order:       10 + i,
			InIface:     "eth0",
			OutIface:    fmt.Sprintf("br-%d", i%8),
			SrcPrefixes: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, 113, octet}), 32)},
			Proto:       "tcp",
			DstPorts:    []model.PortRange{{Start: port, End: port}},
			Action:      model.ActionDrop,
		})
	}
	b.ResetTimer()
	for b.Loop() {
		_, _ = Solve(&snap)
	}
}
