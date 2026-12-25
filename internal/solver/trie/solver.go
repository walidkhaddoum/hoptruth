package trie

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

var dangerousCaps = []string{"CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE"}

// Solve evaluates packet reachability across Netfilter, routing, rp_filter, and container isolation.
func Solve(snap *model.HostSnapshot) ([]model.Finding, model.ReportStats) {
	start := time.Now()
	idx, rt := buildRuleIndex(snap), buildRouteTable(snap)
	bridges := detectBridgeIfaces(snap)
	ports, ingresses := collectCandidatePorts(snap), collectIngressIfaces(snap, rt, bridges)
	ctrByIP, ctrByPID := make(map[netip.Addr]*model.ContainerInfo), make(map[int]*model.ContainerInfo)
	for i := range snap.Containers {
		c := &snap.Containers[i]
		if c.PID > 0 {
			ctrByPID[c.PID] = c
		}
		for _, ep := range c.Endpoints {
			if ep.IP.IsValid() {
				ctrByIP[ep.IP] = c
			}
		}
	}

	var findings []model.Finding
	seen := make(map[string]struct{})
	add := func(f model.Finding) {
		if _, dup := seen[f.ID]; !dup {
			seen[f.ID] = struct{}{}
			findings = append(findings, f)
		}
	}

	for i := range ingresses {
		ing := &ingresses[i]
		for _, cp := range ports {
			pkt := packet{srcIP: ing.srcIP, dstIP: ing.dstIP, proto: cp.proto, protoMask: protoToMask(cp.proto), dstPort: cp.port, inIface: ing.iface}
			if !rt.checkRPFilter(pkt.srcIP, pkt.inIface) {
				continue
			}
			pre := idx.evalHook(model.HookPrerouting, &pkt)
			dnat := pre.action == model.ActionDNAT && pre.dnatAddr.IsValid()
			if dnat {
				pkt.dstIP, pkt.origDstPort = pre.dnatAddr, pkt.dstPort
				if pre.dnatPort > 0 {
					pkt.dstPort = pre.dnatPort
				}
			}
			route, ok := rt.lookup(pkt.srcIP, pkt.dstIP, pkt.inIface)
			_, isHost := idx.localIPs[pkt.dstIP]
			if (!ok && (isHost || pkt.dstIP.IsLoopback())) || (ok && (route.Type == "local" || route.OutIface == "lo")) {
				if inp := idx.evalHook(model.HookInput, &pkt); inp.action == model.ActionAccept {
					if sock, has := findSocket(snap.Sockets, pkt.proto, pkt.dstIP, pkt.dstPort, true, 0); has {
						add(buildExposureFinding(ing, &pkt, cp.port, &pre, &inp, &sock, ctrByPID[sock.PID], false, ""))
					}
				}
				continue
			}
			if !ok || route.OutIface == "" {
				continue
			}
			pkt.outIface = route.OutIface
			fwd := idx.evalHook(model.HookForward, &pkt)
			if fwd.action != model.ActionAccept {
				continue
			}
			ctr := ctrByIP[pkt.dstIP]
			wantPID := 0
			if ctr != nil {
				wantPID = ctr.PID
			}
			sock, hasSock := findSocket(snap.Sockets, pkt.proto, pkt.dstIP, pkt.dstPort, false, wantPID)
			if !hasSock && !dnat {
				continue
			}
			if ctr == nil && sock.PID > 0 {
				ctr = ctrByPID[sock.PID]
			}
			var bypassedUFW bool
			if dnat {
				orig := packet{srcIP: ing.srcIP, dstIP: ing.dstIP, proto: cp.proto, protoMask: protoToMask(cp.proto), dstPort: cp.port, inIface: ing.iface}
				ufw := idx.evalHook(model.HookInput, &orig)
				bypassedUFW = ufw.action == model.ActionDrop || ufw.action == model.ActionReject
			}
			add(buildExposureFinding(ing, &pkt, cp.port, &pre, &fwd, &sock, ctr, bypassedUFW, route.OutIface))
		}
	}

	lateral := evalLateralICC(snap, idx)
	for i := range lateral {
		add(lateral[i])
	}
	for i := range snap.Ifaces {
		if len(snap.Ifaces[i].EBPFHooks) > 0 {
			add(model.Finding{
				ID: model.ComputeFindingID("opaque_ebpf", "HT005", "", snap.Ifaces[i].Name, "", 0, 0), RuleID: "HT005",
				Category: "opaque_ebpf", Severity: model.SeverityInfo, Target: snap.Ifaces[i].Name,
				Title:       snap.Ifaces[i].Name + " has active tc/XDP attachment (OPAQUE_EBPF_HOOK)",
				Remediation: "Manually inspect attached tc/XDP eBPF programs on this interface.",
			})
		}
	}
	slices.SortStableFunc(findings, func(a, b model.Finding) int {
		return cmp.Or(cmp.Compare(b.Severity.Rank(), a.Severity.Rank()), cmp.Compare(a.ID, b.ID))
	})
	return findings, computeStats(snap, findings, len(bridges), time.Since(start).Milliseconds())
}

type ingressSpec struct {
	iface, scope string
	srcIP, dstIP netip.Addr
	isWAN        bool
}

type portProto struct {
	proto string
	port  uint16
}

func findSocket(socks []model.SocketBind, proto string, dstIP netip.Addr, port uint16, hostOnly bool, wantPID int) (model.SocketBind, bool) {
	match := func(s *model.SocketBind) bool {
		return strings.TrimSuffix(s.Proto, "6") == proto && s.LocalPort == port
	}
	for pass := range 3 {
		if pass == 0 && wantPID <= 0 {
			continue
		}
		for i := range socks {
			s := &socks[i]
			if !match(s) {
				continue
			}
			if (pass == 0 && s.PID == wantPID && (s.LocalAddr == dstIP || s.LocalAddr.IsUnspecified())) ||
				(pass == 1 && (!hostOnly || s.NetNS == "") && s.LocalAddr == dstIP) ||
				(pass == 2 && s.LocalAddr.IsUnspecified() && ((hostOnly && s.NetNS == "") || (!hostOnly && s.NetNS != ""))) {
				return *s, true
			}
		}
	}
	return model.SocketBind{}, false
}

func addPortProto(out []portProto, seen map[portProto]struct{}, proto string, port uint16) []portProto {
	if port == 0 {
		return out
	}
	if proto == "" {
		proto = "tcp"
	}
	pp := portProto{proto: strings.TrimSuffix(proto, "6"), port: port}
	if _, ok := seen[pp]; !ok {
		seen[pp] = struct{}{}
		out = append(out, pp)
	}
	return out
}

func containerListeners(c *model.ContainerInfo, epIP netip.Addr, socks []model.SocketBind) []portProto {
	seen, out := make(map[portProto]struct{}), []portProto(nil)
	for i := range socks {
		if s := &socks[i]; (c.PID > 0 && s.PID == c.PID) || (epIP.IsValid() && s.LocalAddr == epIP) {
			out = addPortProto(out, seen, s.Proto, s.LocalPort)
		}
	}
	for _, pb := range c.Ports {
		out = addPortProto(out, seen, pb.Proto, pb.ContainerPort)
	}
	return out
}

func evalLateralICC(snap *model.HostSnapshot, idx *ruleIndex) (out []model.Finding) {
	nets := make(map[string]*model.Network, len(snap.Networks)*2)
	for i := range snap.Networks {
		nets[snap.Networks[i].ID], nets[snap.Networks[i].Name] = &snap.Networks[i], &snap.Networks[i]
	}
	cNets, cMembers, cMatch := make(map[string]*model.Network), make(map[string]map[string]struct{}), make(map[string][]string)
	for i := range snap.Containers {
		src := &snap.Containers[i]
		for j := range snap.Containers {
			dst := &snap.Containers[j]
			if i == j || !src.Running || !dst.Running {
				continue
			}
			for _, sep := range src.Endpoints {
				srcNet := cmp.Or(nets[sep.NetworkID], nets[sep.NetworkName])
				for _, dep := range dst.Endpoints {
					dstNet := cmp.Or(nets[dep.NetworkID], nets[dep.NetworkName])
					if srcNet == nil || dstNet == nil || srcNet.BridgeName == "" || dstNet.BridgeName == "" || !sep.IP.IsValid() || !dep.IP.IsValid() || ((srcNet.ID == dstNet.ID || srcNet.Name == dstNet.Name) && !srcNet.EnableICC) {
						continue
					}
					for _, pp := range containerListeners(dst, dep.IP, snap.Sockets) {
						pkt := packet{srcIP: sep.IP, dstIP: dep.IP, proto: pp.proto, protoMask: protoToMask(pp.proto), dstPort: pp.port, inIface: srcNet.BridgeName, outIface: dstNet.BridgeName}
						res := idx.evalHook(model.HookForward, &pkt)
						if res.action != model.ActionAccept {
							continue
						}
						if blast := containerBlastScore(dst); blast > 0 {
							score, scope, target := min(100, 35+blast), "bridge:"+srcNet.Name, fmt.Sprintf("%s->%s:%d", src.Name, dst.Name, pp.port)
							hops := append([]model.Hop{
								{Kind: "container", Label: src.Name, Container: src.Name},
								{Kind: "bridge", Label: fmt.Sprintf("%s (icc=%v)", srcNet.Name, srcNet.EnableICC), Iface: srcNet.BridgeName},
								{Kind: "netfilter", Label: fmt.Sprintf("FORWARD (%s)", strings.Join(res.matchedBy, ", ")), Iface: dstNet.BridgeName},
								{Kind: "container", Label: fmt.Sprintf("%s (%s:%d)", dst.Name, dep.IP, pp.port), Container: dst.Name, PID: dst.PID},
							}, blastHops(dst)...)
							out = append(out, model.Finding{
								ID: model.ComputeFindingID("lateral_icc", "HT004", scope, target, pp.proto, pp.port, 0), RuleID: "HT004",
								Category: "lateral_icc", Severity: severityFromScore(score), Target: target, Proto: pp.proto, DstPort: pp.port, SrcScope: scope,
								Title:       fmt.Sprintf("Lateral ICC allows %s -> %s (%s:%d) on %s", src.Name, dst.Name, dep.IP, pp.port, srcNet.Name),
								Path:        &model.AttackPath{Hops: hops, BlastScore: score, Summary: joinHopLabels(hops), ReachesHostRoot: dst.DockerSockRW || dst.Privileged || dst.HostNetwork},
								Remediation: fmt.Sprintf("Set enable_icc: \"false\" on %s or add DOCKER-USER drop between bridges.", srcNet.Name),
							})
							continue
						}
						if cNets[srcNet.Name] == nil {
							cNets[srcNet.Name], cMembers[srcNet.Name], cMatch[srcNet.Name] = srcNet, make(map[string]struct{}), res.matchedBy
						}
						cMembers[srcNet.Name][src.Name], cMembers[srcNet.Name][dst.Name] = struct{}{}, struct{}{}
					}
				}
			}
		}
	}
	for netName, net := range cNets {
		joined, scope := strings.Join(slices.Sorted(maps.Keys(cMembers[netName])), ", "), "bridge:"+netName
		hops := []model.Hop{
			{Kind: "bridge", Label: fmt.Sprintf("bridge: %s (icc=%v)", netName, net.EnableICC), Iface: net.BridgeName},
			{Kind: "netfilter", Label: fmt.Sprintf("FORWARD (%s)", strings.Join(cMatch[netName], ", ")), Iface: net.BridgeName},
			{Kind: "container", Label: "containers: " + joined},
		}
		out = append(out, model.Finding{
			ID: model.ComputeFindingID("lateral_icc", "HT004", scope, netName, "", 0, 0), RuleID: "HT004", Category: "lateral_icc",
			Severity: model.SeverityMedium, Target: netName, SrcScope: scope,
			Title:       fmt.Sprintf("Lateral ICC open on %s (icc=%v): %s", netName, net.EnableICC, joined),
			Path:        &model.AttackPath{Hops: hops, BlastScore: 35, Summary: joinHopLabels(hops)},
			Remediation: fmt.Sprintf("Set enable_icc: \"false\" on %s or add DOCKER-USER drop between bridges.", netName),
		})
	}
	return out
}

func detectBridgeIfaces(snap *model.HostSnapshot) map[string]bool {
	bridges := make(map[string]bool)
	for i := range snap.Networks {
		if snap.Networks[i].BridgeName != "" {
			bridges[snap.Networks[i].BridgeName] = true
		}
	}
	for i := range snap.Ruleset.Rules {
		if r := &snap.Ruleset.Rules[i]; r.Action == model.ActionMasquerade && r.OutIface != "" && r.Negated.OutIface {
			bridges[r.OutIface] = true
		}
	}
	for i := range snap.Ifaces {
		if n := snap.Ifaces[i].Name; n == "docker0" || strings.HasPrefix(n, "br-") || strings.HasPrefix(n, "ht-br") {
			bridges[n] = true
		}
	}
	return bridges
}

func collectIngressIfaces(snap *model.HostSnapshot, rt *routeTable, bridges map[string]bool) []ingressSpec {
	var out []ingressSpec
	for i := range snap.Ifaces {
		iface := &snap.Ifaces[i]
		if iface.Name == "lo" || bridges[iface.Name] {
			continue
		}
		for _, p := range iface.Addrs {
			ip := p.Addr()
			if !ip.Is4() || ip.IsLoopback() {
				continue
			}
			priv := ip.IsPrivate()
			isWAN := rt.hasDefault[iface.Name] || !priv
			srcIP, scope := netip.MustParseAddr("198.51.100.1"), "0.0.0.0/0"
			if !rt.hasDefault[iface.Name] {
				if srcIP = p.Masked().Addr().Next(); srcIP == ip {
					srcIP = srcIP.Next()
				}
				if !p.Contains(srcIP) {
					srcIP = ip
				}
				if priv {
					scope = p.Masked().String()
				}
			}
			out = append(out, ingressSpec{iface: iface.Name, scope: scope, srcIP: srcIP, dstIP: ip, isWAN: isWAN})
		}
	}
	return out
}

func collectCandidatePorts(snap *model.HostSnapshot) []portProto {
	seen, out := make(map[portProto]struct{}), []portProto(nil)
	for i := range snap.Ruleset.Rules {
		if r := &snap.Ruleset.Rules[i]; r.Action == model.ActionDNAT {
			for _, pr := range r.DstPorts {
				if pr.End-pr.Start <= 16 {
					for p := pr.Start; p <= pr.End; p++ {
						out = addPortProto(out, seen, r.Proto, p)
					}
				} else {
					out = addPortProto(out, seen, r.Proto, pr.Start)
				}
			}
		}
	}
	for i := range snap.Sockets {
		if s := &snap.Sockets[i]; s.NetNS == "" && !s.LocalAddr.IsLoopback() {
			out = addPortProto(out, seen, s.Proto, s.LocalPort)
		}
	}
	slices.SortFunc(out, func(a, b portProto) int { return cmp.Or(cmp.Compare(a.port, b.port), cmp.Compare(a.proto, b.proto)) })
	return out
}

func buildExposureFinding(ing *ingressSpec, pkt *packet, origPort uint16, pre, finalRes *evalResult, sock *model.SocketBind, ctr *model.ContainerInfo, bypassedUFW bool, outIface string) model.Finding {
	score := 20
	if ing.isWAN {
		score = 40
	}
	if bypassedUFW {
		score += 20
	}
	score = min(100, score+containerBlastScore(ctr))
	hops := []model.Hop{{Kind: "source", Label: ing.scope}, {Kind: "iface", Label: ing.iface, Iface: ing.iface}}
	if pre.action == model.ActionDNAT && pre.dnatAddr.IsValid() {
		hops = append(hops, model.Hop{Kind: "dnat", Label: fmt.Sprintf("PREROUTING (DNAT -> %s:%d)", pkt.dstIP, pkt.dstPort), Detail: strings.Join(pre.matchedBy, ", ")})
	}
	stage := "INPUT"
	if outIface != "" {
		stage = "FORWARD"
	}
	hops = append(hops, model.Hop{Kind: "netfilter", Label: fmt.Sprintf("%s (%s)", stage, strings.Join(finalRes.matchedBy, ", ")), Iface: outIface})
	if outIface != "" {
		hops = append(hops, model.Hop{Kind: "route", Label: fmt.Sprintf("%s (%s:%d)", outIface, pkt.dstIP, pkt.dstPort), Iface: outIface})
	}
	sockLabel := fmt.Sprintf("%s:%d", pkt.dstIP, pkt.dstPort)
	if sock.PID > 0 {
		sockLabel = fmt.Sprintf("%s:%d (PID %d, %s)", pkt.dstIP, pkt.dstPort, sock.PID, sock.Comm)
	}
	hops = append(hops, model.Hop{Kind: "socket", Label: sockLabel, PID: sock.PID})

	target := fmt.Sprintf("%s:%d", pkt.dstIP, pkt.dstPort)
	if ctr != nil {
		target = fmt.Sprintf("%s:%d", ctr.Name, origPort)
		hops = append(hops, model.Hop{Kind: "container", Label: ctr.Name, Container: ctr.Name, PID: ctr.PID})
		hops = append(hops, blastHops(ctr)...)
	} else if sock.Comm != "" {
		target = fmt.Sprintf("%s:%d", sock.Comm, pkt.dstPort)
	}
	cat, ruleID, title := "port_exposure", "HT002", fmt.Sprintf("%s/%d reachable from %s via %s", pkt.proto, origPort, ing.scope, ing.iface)
	if bypassedUFW {
		cat, ruleID, title = "dnat_ufw_bypass", "HT001", fmt.Sprintf("PREROUTING DNAT bypasses UFW INPUT on %s/%d -> %s", pkt.proto, origPort, sockLabel)
	}
	var blastDesc string
	if ctr != nil && ctr.DockerSockRW {
		cat, ruleID = "docker_sock_exposure", "HT002"
		srcLabel := ing.scope
		if ing.isWAN {
			srcLabel = "WAN (" + ing.scope + ")"
		}
		title = fmt.Sprintf("%s -> %s (%s:%d) -> /var/run/docker.sock (RW) -> Host Root", srcLabel, ctr.Name, ing.dstIP, origPort)
		blastDesc = "/var/run/docker.sock mounted RW -> host root escalation"
	}
	return model.Finding{
		ID: model.ComputeFindingID(cat, ruleID, ing.scope, target, pkt.proto, origPort, 0), RuleID: ruleID, Category: cat,
		Severity: severityFromScore(score), Title: title, Target: target, Proto: pkt.proto, DstPort: origPort, SrcScope: ing.scope, BlastRadius: blastDesc,
		Path:        &model.AttackPath{Hops: hops, BlastScore: score, Summary: joinHopLabels(hops), BypassedUFW: bypassedUFW, ReachesHostRoot: ctr != nil && (ctr.DockerSockRW || ctr.Privileged || ctr.HostNetwork)},
		Remediation: fmt.Sprintf("Bind service to 127.0.0.1 or drop %s/%d on %s.", pkt.proto, origPort, ing.iface),
	}
}

func containerBlastScore(c *model.ContainerInfo) (score int) {
	if c == nil {
		return 0
	}
	if c.DockerSockRW {
		score += 50
	} else if c.DockerSockRO {
		score += 25
	}
	if c.Privileged || c.HostNetwork {
		score += 40
	}
	if slices.ContainsFunc(c.CapAdd, func(capName string) bool { return slices.Contains(dangerousCaps, strings.ToUpper(capName)) }) {
		score += 25
	}
	return score
}

func blastHops(c *model.ContainerInfo) (hops []model.Hop) {
	if c.DockerSockRW {
		hops = append(hops, model.Hop{Kind: "capability", Label: "/var/run/docker.sock (RW)"}, model.Hop{Kind: "host", Label: "host:root"})
	} else if c.DockerSockRO {
		hops = append(hops, model.Hop{Kind: "capability", Label: "/var/run/docker.sock (RO)"})
	}
	if c.Privileged {
		hops = append(hops, model.Hop{Kind: "capability", Label: "Privileged"}, model.Hop{Kind: "host", Label: "host:root"})
	}
	return hops
}

func joinHopLabels(hops []model.Hop) string {
	labels := make([]string, len(hops))
	for i := range hops {
		labels[i] = hops[i].Label
	}
	return strings.Join(labels, " -> ")
}

var sevThresholds = [4]struct {
	min int
	sev model.Severity
}{{80, model.SeverityCritical}, {55, model.SeverityHigh}, {30, model.SeverityMedium}, {15, model.SeverityLow}}

func severityFromScore(score int) model.Severity {
	for _, b := range sevThresholds {
		if score >= b.min {
			return b.sev
		}
	}
	return model.SeverityInfo
}

func computeStats(snap *model.HostSnapshot, findings []model.Finding, bridges int, durMS int64) model.ReportStats {
	st := model.ReportStats{SolveDurationMS: durMS, Bridges: bridges, Sockets: len(snap.Sockets), Containers: len(snap.Containers), RulesEvaluated: len(snap.Ruleset.Rules)}
	counts := map[model.Severity]*int{model.SeverityCritical: &st.CriticalCount, model.SeverityHigh: &st.HighCount, model.SeverityMedium: &st.MediumCount, model.SeverityLow: &st.LowCount, model.SeverityInfo: &st.InfoCount}
	for i := range findings {
		if c := counts[findings[i].Severity]; c != nil {
			*c++
		}
	}
	return st
}
