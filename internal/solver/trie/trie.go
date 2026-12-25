// Package trie implements a 5-tuple net/netip prefix/interval trie and Netfilter packet reachability solver.
package trie

import (
	"cmp"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

const (
	protoTCP uint8 = 1 << iota
	protoUDP
	protoICMP
	protoAny     uint8 = 0xff
	maxJumpDepth       = 16
)

var protoMasks = map[string]uint8{"tcp": protoTCP, "udp": protoUDP, "icmp": protoICMP, "icmpv6": protoICMP, "": protoAny}

type prefixNode struct {
	children [2]*prefixNode
	indices  []int
}

type prefixTrie struct {
	v4, v6   prefixNode
	wildcard []int
}

func (t *prefixTrie) insert(prefixes []netip.Prefix, negated bool, idx int) {
	if negated || len(prefixes) == 0 {
		t.wildcard = append(t.wildcard, idx)
		return
	}
	for _, p := range prefixes {
		p = p.Masked()
		cur := &t.v4
		if p.Addr().Is6() {
			cur = &t.v6
		}
		b := p.Addr().AsSlice()
		for i := range p.Bits() {
			bit := (b[i/8] >> uint(7-(i%8))) & 1
			if cur.children[bit] == nil {
				cur.children[bit] = &prefixNode{}
			}
			cur = cur.children[bit]
		}
		cur.indices = append(cur.indices, idx)
	}
}

func (t *prefixTrie) lookup(addr netip.Addr, out []int) []int {
	out = append(out[:0], t.wildcard...)
	if !addr.IsValid() {
		return out
	}
	cur := &t.v4
	if addr.Is6() {
		cur = &t.v6
	}
	out = append(out, cur.indices...)
	b := addr.AsSlice()
	for i := range len(b) * 8 {
		if cur = cur.children[(b[i/8]>>uint(7-(i%8)))&1]; cur == nil {
			break
		}
		out = append(out, cur.indices...)
	}
	return out
}

type indexedRule struct {
	rule      model.PolicyRule
	protoMask uint8
	dstPorts  []model.PortRange
	origPorts []model.PortRange
}

type chainIndex struct {
	info             model.ChainInfo
	rules            []indexedRule
	srcTrie, dstTrie prefixTrie
}

type chainKey struct {
	family       model.PolicyFamily
	table, chain string
}

type ruleIndex struct {
	chains   map[chainKey]*chainIndex
	byHook   map[model.HookPoint][]*chainIndex
	localIPs map[netip.Addr]struct{}
	extNets  map[string][]netip.Prefix
}

func buildRuleIndex(snap *model.HostSnapshot) *ruleIndex {
	idx := &ruleIndex{
		chains: make(map[chainKey]*chainIndex, len(snap.Ruleset.Chains)), byHook: make(map[model.HookPoint][]*chainIndex),
		localIPs: make(map[netip.Addr]struct{}), extNets: make(map[string][]netip.Prefix),
	}
	for i := range snap.Ifaces {
		for _, a := range snap.Ifaces[i].Addrs {
			idx.localIPs[a.Addr()] = struct{}{}
		}
	}
	for i := range snap.Networks {
		if !snap.Networks[i].Internal {
			for _, sub := range snap.Networks[i].Subnets {
				key := "docker-ext-bridges-v4"
				if sub.Addr().Is6() {
					key = "docker-ext-bridges-v6"
				}
				idx.extNets[key] = append(idx.extNets[key], sub)
			}
		}
	}
	addChain := func(c model.ChainInfo) *chainIndex {
		ci := &chainIndex{info: c}
		idx.chains[chainKey{c.Family, c.Table, c.Name}] = ci
		if c.Hook != "" {
			idx.byHook[c.Hook] = append(idx.byHook[c.Hook], ci)
		}
		return ci
	}
	for _, c := range snap.Ruleset.Chains {
		addChain(c)
	}
	for i := range snap.Ruleset.Rules {
		r := &snap.Ruleset.Rules[i]
		ci, ok := idx.chains[chainKey{r.Family, r.Table, r.Chain}]
		if !ok {
			ci = addChain(model.ChainInfo{Backend: r.Backend, Family: r.Family, Table: r.Table, Name: r.Chain, Hook: r.Hook, Priority: r.Priority})
		}
		ci.rules = append(ci.rules, indexedRule{rule: *r, protoMask: protoToMask(r.Proto), dstPorts: normalizePortRanges(r.DstPorts), origPorts: normalizePortRanges(r.OrigDstPorts)})
	}
	for _, list := range idx.byHook {
		sort.SliceStable(list, func(i, j int) bool { return list[i].info.Priority < list[j].info.Priority })
	}
	for _, ci := range idx.chains {
		sort.SliceStable(ci.rules, func(i, j int) bool { return ci.rules[i].rule.Order < ci.rules[j].rule.Order })
		for i := range ci.rules {
			r := &ci.rules[i].rule
			ci.srcTrie.insert(r.SrcPrefixes, r.Negated.Src, i)
			ci.dstTrie.insert(r.DstPrefixes, r.Negated.Dst, i)
		}
	}
	return idx
}

type packet struct {
	srcIP, dstIP      netip.Addr
	proto             string
	protoMask         uint8
	dstPort           uint16
	origDstPort       uint16 // pre-DNAT port; 0 means the packet was not translated
	inIface, outIface string
}

type evalResult struct {
	action    model.RuleAction
	dnatAddr  netip.Addr
	dnatPort  uint16
	matchedBy []string
}

func (idx *ruleIndex) evalHook(hook model.HookPoint, pkt *packet) evalResult {
	last := evalResult{action: model.ActionAccept}
	var sA, sB []int
	var stack [maxJumpDepth + 1]string
	for _, ci := range idx.byHook[hook] {
		if f := ci.info.Family; f != model.FamilyInet && f != "" && pkt.dstIP.IsValid() && ((f == model.FamilyIP) != pkt.dstIP.Is4()) {
			continue
		}
		res := idx.evalChain(ci, pkt, stack[:0], &sA, &sB)
		if res.action == model.ActionReturn || res.action == model.ActionContinue || res.action == "" {
			res.action = cmp.Or(ci.info.Policy, model.ActionAccept)
		}
		last = res
		if res.action == model.ActionDrop || res.action == model.ActionReject || res.action == model.ActionDNAT {
			return res
		}
	}
	return last
}

func (idx *ruleIndex) evalChain(ci *chainIndex, pkt *packet, visited []string, sA, sB *[]int) evalResult {
	if len(visited) > maxJumpDepth || slices.Contains(visited, ci.info.Name) {
		return evalResult{action: model.ActionContinue}
	}
	visited = append(visited, ci.info.Name)
	*sA = ci.srcTrie.lookup(pkt.srcIP, *sA)
	*sB = ci.dstTrie.lookup(pkt.dstIP, *sB)
	for _, ri := range intersectSortedUnique(*sA, *sB) {
		ir := &ci.rules[ri]
		if !idx.ruleMatches(ir, pkt) {
			continue
		}
		r := &ir.rule
		switch r.Action {
		case model.ActionContinue, model.ActionLog, model.ActionSNAT, model.ActionMasquerade:
		case model.ActionJump:
			if target := idx.chains[chainKey{r.Family, r.Table, r.JumpTarget}]; target != nil {
				if sub := idx.evalChain(target, pkt, visited, sA, sB); sub.action != "" && sub.action != model.ActionReturn && sub.action != model.ActionContinue {
					sub.matchedBy = append([]string{ci.info.Name + "->" + r.JumpTarget}, sub.matchedBy...)
					return sub
				}
			}
		case model.ActionDNAT:
			return evalResult{action: model.ActionDNAT, dnatAddr: r.DNATAddr, dnatPort: r.DNATPort, matchedBy: []string{ci.info.Name + ":DNAT"}}
		case model.ActionAccept, model.ActionDrop, model.ActionReject, model.ActionReturn:
			return evalResult{action: r.Action, matchedBy: []string{ci.info.Name + ":" + string(r.Action)}}
		}
	}
	return evalResult{action: model.ActionContinue}
}

func (idx *ruleIndex) ruleMatches(ir *indexedRule, pkt *packet) bool {
	r := &ir.rule
	if len(r.CTState) > 0 && !slices.Contains(r.CTState, "NEW") && !slices.Contains(r.CTState, "UNTRACKED") {
		return false
	}
	if strings.Contains(r.Raw, "--dst-type LOCAL") {
		if _, ok := idx.localIPs[pkt.dstIP]; !ok {
			return false
		}
	}
	if prefixes := idx.extNets[r.MatchSet]; len(prefixes) > 0 {
		ip := pkt.dstIP
		if r.MatchSetDir == "src" {
			ip = pkt.srcIP
		}
		if !ipInPrefixes(ip, prefixes) {
			return false
		}
	}
	if (r.InIface != "" && matchIface(r.InIface, pkt.inIface) == r.Negated.InIface) ||
		(r.OutIface != "" && matchIface(r.OutIface, pkt.outIface) == r.Negated.OutIface) ||
		(r.Proto != "" && (ir.protoMask&pkt.protoMask != 0) == r.Negated.Proto) ||
		(len(r.SrcPrefixes) > 0 && ipInPrefixes(pkt.srcIP, r.SrcPrefixes) == r.Negated.Src) ||
		(len(r.DstPrefixes) > 0 && ipInPrefixes(pkt.dstIP, r.DstPrefixes) == r.Negated.Dst) {
		return false
	}
	return (len(ir.dstPorts) == 0 || matchPortIntervals(ir.dstPorts, pkt.dstPort)) &&
		(len(ir.origPorts) == 0 || matchPortIntervals(ir.origPorts, cmp.Or(pkt.origDstPort, pkt.dstPort)))
}

func intersectSortedUnique(a, b []int) []int {
	slices.Sort(a)
	slices.Sort(b)
	var out []int
	for i, j := 0, 0; i < len(a) && j < len(b); {
		switch {
		case a[i] < b[j]:
			i++
		case b[j] < a[i]:
			j++
		default:
			if len(out) == 0 || out[len(out)-1] != a[i] {
				out = append(out, a[i])
			}
			i, j = i+1, j+1
		}
	}
	return out
}

func normalizePortRanges(in []model.PortRange) []model.PortRange {
	if len(in) <= 1 {
		return in
	}
	out := append([]model.PortRange(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	merged := out[:1]
	for _, r := range out[1:] {
		if last := &merged[len(merged)-1]; r.Start <= last.End+1 {
			last.End = max(last.End, r.End)
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

func matchPortIntervals(ranges []model.PortRange, port uint16) bool {
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i].End >= port })
	return i < len(ranges) && port >= ranges[i].Start && port <= ranges[i].End
}

func protoToMask(p string) uint8 {
	return protoMasks[strings.ToLower(p)]
}

func matchIface(pattern, actual string) bool {
	return actual != "" && (pattern == actual || ((strings.HasSuffix(pattern, "+") || strings.HasSuffix(pattern, "*")) && strings.HasPrefix(actual, pattern[:len(pattern)-1])))
}

func ipInPrefixes(ip netip.Addr, prefixes []netip.Prefix) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
}
