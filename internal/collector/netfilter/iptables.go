package netfilter

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

type tcKey struct{ table, chain string }

var hookByChain = map[string]model.HookPoint{
	"PREROUTING": model.HookPrerouting, "INPUT": model.HookInput, "FORWARD": model.HookForward,
	"OUTPUT": model.HookOutput, "POSTROUTING": model.HookPostrouting,
}

var targetActions = map[string]model.RuleAction{
	"ACCEPT": model.ActionAccept, "DROP": model.ActionDrop, "REJECT": model.ActionReject,
	"RETURN": model.ActionReturn, "DNAT": model.ActionDNAT, "REDIRECT": model.ActionDNAT,
	"SNAT": model.ActionSNAT, "MASQUERADE": model.ActionMasquerade,
	"LOG": model.ActionLog, "NFLOG": model.ActionLog, "ULOG": model.ActionLog,
}

// ParseIPTablesSave parses `iptables-save` or `ip6tables-save` text into model.Ruleset.
func ParseIPTablesSave(r io.Reader, backend string, family model.PolicyFamily) (model.Ruleset, error) {
	sc := bufio.NewScanner(io.LimitReader(r, MaxRulesetBytes+1))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	var rs model.Ruleset
	var table string
	var totalBytes int64
	chains, orders := make(map[tcKey]model.ChainInfo), make(map[tcKey]int)
	for sc.Scan() {
		line := sc.Text()
		if totalBytes += int64(len(line)) + 1; totalBytes > MaxRulesetBytes {
			return model.Ruleset{}, ErrOutputTooLarge
		}
		line = strings.TrimSpace(line)
		switch {
		case line == "" || line[0] == '#' || line == "COMMIT":
		case line[0] == '*':
			table = line[1:]
		case line[0] == ':':
			if f := strings.Fields(line[1:]); len(f) >= 2 {
				prio := map[string]int{"raw": -300, "mangle": -150, "nat": -100}[table]
				if table == "nat" && (f[0] == "POSTROUTING" || f[0] == "INPUT") {
					prio = 100
				}
				pol := map[string]model.RuleAction{"ACCEPT": model.ActionAccept, "DROP": model.ActionDrop, "RETURN": model.ActionReturn}[f[1]]
				ci := model.ChainInfo{Backend: backend, Family: family, Table: table, Name: f[0], Hook: hookByChain[f[0]], Priority: prio, Policy: pol}
				chains[tcKey{table, ci.Name}] = ci
				rs.Chains = append(rs.Chains, ci)
			}
		case strings.HasPrefix(line, "-A "):
			if rule, ok := parseIPTablesRule(line, backend, family, table, chains, orders); ok {
				rs.Rules = append(rs.Rules, rule)
			}
		}
	}
	return rs, sc.Err()
}

func parseIPTablesRule(line, backend string, family model.PolicyFamily, table string, chains map[tcKey]model.ChainInfo, orders map[tcKey]int) (model.PolicyRule, bool) {
	toks := tokenizeIPTables(line)
	if len(toks) < 2 || toks[0] != "-A" {
		return model.PolicyRule{}, false
	}
	key := tcKey{table, toks[1]}
	order := orders[key]
	orders[key] = order + 1
	ci := chains[key]
	rule := model.PolicyRule{Backend: backend, Family: family, Table: table, Chain: toks[1], Hook: ci.Hook, Priority: ci.Priority, Order: order, Action: model.ActionContinue, Raw: line}
	neg := false
	for i := 2; i < len(toks); i++ {
		if toks[i] == "!" {
			neg = true
			continue
		}
		isNeg := neg
		neg = false
		if i+1 >= len(toks) {
			continue
		}
		arg := toks[i+1]
		switch toks[i] {
		case "-i", "--in-interface":
			rule.InIface, rule.Negated.InIface, i = arg, isNeg, i+1
		case "-o", "--out-interface":
			rule.OutIface, rule.Negated.OutIface, i = arg, isNeg, i+1
		case "-s", "--source":
			rule.SrcPrefixes, rule.Negated.Src, i = append(rule.SrcPrefixes, parsePrefixes(arg)...), isNeg, i+1
		case "-d", "--destination":
			rule.DstPrefixes, rule.Negated.Dst, i = append(rule.DstPrefixes, parsePrefixes(arg)...), isNeg, i+1
		case "-p", "--protocol":
			if p := strings.ToLower(arg); p != "all" {
				rule.Proto, rule.Negated.Proto = p, isNeg
			}
			i++
		case "--sport", "--sports", "--source-port", "--source-ports":
			rule.SrcPorts, i = append(rule.SrcPorts, parsePortRanges(arg)...), i+1
		case "--dport", "--dports", "--destination-port", "--destination-ports":
			rule.DstPorts, i = append(rule.DstPorts, parsePortRanges(arg)...), i+1
		case "--ctorigdstport":
			rule.OrigDstPorts, i = append(rule.OrigDstPorts, parsePortRanges(arg)...), i+1
		case "--ctstate", "--state":
			for _, s := range strings.Split(arg, ",") {
				if s = strings.TrimSpace(strings.ToUpper(s)); s != "" {
					rule.CTState = append(rule.CTState, s)
				}
			}
			i++
		case "--match-set":
			if i+2 < len(toks) {
				rule.MatchSet, rule.MatchSetDir, i = arg, toks[i+2], i+2
			}
		case "-j", "--jump", "-g", "--goto":
			if act, ok := targetActions[arg]; ok {
				rule.Action = act
			} else {
				rule.Action, rule.JumpTarget = model.ActionJump, arg
			}
			i++
		case "--to-destination":
			rule.DNATAddr, rule.DNATPort = parseHostPort(arg)
			i++
		case "--to-ports":
			if pr := parsePortRanges(arg); len(pr) > 0 {
				rule.DNATPort = pr[0].Start
			}
			i++
		}
	}
	return rule, true
}

func tokenizeIPTables(line string) (toks []string) {
	var cur strings.Builder
	var inQuote, escaped bool
	for i := range len(line) {
		switch c := line[i]; {
		case escaped:
			cur.WriteByte(c)
			escaped = false
		case c == '\\':
			escaped = true
		case c == '"':
			inQuote = !inQuote
		case !inQuote && (c == ' ' || c == '\t'):
			if cur.Len() > 0 {
				toks = append(toks, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		toks = append(toks, cur.String())
	}
	return toks
}

func parsePrefixes(s string) (out []netip.Prefix) {
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if p, err := netip.ParsePrefix(part); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(part); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

func parsePortRanges(s string) (out []model.PortRange) {
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if a, b, ok := strings.Cut(part, ":"); ok {
			s0, e0, err := uint64(0), uint64(65535), error(nil)
			if a != "" {
				s0, err = strconv.ParseUint(a, 10, 16)
			}
			if err == nil && b != "" {
				e0, err = strconv.ParseUint(b, 10, 16)
			}
			if err == nil && s0 <= e0 {
				out = append(out, model.PortRange{Start: uint16(s0), End: uint16(e0)})
			}
		} else if v, err := strconv.ParseUint(part, 10, 16); err == nil {
			out = append(out, model.PortRange{Start: uint16(v), End: uint16(v)})
		}
	}
	return out
}

func parseHostPort(s string) (addr netip.Addr, port uint16) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr(), ap.Port()
	}
	if host, portStr, ok := strings.Cut(strings.Trim(s, "[]"), ":"); ok && !strings.Contains(s, "::") {
		a, _ := netip.ParseAddr(host)
		p, _ := strconv.ParseUint(strings.Split(portStr, "-")[0], 10, 16)
		return a, uint16(p)
	}
	a, _ := netip.ParseAddr(strings.Trim(s, "[]"))
	return a, 0
}

// ParseNFTJSON parses `nft -j list ruleset` JSON output into model.Ruleset.
func ParseNFTJSON(r io.Reader) (model.Ruleset, error) {
	data, err := readLimited(r, MaxRulesetBytes)
	if err != nil {
		return model.Ruleset{}, err
	}
	var doc struct {
		NFTables []struct {
			Chain *struct {
				Family, Table, Name, Hook, Policy string
				Prio                              int
			}
			Rule *struct {
				Family, Table, Chain string
				Handle               int64
				Expr                 []json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return model.Ruleset{}, err
	}
	type nftKey struct {
		f    model.PolicyFamily
		t, c string
	}
	var rs model.Ruleset
	chains, orders := make(map[nftKey]model.ChainInfo), make(map[nftKey]int)
	for _, entry := range doc.NFTables {
		if c := entry.Chain; c != nil {
			ci := model.ChainInfo{Backend: "nft", Family: model.PolicyFamily(c.Family), Table: c.Table, Name: c.Name, Hook: model.HookPoint(c.Hook), Priority: c.Prio, Policy: model.RuleAction(strings.ToLower(c.Policy))}
			chains[nftKey{ci.Family, ci.Table, ci.Name}] = ci
			rs.Chains = append(rs.Chains, ci)
		} else if er := entry.Rule; er != nil {
			k := nftKey{model.PolicyFamily(er.Family), er.Table, er.Chain}
			order := orders[k]
			orders[k] = order + 1
			ci := chains[k]
			rule := model.PolicyRule{Backend: "nft", Family: k.f, Table: k.t, Chain: k.c, Hook: ci.Hook, Priority: ci.Priority, Order: order, Action: model.ActionContinue, Raw: fmt.Sprintf("nft:handle=%d", er.Handle)}
			for _, rawExpr := range er.Expr {
				var m map[string]json.RawMessage
				if err := json.Unmarshal(rawExpr, &m); err != nil {
					return model.Ruleset{}, err
				}
				if _, isXT := m["xt"]; isXT {
					rule.Raw = fmt.Sprintf("xt:handle=%d", er.Handle)
				} else if mr, ok := m["match"]; ok {
					applyNFTMatch(&rule, mr)
				} else {
					applyNFTAction(&rule, m)
				}
			}
			rs.Rules = append(rs.Rules, rule)
		}
	}
	return rs, nil
}

func applyNFTMatch(rule *model.PolicyRule, raw json.RawMessage) {
	var m struct {
		Op          string
		Left, Right json.RawMessage
	}
	var left map[string]map[string]string
	if json.Unmarshal(raw, &m) != nil || json.Unmarshal(m.Left, &left) != nil {
		return
	}
	neg := m.Op == "!="
	if meta := left["meta"]; len(meta) > 0 {
		switch meta["key"] {
		case "iifname":
			rule.InIface, rule.Negated.InIface = parseNFTString(m.Right), neg
		case "oifname":
			rule.OutIface, rule.Negated.OutIface = parseNFTString(m.Right), neg
		case "l4proto":
			rule.Proto, rule.Negated.Proto = strings.ToLower(parseNFTString(m.Right)), neg
		}
		return
	}
	if left["ct"]["key"] == "state" {
		rule.CTState = append(rule.CTState, parseNFTSet(m.Right, parseNFTStates)...)
		return
	}
	if ct := left["ct"]; ct["key"] == "proto-dst" && ct["dir"] == "original" {
		rule.OrigDstPorts = append(rule.OrigDstPorts, parseNFTSet(m.Right, parseNFTPort)...)
		return
	}
	payload := left["payload"]
	if p := strings.ToLower(payload["protocol"]); (p == "tcp" || p == "udp") && rule.Proto == "" {
		rule.Proto = p
	}
	switch payload["field"] {
	case "saddr":
		rule.SrcPrefixes, rule.Negated.Src = append(rule.SrcPrefixes, parseNFTSet(m.Right, parseNFTPrefix)...), neg
	case "daddr":
		rule.DstPrefixes, rule.Negated.Dst = append(rule.DstPrefixes, parseNFTSet(m.Right, parseNFTPrefix)...), neg
	case "protocol":
		rule.Proto, rule.Negated.Proto = strings.ToLower(parseNFTString(m.Right)), neg
	case "sport":
		rule.SrcPorts = append(rule.SrcPorts, parseNFTSet(m.Right, parseNFTPort)...)
	case "dport":
		rule.DstPorts = append(rule.DstPorts, parseNFTSet(m.Right, parseNFTPort)...)
	}
}

var nftSimpleActions = map[string]model.RuleAction{
	"accept": model.ActionAccept, "drop": model.ActionDrop, "reject": model.ActionReject,
	"return": model.ActionReturn, "continue": model.ActionContinue,
	"masquerade": model.ActionMasquerade, "snat": model.ActionSNAT,
}

func applyNFTAction(rule *model.PolicyRule, m map[string]json.RawMessage) {
	for k, act := range nftSimpleActions {
		if _, ok := m[k]; ok {
			rule.Action = act
			return
		}
	}
	if m["log"] != nil && rule.Action == model.ActionContinue {
		rule.Action = model.ActionLog
	} else if raw := firstNonNil(m["jump"], m["goto"]); raw != nil {
		var t struct{ Target string }
		_ = json.Unmarshal(raw, &t)
		rule.Action, rule.JumpTarget = model.ActionJump, t.Target
	} else if raw := firstNonNil(m["dnat"], m["redirect"]); raw != nil {
		var d struct {
			Addr string
			Port uint16
		}
		rule.Action = model.ActionDNAT
		if json.Unmarshal(raw, &d) == nil {
			rule.DNATAddr, _ = netip.ParseAddr(d.Addr)
			rule.DNATPort = d.Port
		}
	}
}

func firstNonNil(a, b json.RawMessage) json.RawMessage {
	if a != nil {
		return a
	}
	return b
}

func parseNFTString(raw json.RawMessage) (s string) { _ = json.Unmarshal(raw, &s); return s }

func parseNFTStates(raw json.RawMessage) []string {
	if s := parseNFTString(raw); s != "" {
		return []string{strings.ToUpper(s)}
	}
	var xs []string
	if json.Unmarshal(raw, &xs) == nil {
		for i := range xs {
			xs[i] = strings.ToUpper(xs[i])
		}
	}
	return xs
}

func parseNFTSet[T any](raw json.RawMessage, leaf func(json.RawMessage) []T) (out []T) {
	if vals := leaf(raw); len(vals) > 0 {
		return vals
	}
	var setObj struct{ Set []json.RawMessage }
	if json.Unmarshal(raw, &setObj) == nil {
		for _, item := range setObj.Set {
			out = append(out, parseNFTSet(item, leaf)...)
		}
	}
	return out
}

func parseNFTPrefix(raw json.RawMessage) []netip.Prefix {
	if s := parseNFTString(raw); s != "" {
		return parsePrefixes(s)
	}
	var p struct {
		Prefix struct {
			Addr string
			Len  int
		}
	}
	if json.Unmarshal(raw, &p) == nil && p.Prefix.Addr != "" {
		if addr, err := netip.ParseAddr(p.Prefix.Addr); err == nil {
			return []netip.Prefix{netip.PrefixFrom(addr, p.Prefix.Len).Masked()}
		}
	}
	return nil
}

func parseNFTPort(raw json.RawMessage) []model.PortRange {
	var port uint16
	if json.Unmarshal(raw, &port) == nil && port > 0 {
		return []model.PortRange{{Start: port, End: port}}
	}
	if v, err := strconv.ParseUint(parseNFTString(raw), 10, 16); err == nil {
		return []model.PortRange{{Start: uint16(v), End: uint16(v)}}
	}
	var rng struct{ Range [2]uint16 }
	if json.Unmarshal(raw, &rng) == nil && rng.Range[1] >= rng.Range[0] && rng.Range[1] > 0 {
		return []model.PortRange{{Start: rng.Range[0], End: rng.Range[1]}}
	}
	return nil
}
