// Package report formats hoptruth scan and diff results as CLI, JSON, SARIF v2.1.0, and self-contained HTML.
package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

const maxReportReadBytes = 16 << 20

type hopMeta struct {
	iface, bridgeIface, filterIface, ctrName, cPort string
	hasSock, isCtr, viaInput                        bool
}

func extractHopMeta(f *model.Finding) (m hopMeta) {
	if f.Path != nil {
		for i := range f.Path.Hops {
			switch h := &f.Path.Hops[i]; h.Kind {
			case "iface":
				m.iface = cmp.Or(m.iface, cmp.Or(h.Iface, h.Label))
			case "bridge":
				m.bridgeIface = cmp.Or(m.bridgeIface, h.Iface)
			case "netfilter":
				m.filterIface, m.viaInput = h.Iface, strings.HasPrefix(h.Label, "INPUT")
			case "container":
				m.isCtr = true
				lbl, _, _ := strings.Cut(strings.TrimSpace(h.Label), " ")
				m.ctrName = cmp.Or(h.Container, lbl)
			case "socket", "route", "dnat":
				if _, rest, ok := strings.Cut(h.Label, ":"); ok && m.cPort == "" {
					end := 0
					for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
						end++
					}
					m.cPort = rest[:end]
				}
			case "capability":
				m.hasSock = m.hasSock || strings.Contains(h.Label, "docker.sock")
			}
		}
	}
	if m.ctrName == "" {
		m.ctrName, _, _ = strings.Cut(f.Target, ":")
	}
	if m.cPort == "" && f.DstPort > 0 {
		m.cPort = strconv.Itoa(int(f.DstPort))
	}
	return m
}

// EnrichRemediations derives concrete copy-paste iptables and docker-compose.yml snippets from Finding fields.
func EnrichRemediations(findings []model.Finding) {
	for i := range findings {
		f := &findings[i]
		if f.Category == "opaque_ebpf" {
			f.Remediation = fmt.Sprintf("Manually inspect attached tc/XDP eBPF programs on %s (tc filter show dev %s ingress; bpftool net show).", f.Target, f.Target)
			continue
		}
		m := extractHopMeta(f)
		proto, svc := cmp.Or(f.Proto, "tcp"), strings.TrimPrefix(cmp.Or(m.ctrName, f.Target), "/")
		switch f.Category {
		case "docker_sock_exposure", "dnat_ufw_bypass", "port_exposure":
			enrichExposure(f, &m, proto, svc)
		case "l7_auth_desync":
			// No firewall snippet: the probe does not know the host's external interface.
			pid := 0
			if f.ProbeResult != nil {
				pid = f.ProbeResult.ProbeID
			}
			f.SnippetCompose = cmp.Or(f.SnippetCompose, l7ComposeSnippet(svc, pid, f.DstPort, m.hasSock))
			f.Remediation = l7RemediationText(pid, m.hasSock)
		case "lateral_icc":
			if m.bridgeIface != "" {
				f.SnippetFirewall = cmp.Or(f.SnippetFirewall, fmt.Sprintf("iptables -I DOCKER-USER -i %s -o %s -j DROP", shellWord(m.bridgeIface), shellWord(cmp.Or(m.filterIface, m.bridgeIface))))
			}
			if f.SnippetCompose == "" {
				f.SnippetCompose = fmt.Sprintf("networks:\n  %s:\n    driver_opts:\n      com.docker.network.bridge.enable_icc: \"false\"", cmp.Or(strings.TrimPrefix(f.SrcScope, "bridge:"), svc))
				if m.hasSock {
					f.SnippetCompose += fmt.Sprintf("\n# Also remove /var/run/docker.sock mount from %s", svc)
				}
			}
		}
	}
}

func enrichExposure(f *model.Finding, m *hopMeta, proto, svc string) {
	if f.DstPort == 0 {
		return
	}
	if m.iface != "" {
		f.SnippetFirewall = cmp.Or(f.SnippetFirewall, exposureFirewallRule(m, proto, f.DstPort))
	}
	if !m.isCtr {
		f.Remediation = fmt.Sprintf("Bind the service to 127.0.0.1, or drop %s/%d on %s.", proto, f.DstPort, cmp.Or(m.iface, "the external interface"))
		return
	}
	bind := fmt.Sprintf("127.0.0.1:%d:%s", f.DstPort, cmp.Or(m.cPort, strconv.Itoa(int(f.DstPort))))
	if proto != "tcp" {
		bind += "/" + proto
	}
	compose := fmt.Sprintf("services:\n  %s:\n    ports:\n      - %q", svc, bind)
	f.Remediation = fmt.Sprintf("Bind %q in docker-compose.yml. Stopgap until reboot: drop the published port in DOCKER-USER.", bind)
	if m.hasSock {
		compose += "\n    # Remove /var/run/docker.sock volume mount (or use a read-only socket proxy)"
		f.Remediation = fmt.Sprintf("Rebind %q and remove the /var/run/docker.sock mount in docker-compose.yml. Stopgap until reboot: drop the published port in DOCKER-USER.", bind)
	}
	f.SnippetCompose = cmp.Or(f.SnippetCompose, compose)
}

// exposureFirewallRule drops one exposed port. Forwarded packets have already been through DNAT, so their
// destination port is the container's; the published port is only visible as conntrack's original port.
// Rules are inserted (-I) because DOCKER-USER may end in RETURN, and use iptables because Docker owns the chain.
func exposureFirewallRule(m *hopMeta, proto string, port uint16) string {
	if m.viaInput {
		return fmt.Sprintf("iptables -I INPUT -i %s -p %s --dport %s -j DROP", shellWord(m.iface), proto, cmp.Or(m.cPort, strconv.Itoa(int(port))))
	}
	chain := "FORWARD"
	if m.isCtr {
		chain = "DOCKER-USER"
	}
	return fmt.Sprintf("iptables -I %s -i %s -p %s -m conntrack --ctorigdstport %d --ctdir ORIGINAL -j DROP", chain, shellWord(m.iface), proto, port)
}

// shellWord single-quotes s unless it is safe to paste into a shell as is.
func shellWord(s string) string {
	if strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// probeHeaders lists the untrusted client headers each header-based probe relies on.
var probeHeaders = map[int][]string{
	3: {"X-WEBAUTH-USER", "Remote-User"},
	5: {"x-middleware-subrequest"},
	9: {"X-Original-URL", "X-Rewrite-URL"},
}

func l7ComposeSnippet(svc string, probeID int, port uint16, hasSock bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "services:\n  %s:\n", svc)
	if hdrs := probeHeaders[probeID]; len(hdrs) > 0 {
		b.WriteString("    labels:\n")
		for _, h := range hdrs {
			fmt.Fprintf(&b, "      - \"traefik.http.middlewares.%s-strip.headers.customrequestheaders.%s=\"\n", svc, h)
		}
		fmt.Fprintf(&b, "    # List %s-strip in the router's middlewares, before the auth middleware\n", svc)
	}
	fmt.Fprintf(&b, "    ports: [] # Remove published port %d; expose only via Traefik internal network", port)
	if hasSock {
		b.WriteString("\n    # Remove /var/run/docker.sock volume mount")
	}
	return b.String()
}

func l7RemediationText(probeID int, hasSock bool) string {
	var msg string
	switch probeID {
	case 2:
		msg = "Update the auth middleware to a version that compares hostnames case-insensitively (Tinyauth: 5.1.2 or later), write its rules in lowercase, and remove direct backend port publishing."
	case 3, 5, 9:
		msg = "Strip the untrusted headers in Traefik (headers.customRequestHeaders) and remove direct backend port exposure."
	case 4, 10:
		msg = "Do not enable forwardedHeaders.insecure on Traefik entrypoints, limit forwardedHeaders.trustedIPs to your own proxies, and remove direct backend port exposure."
	default:
		msg = "Remove direct backend port exposure (route solely through Traefik) and normalize paths/body limits before auth."
	}
	if hasSock {
		msg += " Remove /var/run/docker.sock mount."
	}
	return msg
}

// WriteJSON encodes rep as indented JSON to w.
func WriteJSON(w io.Writer, rep *model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// WriteCLI renders rep in human-readable attack-path format matching the README Example Output.
func WriteCLI(w io.Writer, rep *model.Report) {
	_, _ = fmt.Fprintf(w, "hoptruth v%s | Netfilter + Netlink + Docker trie solved in %dms (%d bridges, %d sockets)\n\n",
		cmp.Or(rep.ToolVersion, "0.1.0"), rep.Stats.SolveDurationMS, rep.Stats.Bridges, rep.Stats.Sockets)
	if len(rep.Findings) == 0 {
		_, _ = fmt.Fprintln(w, "No reachability or L7 desync findings detected.")
	}
	for i := range rep.Findings {
		f := &rep.Findings[i]
		_, _ = fmt.Fprintf(w, "[%-8s] %s\n", f.Severity, f.Title)
		if f.Path != nil && f.Path.Summary != "" {
			_, _ = fmt.Fprintf(w, "  Path: %s\n", f.Path.Summary)
		}
		if f.ProbeResult != nil {
			_, _ = fmt.Fprintf(w, "  Probe #%d (%s): %s\n", f.ProbeResult.ProbeID, f.ProbeResult.ProbeName, f.ProbeResult.Evidence)
		}
		for _, kv := range []struct{ k, v string }{{"Blast Radius", f.BlastRadius}, {"Fix", f.Remediation}} {
			if kv.v != "" {
				_, _ = fmt.Fprintf(w, "  %s: %s\n", kv.k, kv.v)
			}
		}
		if f.SnippetFirewall != "" {
			_, _ = fmt.Fprintf(w, "       %s\n", f.SnippetFirewall)
		}
		for line := range strings.SplitSeq(f.SnippetCompose, "\n") {
			if line != "" {
				_, _ = fmt.Fprintf(w, "       %s\n", line)
			}
		}
		_, _ = fmt.Fprintln(w)
	}
	if rep.SourceMode == "fixtures" && len(rep.Probes) > 0 {
		_, _ = fmt.Fprintf(w, "L7 Probes: skipped: offline (%d compose router targets parsed)\n", len(rep.Probes))
	}
}

// ComputeDiff compares baseline and target reports by deterministic Finding.ID.
func ComputeDiff(base, target *model.Report) model.DiffReport {
	baseIDs, targetIDs := make(map[string]struct{}, len(base.Findings)), make(map[string]struct{}, len(target.Findings))
	for i := range base.Findings {
		baseIDs[base.Findings[i].ID] = struct{}{}
	}
	for i := range target.Findings {
		targetIDs[target.Findings[i].ID] = struct{}{}
	}
	diff := model.DiffReport{SchemaVersion: model.DiffSchemaVersion, BaselineTime: base.GeneratedAt, TargetTime: target.GeneratedAt, Added: []model.Finding{}, Resolved: []model.Finding{}, Unchanged: []model.Finding{}}
	for i := range target.Findings {
		if _, ok := baseIDs[target.Findings[i].ID]; ok {
			diff.Unchanged = append(diff.Unchanged, target.Findings[i])
		} else {
			diff.Added = append(diff.Added, target.Findings[i])
		}
	}
	for i := range base.Findings {
		if _, ok := targetIDs[base.Findings[i].ID]; !ok {
			diff.Resolved = append(diff.Resolved, base.Findings[i])
		}
	}
	sortFindings(diff.Added)
	sortFindings(diff.Resolved)
	sortFindings(diff.Unchanged)
	return diff
}

func sortFindings(fs []model.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := fs[i].Severity.Rank(), fs[j].Severity.Rank()
		return ri > rj || (ri == rj && fs[i].ID < fs[j].ID)
	})
}

func sevCountsSummary(fs []model.Finding) string {
	var c [5]int
	for i := range fs {
		if r := fs[i].Severity.Rank(); r >= 0 && r < 5 {
			c[r]++
		}
	}
	return fmt.Sprintf("CRITICAL:%d HIGH:%d MEDIUM:%d LOW:%d INFO:%d", c[4], c[3], c[2], c[1], c[0])
}

// WriteDiff renders diff as JSON or human-readable new/resolved/unchanged summary with per-severity counts.
func WriteDiff(w io.Writer, diff *model.DiffReport, jsonOut bool) error {
	if jsonOut {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(diff)
	}
	_, _ = fmt.Fprintf(w, "hoptruth diff | baseline=%s -> target=%s\nNew (%d):       %s\nResolved (%d):  %s\nUnchanged (%d): %s\n\n",
		diff.BaselineTime, diff.TargetTime, len(diff.Added), sevCountsSummary(diff.Added),
		len(diff.Resolved), sevCountsSummary(diff.Resolved), len(diff.Unchanged), sevCountsSummary(diff.Unchanged))
	for _, b := range []struct {
		tag string
		fs  []model.Finding
	}{{"NEW", diff.Added}, {"RESOLVED", diff.Resolved}, {"UNCHANGED", diff.Unchanged}} {
		for i := range b.fs {
			_, _ = fmt.Fprintf(w, "[%-9s] [%-8s] %s %s %s\n", b.tag, b.fs[i].Severity, b.fs[i].ID, b.fs[i].RuleID, b.fs[i].Title)
		}
	}
	return nil
}

// LoadReport safely reads a JSON report file, rejecting symlinks and non-regular files.
func LoadReport(path string) (model.Report, error) {
	root, base, clean, err := openSafeRoot(path, true)
	if err != nil {
		return model.Report{}, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(base)
	if err != nil {
		return model.Report{}, fmt.Errorf("open %q: %w", clean, err)
	}
	defer func() { _ = f.Close() }()
	var rep model.Report
	err = json.NewDecoder(io.LimitReader(f, maxReportReadBytes)).Decode(&rep)
	return rep, err
}

// WriteFileNoSymlink writes data to path while rejecting symlink targets and directory escapes.
func WriteFileNoSymlink(path string, data []byte) error {
	root, base, _, err := openSafeRoot(path, false)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	return cmp.Or(wErr, f.Close())
}

func openSafeRoot(path string, mustExist bool) (root *os.Root, base, clean string, err error) {
	clean = filepath.Clean(path)
	if clean == "." || clean == "" || strings.HasSuffix(path, string(os.PathSeparator)) {
		return nil, "", "", fmt.Errorf("invalid path %q", path)
	}
	if info, lErr := os.Lstat(clean); lErr == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, "", "", fmt.Errorf("path %q must not be a symlink", clean)
	}
	root, err = os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, "", "", err
	}
	base = filepath.Base(clean)
	info, lErr := root.Lstat(base)
	if (mustExist && lErr != nil) || (lErr == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular())) {
		_ = root.Close()
		return nil, "", "", cmp.Or(lErr, fmt.Errorf("path %q must be a regular non-symlink file", clean))
	}
	return root, base, clean, nil
}
