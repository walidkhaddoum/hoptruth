package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

func sampleReport() model.Report {
	findings := []model.Finding{
		{
			ID:          model.ComputeFindingID("docker_sock_exposure", "HT002", "0.0.0.0/0", "ht-dockersock:9000", "tcp", 9000, 0),
			RuleID:      "HT002",
			Category:    "docker_sock_exposure",
			Severity:    model.SeverityCritical,
			Title:       "WAN (0.0.0.0/0) -> ht-dockersock (192.0.2.10:9000) -> /var/run/docker.sock (RW) -> Host Root",
			Target:      "ht-dockersock:9000",
			Proto:       "tcp",
			DstPort:     9000,
			SrcScope:    "0.0.0.0/0",
			BlastRadius: "/var/run/docker.sock mounted RW -> host root escalation",
			Path: &model.AttackPath{
				BlastScore:      100,
				Summary:         "0.0.0.0/0 -> eth0 -> PREROUTING (DNAT -> 172.28.0.11:80) -> FORWARD -> ht-dockersock",
				ReachesHostRoot: true,
				Hops: []model.Hop{
					{Kind: "iface", Label: "eth0", Iface: "eth0"},
					{Kind: "socket", Label: "172.28.0.11:80 (PID 4820, whoami)"},
					{Kind: "container", Label: "ht-dockersock", Container: "ht-dockersock"},
					{Kind: "capability", Label: "/var/run/docker.sock (RW)"},
				},
			},
		},
		{
			ID:       model.ComputeFindingID("l7_auth_desync", "HT103", "127.0.0.1/32", "ht-desync-backend", "tcp", 18082, 3),
			RuleID:   "HT103",
			Category: "l7_auth_desync",
			Severity: model.SeverityMedium,
			Title:    "ht-desync-backend: Probe #3 (Forwarded Identity Header Spoofing) bypasses ht-desync",
			Target:   "ht-desync-backend",
			Proto:    "tcp",
			DstPort:  18082,
			SrcScope: "127.0.0.1/32",
			ProbeResult: &model.ProbeResult{
				ProbeID:      3,
				ProbeName:    "Forwarded Identity Header Spoofing",
				ServiceName:  "ht-desync-backend",
				RouterName:   "ht-desync",
				ProxyStatus:  401,
				DirectStatus: 200,
				Evidence:     "proxy returned 401 while direct backend returned 200",
			},
		},
		{
			ID:       model.ComputeFindingID("opaque_ebpf", "HT005", "", "veth-ht-ebpf", "", 0, 0),
			RuleID:   "HT005",
			Category: "opaque_ebpf",
			Severity: model.SeverityInfo,
			Title:    "veth-ht-ebpf has active tc/XDP attachment (OPAQUE_EBPF_HOOK)",
			Target:   "veth-ht-ebpf",
		},
	}
	EnrichRemediations(findings)
	return model.Report{
		SchemaVersion: model.ReportSchemaVersion,
		ToolVersion:   "0.1.0",
		GeneratedAt:   "2026-12-17T00:00:00Z",
		SourceMode:    "fixtures",
		Stats: model.ReportStats{
			SolveDurationMS: 12, Bridges: 3, Sockets: 9, Containers: 6, RulesEvaluated: 48,
			CriticalCount: 1, MediumCount: 1, InfoCount: 1,
		},
		Findings: findings,
		Probes:   []model.ProbeResult{{ProbeID: 0, ProbeName: "all differential probes", ServiceName: "ht-whoami-protected", RouterName: "ht-admin", Error: "skipped: offline"}},
	}
}

func TestEnrichRemediationsAndCLIFormat(t *testing.T) {
	rep := sampleReport()
	var buf bytes.Buffer
	WriteCLI(&buf, &rep)
	out := buf.String()
	for _, want := range []string{
		"hoptruth v0.1.0 | Netfilter + Netlink + Docker trie solved in 12ms (3 bridges, 9 sockets)",
		"[CRITICAL] WAN (0.0.0.0/0) -> ht-dockersock",
		"127.0.0.1:9000:80",
		"docker.sock",
		"iptables -I DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 9000 --ctdir ORIGINAL -j DROP",
		"Blast Radius: /var/run/docker.sock mounted RW -> host root escalation",
		"Probe #3 (Forwarded Identity Header Spoofing):",
		"X-WEBAUTH-USER",
		"[INFO    ]",
		"skipped: offline",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("CLI output missing %q:\n%s", want, out)
		}
	}
}

func TestHTMLEscapesUntrustedContainerAndHeaderPayloads(t *testing.T) {
	payload := `evil"><script>alert(1)</script><img src="https://evil.example/x" onerror=alert(1)>`
	rep := model.Report{
		SchemaVersion: model.ReportSchemaVersion,
		ToolVersion:   "0.1.0",
		GeneratedAt:   "2026-12-17T00:00:00Z",
		SourceMode:    "live",
		Findings: []model.Finding{{
			ID:              "ht-xss",
			RuleID:          "HT103",
			Category:        "l7_auth_desync",
			Severity:        model.SeverityCritical,
			Title:           payload,
			Target:          payload,
			SrcScope:        payload,
			BlastRadius:     payload,
			Remediation:     payload,
			SnippetFirewall: payload,
			SnippetCompose:  payload,
			Path:            &model.AttackPath{Summary: payload},
			ProbeResult:     &model.ProbeResult{ProbeID: 3, ProbeName: payload, ServiceName: payload, RouterName: payload, Evidence: payload},
		}},
		Probes: []model.ProbeResult{{ProbeID: 3, ProbeName: payload, ServiceName: payload, RouterName: payload, Error: payload}},
	}
	b, err := RenderHTML(&rep)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	html := string(b)
	for _, forbidden := range []string{"<script>", "<img src=", `"><script`, `src="https://evil.example`} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("unescaped payload %q leaked into HTML", forbidden)
		}
	}
	for _, escaped := range []string{"&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;img src=&#34;https://evil.example/x&#34;"} {
		if !strings.Contains(html, escaped) {
			t.Fatalf("expected escaped payload %q in HTML", escaped)
		}
	}
	lower := strings.ToLower(html)
	if strings.Contains(lower, "<script") || strings.Contains(lower, "<link") || strings.Contains(lower, `src="http`) || strings.Contains(lower, `href="http`) {
		t.Fatalf("HTML report must be 100%% self-contained with zero external URLs or script tags")
	}
}

func TestWriteReportRejectsSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("DO_NOT_OVERWRITE"), 0o600); err != nil {
		t.Fatal(err)
	}
	symHTML := filepath.Join(dir, "report.html")
	symSARIF := filepath.Join(dir, "out.sarif")
	symDangling := filepath.Join(dir, "dangling.sarif")
	if err := os.Symlink(victim, symHTML); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, symSARIF); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "nonexistent"), symDangling); err != nil {
		t.Fatal(err)
	}

	rep := sampleReport()
	if err := WriteHTML(symHTML, &rep); err == nil {
		t.Fatalf("WriteHTML unexpectedly accepted symlink target")
	}
	if err := WriteSARIF(symSARIF, &rep, ""); err == nil {
		t.Fatalf("WriteSARIF unexpectedly accepted symlink target")
	}
	if err := WriteSARIF(symDangling, &rep, ""); err == nil {
		t.Fatalf("WriteSARIF unexpectedly accepted dangling symlink target")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile("victim.txt")
	if err != nil || string(data) != "DO_NOT_OVERWRITE" {
		t.Fatalf("symlink victim was modified: %q (%v)", string(data), err)
	}
}

func TestSARIFDeterministicAndLevels(t *testing.T) {
	rep := sampleReport()
	// Duplicate rule ID to verify rule deduplication (only 1 rule per RuleID).
	rep.Findings = append(rep.Findings, model.Finding{
		ID:       model.ComputeFindingID("docker_sock_exposure", "HT002", "10.0.0.0/8", "ht-other:9001", "tcp", 9001, 0),
		RuleID:   "HT002",
		Category: "docker_sock_exposure",
		Severity: model.SeverityHigh,
		Title:    "LAN -> ht-other",
		Target:   "ht-other:9001",
	})
	b1, err := EncodeSARIF(&rep, "testdata/host-snapshot/docker-compose.yml")
	if err != nil {
		t.Fatalf("EncodeSARIF: %v", err)
	}
	b2, err := EncodeSARIF(&rep, "testdata/host-snapshot/docker-compose.yml")
	if err != nil {
		t.Fatalf("EncodeSARIF #2: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("SARIF output is not deterministic")
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b1, &doc); err != nil {
		t.Fatalf("unmarshal sarif: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("unexpected sarif header: %+v", doc)
	}
	if len(doc.Runs[0].Tool.Driver.Rules) != 3 {
		t.Fatalf("expected 3 deduplicated rules, got %d", len(doc.Runs[0].Tool.Driver.Rules))
	}
	if len(doc.Runs[0].Results) != 4 || doc.Runs[0].Results[0].Level != "error" || doc.Runs[0].Results[2].Level != "warning" || doc.Runs[0].Results[3].Level != "note" {
		t.Fatalf("unexpected sarif result levels: %+v", doc.Runs[0].Results)
	}
}

func TestComputeDiffAndWriteDiff(t *testing.T) {
	base := sampleReport()
	target := sampleReport()
	target.Findings = target.Findings[1:] // resolved CRITICAL HT002
	target.Findings = append(target.Findings, model.Finding{
		ID: "ht-newlow", RuleID: "HT004", Category: "lateral_icc", Severity: model.SeverityLow, Title: "New low finding", Target: "ht-edge",
	})
	diff := ComputeDiff(&base, &target)
	if len(diff.Resolved) != 1 || diff.Resolved[0].Severity != model.SeverityCritical || len(diff.Added) != 1 || len(diff.Unchanged) != 2 {
		t.Fatalf("unexpected diff: added=%d resolved=%d unchanged=%d", len(diff.Added), len(diff.Resolved), len(diff.Unchanged))
	}
	var out bytes.Buffer
	if err := WriteDiff(&out, &diff, false); err != nil {
		t.Fatal(err)
	}
	txt := out.String()
	for _, want := range []string{"New (1):", "Resolved (1):", "Unchanged (2):", "CRITICAL:1", "[RESOLVED ]", "[NEW      ]", "[UNCHANGED]"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("diff output missing %q:\n%s", want, txt)
		}
	}
}

func TestFirewallSnippetMatchesPacketPath(t *testing.T) {
	const wan = "wan0"
	hop := func(kind, label, iface string) model.Hop { return model.Hop{Kind: kind, Label: label, Iface: iface} }
	exposure := func(hops ...model.Hop) model.Finding {
		return model.Finding{Category: "port_exposure", Proto: "tcp", DstPort: 5432, Path: &model.AttackPath{Hops: append([]model.Hop{hop("iface", wan, wan)}, hops...)}}
	}
	fs := []model.Finding{
		// Host process: INPUT, and never DOCKER-USER.
		exposure(hop("netfilter", "INPUT (INPUT:accept)", ""), hop("socket", "192.0.2.10:5432 (PID 7, postgres)", "")),
		// DNAT to something that is not a known container: DOCKER-USER may not exist.
		exposure(hop("dnat", "PREROUTING (DNAT -> 10.0.0.2:80)", ""), hop("netfilter", "FORWARD (FORWARD:accept)", "br0")),
		{Category: "lateral_icc", SrcScope: "bridge:a", Path: &model.AttackPath{Hops: []model.Hop{hop("bridge", "a", "br-a"), hop("netfilter", "FORWARD", "br-b")}}},
		{Category: "l7_auth_desync", DstPort: 8080, Target: "app", ProbeResult: &model.ProbeResult{ProbeID: 2}},
		exposure(hop("netfilter", "INPUT (INPUT:accept)", ""), hop("socket", "192.0.2.10:22", "")),
	}
	fs[4].Path.Hops[0] = hop("iface", "x;reboot", "x;reboot")
	EnrichRemediations(fs)
	for i, want := range []string{
		"iptables -I INPUT -i wan0 -p tcp --dport 5432 -j DROP",
		"iptables -I FORWARD -i wan0 -p tcp -m conntrack --ctorigdstport 5432 --ctdir ORIGINAL -j DROP",
		"iptables -I DOCKER-USER -i br-a -o br-b -j DROP",
		"",
		"iptables -I INPUT -i 'x;reboot' -p tcp --dport 22 -j DROP",
	} {
		if fs[i].SnippetFirewall != want {
			t.Errorf("finding %d: got %q, want %q", i, fs[i].SnippetFirewall, want)
		}
	}
	if fs[0].SnippetCompose != "" || fs[1].SnippetCompose != "" {
		t.Error("non-container findings must not suggest docker-compose changes")
	}
}
