package netfilter

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

func TestCollectFromFixturesVulnerableAndHardened(t *testing.T) {
	vulnDir := filepath.Join("..", "..", "..", "testdata", "host-snapshot", "vulnerable")
	rs, err := CollectFromFixtures(vulnDir)
	if err != nil {
		t.Fatalf("CollectFromFixtures(vulnerable): %v", err)
	}
	if len(rs.Chains) < 10 || len(rs.Rules) < 30 {
		t.Fatalf("expected full fixture ruleset, got %d chains, %d rules", len(rs.Chains), len(rs.Rules))
	}
	var foundDNAT, foundUFWDrop bool
	for _, r := range rs.Rules {
		if r.Chain == "DOCKER" && r.Action == model.ActionDNAT && r.DNATAddr == netip.MustParseAddr("172.28.0.10") && r.DNATPort == 8080 {
			foundDNAT = true
		}
		if r.Chain == "ufw-user-input" && r.Action == model.ActionDrop && len(r.DstPorts) == 1 && r.DstPorts[0].Start == 8080 {
			foundUFWDrop = true
		}
	}
	if !foundDNAT || !foundUFWDrop {
		t.Fatalf("missing expected rules in vulnerable fixture: foundDNAT=%v foundUFWDrop=%v", foundDNAT, foundUFWDrop)
	}

	hardDir := filepath.Join("..", "..", "..", "testdata", "host-snapshot", "hardened")
	hrs, err := CollectFromFixtures(hardDir)
	if err != nil {
		t.Fatalf("CollectFromFixtures(hardened): %v", err)
	}
	var foundDockerUserDrop bool
	for _, r := range hrs.Rules {
		if r.Chain == "DOCKER-USER" && r.Action == model.ActionDrop && r.InIface == "eth0" && len(r.DstPorts) > 0 && r.DstPorts[0].Start == 8080 {
			foundDockerUserDrop = true
		}
	}
	if !foundDockerUserDrop {
		t.Fatal("hardened fixture missing DOCKER-USER drop rule on eth0:8080")
	}
}

func TestParseNFTJSONAndDeduplication(t *testing.T) {
	nftJSON := `{
  "nftables": [
    {"metainfo": {"version": "1.1.0", "json_schema_version": 1}},
    {"chain": {"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 10, "expr": [
      {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
      {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"range": [8000, 8080]}}},
      {"accept": null}
    ]}},
    {"chain": {"family": "ip", "table": "nat", "name": "PREROUTING", "type": "nat", "hook": "prerouting", "prio": -100, "policy": "accept"}},
    {"rule": {"family": "ip", "table": "nat", "chain": "PREROUTING", "handle": 11, "expr": [
      {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 8080}},
      {"dnat": {"addr": "172.28.0.10", "port": 8080}}
    ]}},
    {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 12, "expr": [
      {"xt": {"type": "match", "name": "tcp"}},
      {"drop": null}
    ]}}
  ]
}`
	nftRS, err := ParseNFTJSON(strings.NewReader(nftJSON))
	if err != nil {
		t.Fatalf("ParseNFTJSON: %v", err)
	}
	ipt4, err := ParseIPTablesSave(strings.NewReader("*filter\n:INPUT DROP [0:0]\n-A INPUT -i lo -j ACCEPT\nCOMMIT\n"), "iptables", model.FamilyIP)
	if err != nil {
		t.Fatalf("ParseIPTablesSave: %v", err)
	}
	merged := MergeRulesets(ipt4, model.Ruleset{}, nftRS)
	var hasInetInput, hasNATDnat, hasXTInput bool
	for _, r := range merged.Rules {
		if r.Family == model.FamilyInet && r.Chain == "input" && len(r.DstPorts) == 1 && r.DstPorts[0] == (model.PortRange{Start: 8000, End: 8080}) {
			hasInetInput = true
		}
		if r.Family == model.FamilyIP && r.Chain == "PREROUTING" && r.Action == model.ActionDNAT && r.DNATPort == 8080 {
			hasNATDnat = true
		}
		if r.Backend == "nft" && r.Chain == "INPUT" && strings.HasPrefix(r.Raw, "xt:") {
			hasXTInput = true
		}
	}
	if !hasInetInput || !hasNATDnat || hasXTInput {
		t.Fatalf("unexpected merge outcome: inet=%v dnat=%v xt=%v", hasInetInput, hasNATDnat, hasXTInput)
	}
}

func TestExecUsesFixedArgvAndTimeout(t *testing.T) {
	tmpDir := t.TempDir()
	for _, name := range []string{"nft", "iptables-save", "ip6tables-save"} {
		p := filepath.Join(tmpDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o600); err != nil {
			t.Fatalf("write fake bin: %v", err)
		}
	}
	if isTrustedFileMode(0o777) || isTrustedFileMode(os.ModeDir|0o755) || isTrustedFileMode(os.ModeSetuid|0o755) || !isTrustedFileMode(0o755) {
		t.Fatal("unexpected file mode trust check")
	}
	// Symlink escaping trusted dir must be rejected.
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	escapeLink := filepath.Join(tmpDir, "escape")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := resolveTrustedBinary("escape", []string{tmpDir}); err == nil {
		t.Fatal("expected symlink escaping trusted dir to be rejected")
	}

	seen := make(map[string][]string)
	runner := func(_ context.Context, bin string, argv []string) ([]byte, error) {
		seen[filepath.Base(bin)] = slices.Clone(argv)
		if filepath.Base(bin) == "nft" {
			return []byte(`{"nftables":[{"metainfo":{"version":"1.0","json_schema_version":1}}]}`), nil
		}
		return []byte("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"), nil
	}
	if _, err := collectLive(context.Background(), runner, []string{tmpDir}); err != nil {
		t.Fatalf("collectLive: %v", err)
	}
	if !slices.Equal(seen["nft"], []string{"-j", "list", "ruleset"}) {
		t.Fatalf("unexpected nft argv: %v", seen["nft"])
	}
	if len(seen["iptables-save"]) != 0 || len(seen["ip6tables-save"]) != 0 {
		t.Fatalf("expected empty argv for iptables-save/ip6tables-save, got %v", seen)
	}

	// Verify exec.CommandContext actually honors a tight deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := runFixedCommand(ctx, "/bin/sh", []string{"-c", "exec sleep 2"})
	if err == nil {
		t.Fatal("expected context timeout error")
	}
}

func TestLimitReaderRejectsOversizedNFTJSON(t *testing.T) {
	oversized := bytes.NewReader(make([]byte, MaxRulesetBytes+64))
	if _, err := ParseNFTJSON(oversized); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("ParseNFTJSON expected ErrOutputTooLarge, got %v", err)
	}
	hugeLine := strings.Repeat("-A INPUT -s 10.0.0.1/32 -j ACCEPT\n", (MaxRulesetBytes/34)+10)
	if _, err := ParseIPTablesSave(strings.NewReader(hugeLine), "iptables", model.FamilyIP); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("ParseIPTablesSave expected ErrOutputTooLarge, got %v", err)
	}
}

func TestFromFixturesRejectsSymlinkAndTraversal(t *testing.T) {
	if _, err := CollectFromFixtures("/nonexistent/../etc"); err == nil {
		t.Fatal("expected error for non-existent traversal path")
	}

	realDir := t.TempDir()
	symDir := filepath.Join(t.TempDir(), "link-dir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := CollectFromFixtures(symDir); err == nil {
		t.Fatal("expected symlink fixture directory to be rejected")
	}

	// Symlink file inside valid directory must be rejected.
	secret := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secret, []byte("*filter\nCOMMIT\n"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	for _, f := range []string{"iptables-save.txt", "ip6tables-save.txt", "nft.json"} {
		if err := os.WriteFile(filepath.Join(realDir, f), []byte{}, 0o600); err != nil {
			t.Fatalf("write %s: %v", f, err)
		}
	}
	if err := os.Remove(filepath.Join(realDir, "iptables-save.txt")); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := os.Symlink(secret, filepath.Join(realDir, "iptables-save.txt")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	if _, err := CollectFromFixtures(realDir); err == nil {
		t.Fatal("expected symlink fixture file to be rejected")
	}
	if _, err := readBoundedFixtureFile(realDir, "../secret.txt"); err == nil {
		t.Fatal("expected path traversal in fixture filename to be rejected")
	}
}

func TestParseDocker28ForwardChainsAndMatchSet(t *testing.T) {
	docker28 := `*filter
:FORWARD DROP [0:0]
:DOCKER - [0:0]
:DOCKER-BRIDGE - [0:0]
:DOCKER-CT - [0:0]
:DOCKER-FORWARD - [0:0]
:DOCKER-ISOLATION-STAGE-1 - [0:0]
:DOCKER-ISOLATION-STAGE-2 - [0:0]
:DOCKER-USER - [0:0]
-A FORWARD -j DOCKER-USER
-A FORWARD -j DOCKER-FORWARD
-A DOCKER-FORWARD -j DOCKER-CT
-A DOCKER-FORWARD -j DOCKER-ISOLATION-STAGE-1
-A DOCKER-FORWARD -j DOCKER-BRIDGE
-A DOCKER-FORWARD -i br-abc123 ! -o br-abc123 -j ACCEPT
-A DOCKER-CT -m set --match-set docker-ext-bridges-v4 dst -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A DOCKER-BRIDGE -o br-abc123 -j DOCKER
COMMIT
`
	rs, err := ParseIPTablesSave(strings.NewReader(docker28), "iptables", model.FamilyIP)
	if err != nil {
		t.Fatalf("ParseIPTablesSave docker28: %v", err)
	}
	var hasDockerForward, hasMatchSet bool
	for i := range rs.Rules {
		r := &rs.Rules[i]
		if r.Chain == "FORWARD" && r.Action == model.ActionJump && r.JumpTarget == "DOCKER-FORWARD" {
			hasDockerForward = true
		}
		if r.Chain == "DOCKER-CT" && r.MatchSet == "docker-ext-bridges-v4" && r.MatchSetDir == "dst" {
			hasMatchSet = true
		}
	}
	if !hasDockerForward || !hasMatchSet {
		t.Fatalf("missing Docker 28 rules: forward=%v matchset=%v", hasDockerForward, hasMatchSet)
	}
}

func TestParseConntrackOriginalPort(t *testing.T) {
	want := model.PortRange{Start: 9000, End: 9000}
	ipt, err := ParseIPTablesSave(strings.NewReader("*filter\n:DOCKER-USER - [0:0]\n-A DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 9000 --ctdir ORIGINAL -j DROP\nCOMMIT\n"), "iptables", model.FamilyIP)
	if err != nil {
		t.Fatal(err)
	}
	nft, err := ParseNFTJSON(strings.NewReader(`{"nftables":[{"rule":{"family":"ip","table":"filter","chain":"DOCKER-USER","handle":1,"expr":[{"match":{"op":"==","left":{"ct":{"key":"proto-dst","dir":"original"}},"right":9000}},{"drop":null}]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, rs := range map[string]model.Ruleset{"iptables": ipt, "nft": nft} {
		if len(rs.Rules) != 1 || len(rs.Rules[0].OrigDstPorts) != 1 || rs.Rules[0].OrigDstPorts[0] != want || len(rs.Rules[0].DstPorts) != 0 {
			t.Errorf("%s: original port not parsed: %+v", name, rs.Rules)
		}
	}
}
