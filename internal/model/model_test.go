package model

import (
	"encoding/json"
	"net/netip"
	"testing"
)

func TestSeverityRankAndParse(t *testing.T) {
	if SeverityCritical.Rank() <= SeverityHigh.Rank() || SeverityHigh.Rank() <= SeverityMedium.Rank() {
		t.Fatal("unexpected severity rank ordering")
	}
	if Severity("UNKNOWN").Rank() != -1 {
		t.Fatal("expected unknown severity rank -1")
	}
	for _, tc := range []struct {
		in   string
		want Severity
	}{
		{"critical", SeverityCritical},
		{"HIGH", SeverityHigh},
		{" medium ", SeverityMedium},
		{"low", SeverityLow},
		{"info", SeverityInfo},
	} {
		got, err := ParseSeverity(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseSeverity(%q) = (%q, %v), want %q", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseSeverity("bogus"); err == nil {
		t.Fatal("expected error for invalid severity")
	}
}

func TestComputeFindingIDDeterministic(t *testing.T) {
	a := ComputeFindingID("dnat_ufw_bypass", "HT001", "0.0.0.0/0", "whoami:8080", "tcp", 8080, 0)
	b := ComputeFindingID("dnat_ufw_bypass", "HT001", "0.0.0.0/0", "whoami:8080", "tcp", 8080, 0)
	c := ComputeFindingID("dnat_ufw_bypass", "HT001", "0.0.0.0/0", "whoami:8081", "tcp", 8081, 0)
	if a != b || len(a) != 19 {
		t.Fatalf("unexpected id %q vs %q", a, b)
	}
	if a == c {
		t.Fatal("distinct targets produced identical IDs")
	}
}

func TestHostSnapshotJSONRoundTrip(t *testing.T) {
	snap := HostSnapshot{
		Ruleset: Ruleset{
			Chains: []ChainInfo{{Backend: "iptables", Family: FamilyIP, Table: "nat", Name: "PREROUTING", Hook: HookPrerouting, Priority: -100, Policy: ActionAccept}},
			Rules: []PolicyRule{{
				Backend: "iptables", Family: FamilyIP, Table: "nat", Chain: "PREROUTING",
				Hook: HookPrerouting, Priority: -100, Order: 0, Proto: "tcp",
				DstPorts: []PortRange{{Start: 8080, End: 8080}},
				Action:   ActionDNAT, DNATAddr: netip.MustParseAddr("172.28.0.10"), DNATPort: 8080,
			}},
		},
		Ifaces: []Iface{{Index: 1, Name: "eth0", Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")}, RPFilter: 1}},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got HostSnapshot
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got.Ruleset.Rules) != 1 || got.Ruleset.Rules[0].DNATAddr != snap.Ruleset.Rules[0].DNATAddr {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}
