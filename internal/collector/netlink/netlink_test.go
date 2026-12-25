package netlink

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

func TestCollectFromFixturesVulnerableAndLiveLab(t *testing.T) {
	vulnDir := filepath.Join("..", "..", "..", "testdata", "host-snapshot", "vulnerable")
	snap, err := CollectFromFixtures(vulnDir)
	if err != nil {
		t.Fatalf("CollectFromFixtures(vulnerable): %v", err)
	}
	var hasEBPF, hasEth0HostIP, hasWhoami, hasV6 bool
	for _, iface := range snap.Ifaces {
		if iface.Name == "veth-ht-ebpf" && slices.Contains(iface.Hooks, model.HookOpaqueEBPF) {
			hasEBPF = true
		}
		if iface.Name == "eth0" && slices.Contains(iface.Addrs, netip.MustParsePrefix("192.0.2.10/24")) {
			hasEth0HostIP = true
		}
	}
	for i := range snap.Sockets {
		s := &snap.Sockets[i]
		if s.LocalAddr == netip.MustParseAddr("172.28.0.10") && s.LocalPort == 8080 && s.PID == 4812 && s.Comm == "whoami" {
			hasWhoami = true
		}
		if s.Proto == "tcp6" && s.LocalAddr == netip.MustParseAddr("::1") && s.LocalPort == 8080 {
			hasV6 = true
		}
	}
	if !hasEBPF || !hasEth0HostIP || !hasWhoami || !hasV6 {
		t.Fatalf("vulnerable fixture checks failed: ebpf=%v eth0=%v whoami=%v v6=%v", hasEBPF, hasEth0HostIP, hasWhoami, hasV6)
	}

	liveDir := filepath.Join("..", "..", "..", "testdata", "host-snapshot", "live-lab")
	lsnap, err := CollectFromFixtures(liveDir)
	if err != nil {
		t.Fatalf("CollectFromFixtures(live-lab): %v", err)
	}
	var hasLabEBPF, hasLabListener bool
	for _, iface := range lsnap.Ifaces {
		if iface.Name == "ht-veth1" && slices.Contains(iface.Hooks, model.HookOpaqueEBPF) {
			hasLabEBPF = true
		}
	}
	for i := range lsnap.Sockets {
		s := &lsnap.Sockets[i]
		if s.LocalAddr == netip.MustParseAddr("10.200.2.2") && s.LocalPort == 8080 && s.Comm == "python3" {
			hasLabListener = true
		}
	}
	if !hasLabEBPF || !hasLabListener {
		t.Fatalf("live-lab fixture checks failed: ebpf=%v listener=%v", hasLabEBPF, hasLabListener)
	}
}

func TestParseProcNetCapsAndIPv6Endianness(t *testing.T) {
	oversized := strings.NewReader(strings.Repeat("0: 00000000:1F90 00000000:0000 0A 0:0 0:0 0 0 0 1\n", (maxProcFileBytes/50)+10))
	if _, err := ParseProcNet(oversized, "tcp", ""); !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("expected ErrInputTooLarge, got %v", err)
	}
	longLine := "sl\n0: " + strings.Repeat("A", maxProcScanLine+10) + "\n"
	if _, err := ParseProcNet(strings.NewReader(longLine), "tcp", ""); err == nil {
		t.Fatal("expected scanner token too long error")
	}

	sample := "  sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n" +
		"   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 99\n"
	binds, err := ParseProcNet(strings.NewReader(sample), "tcp6", "net:[123]")
	if err != nil || len(binds) != 1 {
		t.Fatalf("ParseProcNet tcp6 failed: %v, len=%d", err, len(binds))
	}
	if binds[0].LocalAddr != netip.MustParseAddr("::1") || binds[0].LocalPort != 8080 || binds[0].NetNS != "net:[123]" {
		t.Fatalf("unexpected tcp6 bind: %+v", binds[0])
	}
}

func TestCollectFromFixturesRejectsSymlinkAndTraversal(t *testing.T) {
	realDir := t.TempDir()
	symDir := filepath.Join(t.TempDir(), "link-dir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := CollectFromFixtures(symDir); err == nil {
		t.Fatal("expected symlink fixture dir rejection")
	}

	secret := filepath.Join(t.TempDir(), "secret.json")
	if err := os.WriteFile(secret, []byte("[]"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	if err := os.Symlink(secret, filepath.Join(realDir, "ip-rule.json")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	if _, err := CollectFromFixtures(realDir); err == nil {
		t.Fatal("expected symlink fixture file rejection")
	}
	if _, err := readBoundedFixture(realDir, "../secret.json", false); err == nil {
		t.Fatal("expected traversal filename rejection")
	}
}

func TestCollectLiveSocketsMultiNetns(t *testing.T) {
	proc := t.TempDir()
	for _, parts := range [][]string{
		{"self", "ns"}, {"self", "net"},
		{"100", "ns"}, {"100", "net"}, {"100", "fd"},
		{"200", "ns"}, {"200", "net"}, {"200", "fd"},
	} {
		if err := os.MkdirAll(filepath.Join(append([]string{proc}, parts...)...), 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	if err := os.Symlink("net:[1000]", filepath.Join(proc, "self", "ns", "net")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("net:[1000]", filepath.Join(proc, "100", "ns", "net")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("net:[2000]", filepath.Join(proc, "200", "ns", "net")); err != nil {
		t.Fatal(err)
	}

	hostTCP := "  sl local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n" +
		"   0: 0100007F:0050 00000000:0000 0A 0:0 0:0 0 0 0 5001\n"
	ctrTCP := "  sl local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n" +
		"   0: 0202C80A:1F90 00000000:0000 0A 0:0 0:0 0 0 0 6002\n"
	if err := os.WriteFile(filepath.Join(proc, "self", "net", "tcp"), []byte(hostTCP), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "200", "net", "tcp"), []byte(ctrTCP), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[5001]", filepath.Join(proc, "100", "fd", "3")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[6002]", filepath.Join(proc, "200", "fd", "4")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "100", "comm"), []byte("nginx\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "200", "comm"), []byte("python3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "200", "cmdline"), []byte("python3\x00-m\x00http.server\x00"), 0o600); err != nil {
		t.Fatal(err)
	}

	binds, err := collectLiveSockets(proc)
	if err != nil {
		t.Fatalf("collectLiveSockets: %v", err)
	}
	if len(binds) != 2 {
		t.Fatalf("expected 2 sockets across 2 netns, got %d: %+v", len(binds), binds)
	}
	var gotHost, gotCtr bool
	for i := range binds {
		b := &binds[i]
		if b.LocalPort == 80 && b.PID == 100 && b.Comm == "nginx" && b.NetNS == "" {
			gotHost = true
		}
		if b.LocalPort == 8080 && b.PID == 200 && b.Comm == "python3" && b.NetNS == "net:[2000]" && b.Cmdline == "python3 -m http.server" {
			gotCtr = true
		}
	}
	if !gotHost || !gotCtr {
		t.Fatalf("unexpected multi-netns socket mapping: host=%v ctr=%v binds=%+v", gotHost, gotCtr, binds)
	}

	// Verify oversized /proc/<pid>/net/tcp propagates ErrInputTooLarge.
	huge := strings.Repeat("0: 00000000:1F90 00000000:0000 0A 0:0 0:0 0 0 0 1\n", (maxProcFileBytes/50)+10)
	if err := os.WriteFile(filepath.Join(proc, "self", "net", "tcp"), []byte(huge), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := collectLiveSockets(proc); !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("expected ErrInputTooLarge from oversized proc net table, got %v", err)
	}
}

func TestConntrackStreamEnforcesLineAndEntryCaps(t *testing.T) {
	// Parse vulnerable fixture conntrack.txt and conntrack -L syntax.
	vulnDir := filepath.Join("..", "..", "..", "testdata", "host-snapshot", "vulnerable")
	snap, err := CollectFromFixtures(vulnDir)
	if err != nil {
		t.Fatalf("CollectFromFixtures(vulnerable): %v", err)
	}
	if len(snap.Conntrack) != 2 || !snap.Conntrack[0].Assured || snap.Conntrack[0].OrigDPort != 8080 || snap.Conntrack[0].ReplySrc != netip.MustParseAddr("172.28.0.10") {
		t.Fatalf("unexpected vulnerable conntrack: %+v", snap.Conntrack)
	}
	ctL := "tcp 6 120 ESTABLISHED src=10.200.1.1 dst=10.200.1.2 sport=40000 dport=8080 src=10.200.2.2 dst=10.200.1.1 sport=8080 dport=40000 [ASSURED]\n"
	parsed, err := ParseConntrackText(strings.NewReader(ctL))
	if err != nil || len(parsed) != 1 || parsed[0].State != "ESTABLISHED" || parsed[0].ReplySrc != netip.MustParseAddr("10.200.2.2") {
		t.Fatalf("conntrack -L parse failed: %v %+v", err, parsed)
	}

	// Enforce 64 KiB line limit.
	longLine := "ipv4 2 tcp 6 10 ESTABLISHED src=1.1.1.1 " + strings.Repeat("x", maxProcScanLine+10) + "\n"
	if _, err := ParseConntrackText(strings.NewReader(longLine)); err == nil {
		t.Fatal("expected error for oversized conntrack line")
	}
	// Enforce entry-count cap.
	many := strings.Repeat(ctL, maxConntrackEntries+5)
	if _, err := ParseConntrackText(strings.NewReader(many)); !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("expected ErrInputTooLarge for >100k conntrack entries, got %v", err)
	}
}
