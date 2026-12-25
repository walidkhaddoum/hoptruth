package fixtures_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var requiredFiles = []string{
	"metadata.json",
	"nft.json",
	"iptables-save.txt",
	"ip6tables-save.txt",
	"ip-rule.json",
	"routes.json",
	"addrs.json",
	"links.json",
	"proc-net-tcp",
	"proc-net-tcp6",
	"proc-net-udp",
	"proc-net-udp6",
	"pid-map.json",
	"sysctl-rp_filter.json",
	"conntrack.txt",
	"docker-info.json",
	"docker-networks.json",
	"docker-containers.json",
}

func snapshotRoot(t *testing.T) string {
	t.Helper()
	return filepath.Clean(filepath.Join("..", "..", "testdata", "host-snapshot"))
}

func readFixtureFile(t *testing.T, path string) []byte {
	t.Helper()
	clean := filepath.Clean(path)
	data, err := fs.ReadFile(os.DirFS(filepath.Dir(clean)), filepath.Base(clean))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func TestHostSnapshotContract(t *testing.T) {
	root := snapshotRoot(t)

	composeBytes := readFixtureFile(t, filepath.Join(root, "docker-compose.yml"))
	if !strings.Contains(string(composeBytes), "traefik:v3") {
		t.Fatalf("docker-compose.yml missing traefik:v3 service")
	}

	for _, scenario := range []string{"vulnerable", "hardened", "live-lab"} {
		t.Run(scenario, func(t *testing.T) {
			dir := filepath.Join(root, scenario)
			for _, name := range requiredFiles {
				path := filepath.Join(dir, name)
				data := readFixtureFile(t, path)
				if strings.HasSuffix(name, ".json") && !json.Valid(data) {
					t.Fatalf("%s is not valid JSON", path)
				}
			}

			validateMetadata(t, dir, scenario)
			validateNFT(t, dir)
			validateIPTables(t, dir, scenario)
			validateLinks(t, dir, scenario)
			validateDocker(t, dir, scenario)
		})
	}
}

func validateMetadata(t *testing.T, dir, expectedScenario string) {
	t.Helper()
	var meta struct {
		SchemaVersion string `json:"schema_version"`
		Scenario      string `json:"scenario"`
		Captured      bool   `json:"captured"`
		Synthetic     bool   `json:"synthetic"`
	}
	raw := readFixtureFile(t, filepath.Join(dir, "metadata.json"))
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatalf("unmarshal metadata.json: %v", err)
	}
	if meta.SchemaVersion == "" || meta.Scenario != expectedScenario {
		t.Fatalf("unexpected metadata: %+v", meta)
	}
	if expectedScenario == "live-lab" && (!meta.Captured || meta.Synthetic) {
		t.Fatalf("live-lab metadata must have captured=true and synthetic=false: %+v", meta)
	}
}

func validateNFT(t *testing.T, dir string) {
	t.Helper()
	var nft struct {
		NFTables []json.RawMessage `json:"nftables"`
	}
	raw := readFixtureFile(t, filepath.Join(dir, "nft.json"))
	if err := json.Unmarshal(raw, &nft); err != nil {
		t.Fatalf("unmarshal nft.json: %v", err)
	}
	if len(nft.NFTables) == 0 {
		t.Fatalf("nft.json must contain at least metainfo")
	}
}

func validateIPTables(t *testing.T, dir, scenario string) {
	t.Helper()
	txt := string(readFixtureFile(t, filepath.Join(dir, "iptables-save.txt")))
	for _, want := range []string{"*nat", "*filter", "ufw-user-input", "DOCKER-USER", "DOCKER-ISOLATION-STAGE-1", "COMMIT"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("iptables-save.txt missing %q", want)
		}
	}
	if scenario == "hardened" && !strings.Contains(txt, "-A DOCKER-USER -i eth0 -p tcp -m tcp --dport 8080 -j DROP") {
		t.Fatalf("hardened iptables-save.txt missing DOCKER-USER drop remediation")
	}
}

func validateLinks(t *testing.T, dir, scenario string) {
	t.Helper()
	var links []struct {
		IfName    string `json:"ifname"`
		Qdisc     string `json:"qdisc"`
		TCFilters []struct {
			Kind string `json:"kind"`
		} `json:"tc_filters"`
	}
	raw := readFixtureFile(t, filepath.Join(dir, "links.json"))
	if err := json.Unmarshal(raw, &links); err != nil {
		t.Fatalf("unmarshal links.json: %v", err)
	}
	foundTC := false
	for _, l := range links {
		if scenario == "live-lab" {
			if l.IfName == "ht-veth1" && len(l.TCFilters) > 0 {
				foundTC = true
			}
		} else if l.IfName == "veth-ht-ebpf" && len(l.TCFilters) > 0 && l.TCFilters[0].Kind == "bpf" {
			foundTC = true
		}
	}
	if !foundTC {
		t.Fatalf("links.json missing expected interface with tc_filters for scenario %s", scenario)
	}
}

func validateDocker(t *testing.T, dir, scenario string) {
	t.Helper()
	var nets []struct {
		Name    string            `json:"Name"`
		Options map[string]string `json:"Options"`
	}
	if err := json.Unmarshal(readFixtureFile(t, filepath.Join(dir, "docker-networks.json")), &nets); err != nil {
		t.Fatalf("unmarshal docker-networks.json: %v", err)
	}
	iccDisabled := 0
	for _, n := range nets {
		if n.Options["com.docker.network.bridge.enable_icc"] == "false" {
			iccDisabled++
		}
	}
	if iccDisabled < 2 {
		t.Fatalf("expected at least 2 networks with enable_icc=false, got %d", iccDisabled)
	}

	var ctrs []struct {
		Name   string `json:"Name"`
		Mounts []struct {
			Destination string `json:"Destination"`
			RW          bool   `json:"RW"`
		} `json:"Mounts"`
		HostConfig struct {
			PortBindings map[string][]struct {
				HostIP   string `json:"HostIp"`
				HostPort string `json:"HostPort"`
			} `json:"PortBindings"`
		} `json:"HostConfig"`
	}
	if err := json.Unmarshal(readFixtureFile(t, filepath.Join(dir, "docker-containers.json")), &ctrs); err != nil {
		t.Fatalf("unmarshal docker-containers.json: %v", err)
	}
	targetName := "/ht-dockersock"
	if scenario == "live-lab" {
		targetName = "/ht-sock-exposed"
	}
	foundTarget := false
	for _, c := range ctrs {
		if c.Name != targetName {
			continue
		}
		foundTarget = true
		if scenario == "vulnerable" || scenario == "live-lab" {
			if len(c.Mounts) == 0 || !c.Mounts[0].RW || c.Mounts[0].Destination != "/var/run/docker.sock" {
				t.Fatalf("%s %s must mount docker.sock RW", scenario, targetName)
			}
			if len(c.HostConfig.PortBindings["80/tcp"]) == 0 || c.HostConfig.PortBindings["80/tcp"][0].HostIP != "0.0.0.0" {
				t.Fatalf("%s %s must bind 0.0.0.0:9000", scenario, targetName)
			}
		} else {
			for _, m := range c.Mounts {
				if m.Destination == "/var/run/docker.sock" {
					t.Fatalf("hardened %s must not mount docker.sock", targetName)
				}
			}
		}
	}
	if !foundTarget {
		t.Fatalf("missing container %s in docker-containers.json", targetName)
	}
}
