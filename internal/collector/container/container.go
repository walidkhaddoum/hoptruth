// Package container collects network, mount, capability, and port metadata from Docker/Podman sockets or fixtures.
package container

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

// MaxBodyBytes caps Docker/Podman HTTP responses and fixture files at 8 MiB.
const MaxBodyBytes = 8 << 20

// ErrBodyTooLarge is returned when a container API or fixture payload exceeds MaxBodyBytes.
var ErrBodyTooLarge = errors.New("container response exceeds maximum allowed size")

// Snapshot holds collected container networks and containers.
type Snapshot struct {
	Networks   []model.Network
	Containers []model.ContainerInfo
}

// Collect queries the local Docker or Podman Unix socket in read-only mode.
func Collect(ctx context.Context) (Snapshot, error) {
	sockPath, err := resolveSocketPath(os.Getenv("DOCKER_HOST"), os.Getuid())
	if err != nil || sockPath == "" {
		return Snapshot{}, err
	}
	return collectFromSocket(ctx, sockPath)
}

func resolveSocketPath(dockerHost string, uid int) (string, error) {
	if p, ok := strings.CutPrefix(dockerHost, "unix://"); ok {
		return p, validateUnixSocket(p, uid)
	}
	if dockerHost != "" {
		return "", fmt.Errorf("unsupported DOCKER_HOST scheme %q (only unix:// is permitted)", dockerHost)
	}
	for _, p := range []string{"/var/run/docker.sock", "/run/podman/podman.sock", filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "podman", "podman.sock")} {
		if filepath.IsAbs(p) && validateUnixSocket(p, uid) == nil {
			return p, nil
		}
	}
	return "", nil
}

func validateUnixSocket(path string, expectedUID int) error {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(filepath.Base(clean))
	if err != nil {
		return err
	}
	if info.Mode()&(os.ModeSymlink|os.ModeSocket) != os.ModeSocket {
		return fmt.Errorf("socket %q must be a non-symlink Unix socket", clean)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || (st.Uid != 0 && int(st.Uid) != expectedUID) {
		return fmt.Errorf("socket %q has untrusted ownership", clean)
	}
	return nil
}

func collectFromSocket(ctx context.Context, sockPath string) (Snapshot, error) {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(c, "unix", sockPath)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var payloads [3][]byte
	for i, ep := range []string{"/info", "/networks", "/containers/json?all=1"} {
		var err error
		if payloads[i], err = getBounded(ctx, client, ep); err != nil {
			return Snapshot{}, err
		}
	}
	var summaries []struct{ ID string }
	if err := json.Unmarshal(payloads[2], &summaries); err != nil {
		return Snapshot{}, err
	}
	var rawCtrs []json.RawMessage
	for _, s := range summaries {
		if s.ID != "" && !strings.ContainsAny(s.ID, "/\\.") {
			if b, err := getBounded(ctx, client, "/containers/"+s.ID+"/json"); err == nil {
				rawCtrs = append(rawCtrs, b)
			} else if errors.Is(err, ErrBodyTooLarge) {
				return Snapshot{}, err
			}
		}
	}
	joined, _ := json.Marshal(rawCtrs)
	return decodeSnapshot(payloads[1], joined)
}

func getBounded(ctx context.Context, client *http.Client, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+path, http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req) // #nosec G704 -- transport dials validated local Unix domain socket only.
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("container API %s returned HTTP %d", path, resp.StatusCode)
	}
	return readBounded(resp.Body)
}

// CollectFromFixtures loads docker-networks.json and docker-containers.json safely without root.
func CollectFromFixtures(dir string) (Snapshot, error) {
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return Snapshot{}, err
	}
	defer func() { _ = root.Close() }()
	var files [2][]byte
	for i, name := range []string{"docker-networks.json", "docker-containers.json"} {
		f, err := root.Open(name)
		if err != nil {
			return Snapshot{}, err
		}
		if st, stErr := f.Stat(); stErr != nil || !st.Mode().IsRegular() {
			err = fmt.Errorf("fixture file %q must be a regular non-symlink file", name)
		} else {
			files[i], err = readBounded(f)
		}
		_ = f.Close()
		if err != nil {
			return Snapshot{}, err
		}
	}
	return decodeSnapshot(files[0], files[1])
}

func decodeSnapshot(nb, cb []byte) (Snapshot, error) {
	nets, err := parseNetworksJSON(nb)
	if err != nil {
		return Snapshot{}, fmt.Errorf("networks json: %w", err)
	}
	ctrs, err := parseContainersJSON(cb)
	if err != nil {
		return Snapshot{}, fmt.Errorf("containers json: %w", err)
	}
	return Snapshot{Networks: nets, Containers: ctrs}, nil
}

func readBounded(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxBodyBytes+1))
	if err == nil && int64(len(b)) > MaxBodyBytes {
		return nil, ErrBodyTooLarge
	}
	return b, err
}

func parseNetworksJSON(b []byte) ([]model.Network, error) {
	var raw []struct {
		ID, Name, Driver string
		Internal         bool
		IPAM             struct {
			Config []struct{ Subnet, Gateway string }
		}
		Options map[string]string
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := make([]model.Network, 0, len(raw))
	for i := range raw {
		n := &raw[i]
		br := n.Options["com.docker.network.bridge.name"]
		if br == "" && n.Driver == "bridge" && n.Name == "bridge" {
			br = "docker0"
		} else if br == "" && n.Driver == "bridge" && len(n.ID) >= 12 {
			br = "br-" + n.ID[:12]
		}
		netw := model.Network{ID: n.ID, Name: n.Name, Driver: n.Driver, BridgeName: br, EnableICC: n.Options["com.docker.network.bridge.enable_icc"] != "false", Internal: n.Internal}
		for _, c := range n.IPAM.Config {
			if p, err := netip.ParsePrefix(c.Subnet); err == nil {
				netw.Subnets = append(netw.Subnets, p.Masked())
			}
			if g, err := netip.ParseAddr(c.Gateway); err == nil {
				netw.Gateways = append(netw.Gateways, g)
			}
		}
		out = append(out, netw)
	}
	return out, nil
}

func parseContainersJSON(b []byte) ([]model.ContainerInfo, error) {
	type portBind map[string][]struct{ HostIP, HostPort string }
	var raw []struct {
		ID, Name, Image string
		State           struct {
			Running bool
			Pid     int
		}
		Config struct {
			Image  string
			Labels map[string]string
		}
		HostConfig struct {
			NetworkMode  string
			Privileged   bool
			CapAdd       []string
			PortBindings portBind
		}
		Mounts          []model.MountInfo
		NetworkSettings struct {
			Ports    portBind
			Networks map[string]struct {
				NetworkID, IPAddress, Gateway string
				IPPrefixLen                   uint8
			}
		}
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := make([]model.ContainerInfo, 0, len(raw))
	for i := range raw {
		c := &raw[i]
		ci := model.ContainerInfo{
			ID: c.ID, Name: strings.TrimPrefix(c.Name, "/"), Image: cmp.Or(c.Config.Image, c.Image), Running: c.State.Running, PID: c.State.Pid,
			NetworkMode: c.HostConfig.NetworkMode, HostNetwork: c.HostConfig.NetworkMode == "host",
			Privileged: c.HostConfig.Privileged, CapAdd: c.HostConfig.CapAdd, Mounts: c.Mounts, Labels: c.Config.Labels,
		}
		for _, m := range c.Mounts {
			if strings.HasSuffix(m.Destination, "docker.sock") || strings.HasSuffix(m.Destination, "podman.sock") || strings.HasSuffix(m.Source, "docker.sock") {
				ci.DockerSockRW, ci.DockerSockRO = ci.DockerSockRW || m.RW, ci.DockerSockRO || !m.RW
			}
		}
		portsMap := c.NetworkSettings.Ports
		if len(portsMap) == 0 {
			portsMap = c.HostConfig.PortBindings
		}
		for key, bindings := range portsMap {
			pStr, proto, _ := strings.Cut(key, "/")
			cPort, _ := strconv.ParseUint(pStr, 10, 16)
			for _, pb := range bindings {
				hIP, _ := netip.ParseAddr(cmp.Or(pb.HostIP, "0.0.0.0"))
				hPort, _ := strconv.ParseUint(pb.HostPort, 10, 16)
				ci.Ports = append(ci.Ports, model.PortBinding{HostIP: hIP, HostPort: uint16(hPort), ContainerPort: uint16(cPort), Proto: proto})
			}
		}
		for netName, ep := range c.NetworkSettings.Networks {
			ip, _ := netip.ParseAddr(ep.IPAddress)
			gw, _ := netip.ParseAddr(ep.Gateway)
			ci.Endpoints = append(ci.Endpoints, model.ContainerNetEndpoint{NetworkID: ep.NetworkID, NetworkName: netName, IP: ip, PrefixLen: ep.IPPrefixLen, Gateway: gw})
		}
		out = append(out, ci)
	}
	return out, nil
}
