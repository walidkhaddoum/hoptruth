// Package compose parses docker-compose.yml files and extracts Traefik v2/v3 routing topology.
package compose

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

const maxComposeBytes, maxYAMLDepth, maxYAMLAliases, maxExpandedNodes, maxServices, maxLabelsPerSvc, maxLabelLen, maxRegexpLen = 2 << 20, 32, 128, 100000, 512, 256, 4096, 512

// Sentinel errors returned when Compose input violates safety or size bounds.
var (
	ErrComposeTooLarge = errors.New("compose file exceeds 2 MiB limit")
	ErrUnsafeYAML      = errors.New("compose YAML exceeds safety limits")
	ErrTooManyServices = errors.New("compose file exceeds 512 services limit")
	ErrTooManyLabels   = errors.New("compose service exceeds 256 labels limit")
	ErrLabelTooLong    = errors.New("compose label exceeds 4096 byte limit")
	ErrRuleTooLong     = errors.New("traefik rule or regexp exceeds limit")
	reRuleMatcher      = regexp.MustCompile(`(!?)\b(Host|PathPrefix|Path|HostRegexp|PathRegexp)\s*\(((?:` + "`[^`]*`" + `|"[^"]*"|'[^']*'|[^)])*)\)`)
)

// ParseFile safely reads and parses a docker-compose.yml file, rejecting symlinks and oversized inputs.
func ParseFile(path string) ([]model.ComposeService, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	base := filepath.Base(clean)
	if info, lErr := root.Lstat(base); lErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, cmp.Or(lErr, fmt.Errorf("compose file %q must be a regular non-symlink file", clean))
	}
	f, err := root.Open(base)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxComposeBytes+1))
	if err != nil {
		return nil, err
	}
	return ParseBytes(data)
}

// ParseBytes validates YAML bounds and parses Compose services and Traefik labels from bytes.
func ParseBytes(data []byte) ([]model.ComposeService, error) {
	if len(data) > maxComposeBytes {
		return nil, ErrComposeTooLarge
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc, extra yaml.Node
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: multi-document stream", ErrUnsafeYAML)
	}
	if _, err := checkYAML(&doc, 0, new(int), map[string]int64{}, map[string]bool{}); err != nil {
		return nil, err
	}
	var raw struct {
		Services map[string]struct {
			Image            string
			Ports            []string
			Networks, Labels yaml.Node
		} `yaml:"services"`
	}
	if err := doc.Decode(&raw); err != nil || len(raw.Services) > maxServices {
		return nil, cmp.Or(err, ErrTooManyServices)
	}
	out := make([]model.ComposeService, 0, len(raw.Services))
	for _, name := range slices.Sorted(maps.Keys(raw.Services)) {
		rs, labels := raw.Services[name], map[string]string{}
		for i := 0; i < len(rs.Labels.Content); i++ {
			k, v := "", ""
			if rs.Labels.Kind == yaml.MappingNode && i+1 < len(rs.Labels.Content) {
				k, v, i = rs.Labels.Content[i].Value, rs.Labels.Content[i+1].Value, i+1
			} else if rs.Labels.Kind == yaml.SequenceNode {
				k, v, _ = strings.Cut(rs.Labels.Content[i].Value, "=")
			}
			if len(labels) >= maxLabelsPerSvc {
				return nil, ErrTooManyLabels
			}
			if len(k) > maxLabelLen || len(v) > maxLabelLen {
				return nil, ErrLabelTooLong
			}
			if k != "" {
				labels[k] = v
			}
		}
		var nets []string
		_ = rs.Networks.Decode(&nets)
		var ports []model.PortBinding
		for _, ps := range rs.Ports {
			base, proto, _ := strings.Cut(strings.TrimSpace(ps), "/")
			p := strings.Split(base, ":")
			cp, err := strconv.ParseUint(strings.Split(p[len(p)-1], "-")[0], 10, 16)
			if len(p) > 3 || err != nil || cp == 0 {
				continue
			}
			hip, hp := "", uint64(0)
			if len(p) >= 2 {
				hp, _ = strconv.ParseUint(strings.Split(p[len(p)-2], "-")[0], 10, 16)
			}
			if len(p) == 3 {
				hip = p[0]
			}
			addr, _ := netip.ParseAddr(cmp.Or(hip, "0.0.0.0"))
			ports = append(ports, model.PortBinding{HostIP: addr, HostPort: uint16(hp), ContainerPort: uint16(cp), Proto: cmp.Or(proto, "tcp")})
		}
		routers, lbPort, err := extractTraefik(labels)
		if err != nil {
			return nil, err
		}
		if lbPort == 0 && len(ports) > 0 {
			lbPort = ports[0].ContainerPort
		}
		out = append(out, model.ComposeService{Name: name, Image: rs.Image, Ports: ports, Networks: nets, Routers: routers, BackendPort: lbPort})
	}
	return out, nil
}

func checkYAML(n *yaml.Node, d int, aliases *int, anc map[string]int64, vis map[string]bool) (int64, error) {
	if d > maxYAMLDepth || (n.Anchor != "" && vis[n.Anchor]) || (n.Kind == yaml.AliasNode && *aliases >= maxYAMLAliases) {
		return 0, ErrUnsafeYAML
	}
	if n.Kind == yaml.AliasNode {
		*aliases++
		return max(1, anc[n.Value]), nil
	}
	if n.Anchor != "" {
		vis[n.Anchor] = true
		defer delete(vis, n.Anchor)
	}
	w := int64(1)
	for _, ch := range n.Content {
		cw, err := checkYAML(ch, d+1, aliases, anc, vis)
		if err != nil || w+cw > maxExpandedNodes {
			return 0, cmp.Or(err, ErrUnsafeYAML)
		}
		w += cw
	}
	if n.Anchor != "" {
		anc[n.Anchor] = w
	}
	return w, nil
}

func extractTraefik(labels map[string]string) ([]model.TraefikRouter, uint16, error) {
	if strings.EqualFold(strings.TrimSpace(labels["traefik.enable"]), "false") {
		return nil, 0, nil
	}
	svcPorts, routers, firstPort := map[string]uint16{}, map[string]*model.TraefikRouter{}, uint16(0)
	isSep := func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		v := labels[k]
		if svc, suf, ok := strings.Cut(strings.TrimPrefix(k, "traefik.http.services."), "."); ok && strings.HasPrefix(k, "traefik.http.services.") && suf == "loadbalancer.server.port" {
			if p, err := strconv.ParseUint(strings.TrimSpace(v), 10, 16); err == nil && p > 0 {
				svcPorts[svc], firstPort = uint16(p), cmp.Or(firstPort, uint16(p))
			}
			continue
		}
		name, field, ok := strings.Cut(strings.TrimPrefix(k, "traefik.http.routers."), ".")
		if !ok || !strings.HasPrefix(k, "traefik.http.routers.") || name == "" {
			continue
		}
		if routers[name] == nil {
			routers[name] = &model.TraefikRouter{Name: name}
		}
		switch r := routers[name]; field {
		case "rule":
			r.Rule = v
			for _, m := range reRuleMatcher.FindAllStringSubmatch(v, -1) {
				for _, rawArg := range strings.Split(m[3], ",") {
					arg := strings.Trim(strings.TrimSpace(rawArg), "\"'`")
					switch m[1] + m[2] {
					case "Host":
						r.Hosts = append(r.Hosts, arg)
					case "PathPrefix", "Path":
						r.PathPrefixes = append(r.PathPrefixes, arg)
					case "HostRegexp", "PathRegexp":
						if len(arg) > maxRegexpLen {
							return nil, 0, ErrRuleTooLong
						}
					}
				}
			}
		case "service":
			r.Service = strings.TrimSpace(v)
		case "middlewares":
			r.Middlewares = strings.FieldsFunc(v, isSep)
		case "entrypoints":
			r.EntryPoints = strings.FieldsFunc(v, isSep)
		}
	}
	out := make([]model.TraefikRouter, 0, len(routers))
	for _, name := range slices.Sorted(maps.Keys(routers)) {
		if r := routers[name]; r.Rule != "" {
			r.BackendPort = cmp.Or(svcPorts[cmp.Or(r.Service, r.Name)], firstPort)
			out = append(out, *r)
		}
	}
	return out, firstPort, nil
}

// JoinContainers links parsed Compose services to live or fixture container endpoints and the Traefik proxy address.
func JoinContainers(services []model.ComposeService, containers []model.ContainerInfo) []model.ComposeService {
	byName, proxyAddr, proxyPort, proxyPub := map[string]*model.ContainerInfo{}, netip.Addr{}, uint16(0), false
	for i := range containers {
		c := &containers[i]
		name := strings.TrimPrefix(c.Name, "/")
		byName[name], byName[cmp.Or(c.Labels["com.docker.compose.service"], name)] = c, c
		repo, _, _ := strings.Cut(strings.ToLower(c.Image), ":")
		if (repo == "traefik" || strings.HasSuffix(repo, "/traefik") || (strings.Contains(strings.ToLower(name), "traefik") && !strings.Contains(repo, "whoami"))) && (proxyPort == 0 || (!proxyPub && len(c.Ports) > 0)) {
			proxyAddr, proxyPort = pickEndpoint(c, 80)
			proxyPub = len(c.Ports) > 0
		}
	}
	out := slices.Clone(services)
	for i := range out {
		if c := byName[out[i].Name]; c != nil {
			out[i].BackendAddr, out[i].BackendPort = pickEndpoint(c, out[i].BackendPort)
		}
		if len(out[i].Routers) > 0 && proxyPort > 0 {
			out[i].ProxyAddr, out[i].ProxyPort = proxyAddr, proxyPort
		}
	}
	return out
}

func pickEndpoint(c *model.ContainerInfo, pref uint16) (addr netip.Addr, port uint16) {
	for _, pb := range c.Ports {
		if (pb.Proto == "" || pb.Proto == "tcp") && pb.HostPort > 0 && (pref == 0 || pb.ContainerPort == pref || len(c.Ports) == 1) {
			if pb.HostIP.IsValid() && !pb.HostIP.IsUnspecified() {
				return pb.HostIP, pb.HostPort
			}
			return netip.MustParseAddr("127.0.0.1"), pb.HostPort
		}
	}
	for _, ep := range c.Endpoints {
		if ep.IP.IsValid() {
			return ep.IP, cmp.Or(pref, uint16(80))
		}
	}
	return netip.Addr{}, pref
}
