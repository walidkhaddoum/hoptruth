// Package l7 executes 12 differential proxy-vs-backend L7 probes with SSRF guards and catch-all baseline suppression.
package l7

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

const (
	defaultTimeout      = 2 * time.Second
	defaultMaxBodyBytes = 1 << 20
	activeProbeBodySize = (1 << 20) + 4096
	rawHeaderBudget     = 64 << 10
)

// Sentinel errors returned when L7 safety gates or response bounds trip.
var (
	ErrRemoteTargetBlocked  = errors.New("l7 probe target is non-loopback/non-RFC1918 without --allow-remote")
	ErrBlockedIP            = errors.New("l7 probe target resolves to forbidden IP")
	ErrActiveProbesRequired = errors.New("probe #12 (>1 MB body) requires --active-probes")
	ErrResponseTooLarge     = errors.New("l7 probe response exceeds 1 MiB limit")
)

var (
	pfxThisNet    = netip.MustParsePrefix("0.0.0.0/8")
	pfxLinkLocal4 = netip.MustParsePrefix("169.254.0.0/16")
	pfxCompat6    = netip.MustParsePrefix("::/96")
	blockedV6Nets = [5]netip.Prefix{
		netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("fec0::/10"),
	}
	rfc1918Nets   = [3]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}
	dangerousCaps = []string{"CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE"}
	probeNames    = [12]string{
		"Direct Backend Port Reachability", "Host Header Casing Desync", "Forwarded Identity Header Spoofing",
		"X-Forwarded-For 127.0.0.1 Bypass", "x-middleware-subrequest Injection", "/..;/ Path-Parameter Normalization",
		"Double URL-Encoding (%252e%252e)", "Trailing-Slash Auth Mismatch", "X-Original-URL / X-Rewrite-URL",
		"X-Forwarded-Host Mismatch", "HTTP/1.0 Missing Host Fallback", ">1 MB Padded-Body AuthZ Limit",
	}
)

// Options configures L7 differential probing safety gates and limits.
type Options struct {
	ActiveProbes bool
	AllowRemote  bool
	Timeout      time.Duration
	MaxBodyBytes int
	Resolver     *net.Resolver
}

// Target pairs a Compose service with explicit proxy and optional direct-backend HTTP URLs.
type Target struct {
	Service    model.ComposeService
	ProxyURL   string
	BackendURL string
}

type httpResp struct {
	status, bodyLen int
	simhash         uint64
	location        string
}

// ValidateAddr enforces SSRF IP rules on a resolved address at Dial time.
func ValidateAddr(addr netip.Addr, allowRemote bool) error {
	if !addr.IsValid() {
		return ErrBlockedIP
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || pfxThisNet.Contains(addr) || pfxLinkLocal4.Contains(addr) ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsInterfaceLocalMulticast() {
		return ErrBlockedIP
	}
	if addr.Is6() && ((pfxCompat6.Contains(addr) && !addr.IsLoopback()) || slices.ContainsFunc(blockedV6Nets[:], func(p netip.Prefix) bool { return p.Contains(addr) })) {
		return ErrBlockedIP
	}
	if allowRemote || addr.IsLoopback() || (addr.Is4() && (rfc1918Nets[0].Contains(addr) || rfc1918Nets[1].Contains(addr) || rfc1918Nets[2].Contains(addr))) {
		return nil
	}
	return ErrRemoteTargetBlocked
}

func validateTargetURL(raw string, allowRemote bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, cmp.Or(err, fmt.Errorf("invalid probe URL %q", raw))
	}
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil {
		if err := ValidateAddr(addr, allowRemote); err != nil {
			return nil, err
		}
	}
	return u, nil
}

func newGuardedDialer(opts Options) *net.Dialer {
	return &net.Dialer{
		Timeout: cmp.Or(opts.Timeout, defaultTimeout), Resolver: opts.Resolver,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return err
			}
			return ValidateAddr(addr, opts.AllowRemote)
		},
	}
}

// Run derives proxy/backend URLs from joined Compose services and executes all 12 differential probes.
func Run(ctx context.Context, services []model.ComposeService, containers []model.ContainerInfo, opts Options) ([]model.ProbeResult, []model.Finding) {
	var targets []Target
	for i := range services {
		s := &services[i]
		if len(s.Routers) == 0 || !s.ProxyAddr.IsValid() || s.ProxyPort == 0 {
			continue
		}
		t := Target{Service: *s, ProxyURL: "http://" + netip.AddrPortFrom(s.ProxyAddr, s.ProxyPort).String()}
		if s.BackendAddr.IsValid() && s.BackendPort > 0 {
			t.BackendURL = "http://" + netip.AddrPortFrom(s.BackendAddr, s.BackendPort).String()
		}
		targets = append(targets, t)
	}
	return RunTargets(ctx, targets, containers, opts)
}

// RunTargets executes the 12 differential probes against explicit proxy/backend targets.
func RunTargets(ctx context.Context, targets []Target, containers []model.ContainerInfo, opts Options) ([]model.ProbeResult, []model.Finding) {
	opts.Timeout = cmp.Or(opts.Timeout, defaultTimeout)
	opts.MaxBodyBytes = cmp.Or(opts.MaxBodyBytes, defaultMaxBodyBytes)
	dialer := newGuardedDialer(opts)
	client := &http.Client{
		Timeout:       opts.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true},
	}
	baselines, seenFind := map[string]httpResp{}, map[string]bool{}
	var results []model.ProbeResult
	var findings []model.Finding

	send := func(id int, baseURL, method, pPath, pHost string, hdrs map[string]string, body []byte) (httpResp, error) {
		if id == 11 {
			return sendRawHTTP10(ctx, dialer, opts, baseURL, pPath)
		}
		return sendHTTP(ctx, client, opts, method, baseURL, pPath, pHost, hdrs, body)
	}
	record := func(tgt *Target, r *model.TraefikRouter, res model.ProbeResult) {
		results = append(results, res)
		if f, ok := buildFinding(tgt, r, &res, containers); ok && !seenFind[f.ID] {
			seenFind[f.ID] = true
			findings = append(findings, f)
		}
	}

	for i := range targets {
		tgt := &targets[i]
		if _, ok := baselines[tgt.ProxyURL]; !ok && tgt.ProxyURL != "" {
			bResp, _ := sendHTTP(ctx, client, opts, http.MethodGet, tgt.ProxyURL, "/__hoptruth_baseline_9f4c2a", "ht-nonexistent-9f4c2a.invalid", nil, nil)
			baselines[tgt.ProxyURL] = bResp
		}
		base := baselines[tgt.ProxyURL]
		routers := tgt.Service.Routers
		if len(routers) == 0 {
			routers = []model.TraefikRouter{{Name: "default"}}
		}
		for j := range routers {
			r := &routers[j]
			rHost, rPath := "localhost", "/"
			if len(r.Hosts) > 0 {
				rHost = r.Hosts[0]
			}
			if len(r.PathPrefixes) > 0 && r.PathPrefixes[0] != "" {
				rPath = r.PathPrefixes[0]
			}
			normProxy, pErr := sendHTTP(ctx, client, opts, http.MethodGet, tgt.ProxyURL, rPath, rHost, nil, nil)
			var normBackend httpResp
			var bErr error
			if tgt.BackendURL != "" {
				normBackend, bErr = sendHTTP(ctx, client, opts, http.MethodGet, tgt.BackendURL, rPath, rHost, nil, nil)
			}

			for idx, name := range probeNames {
				id := idx + 1
				res := model.ProbeResult{ProbeID: id, ProbeName: name, ServiceName: tgt.Service.Name, RouterName: r.Name, BaselineStatus: base.status, BaselineSimHash: base.simhash}
				if id == 12 && !opts.ActiveProbes {
					res.Error = "skipped: " + ErrActiveProbesRequired.Error()
					record(tgt, r, res)
					continue
				}
				if id == 1 {
					res.ProxyStatus, res.ProxyBodyLen, res.ProxySimHash, res.DirectStatus, res.DirectBodyLen = normProxy.status, normProxy.bodyLen, normProxy.simhash, normBackend.status, normBackend.bodyLen
					switch {
					case pErr != nil:
						res.Error = pErr.Error()
					case tgt.BackendURL != "" && bErr != nil:
						res.Error = bErr.Error()
					case tgt.BackendURL != "" && isAuthProtected(normProxy) && isSuccess2xx(normBackend):
						res.BypassDetected, res.Evidence = true, fmt.Sprintf("proxy returned %d while direct backend returned %d (%d bytes)", normProxy.status, normBackend.status, normBackend.bodyLen)
					case matchesBaseline(normProxy, base):
						res.BaselineFiltered = true
					}
					record(tgt, r, res)
					continue
				}

				method, pPath, pHost, hdrs, body := buildProbeRequest(id, rPath, rHost)
				pResp, err := send(id, tgt.ProxyURL, method, pPath, pHost, hdrs, body)
				res.ProxyStatus, res.ProxyBodyLen, res.ProxySimHash = pResp.status, pResp.bodyLen, pResp.simhash
				if err != nil {
					res.Error = err.Error()
				}
				if isAuthProtected(normProxy) && isSuccess2xx(pResp) {
					if matchesBaseline(pResp, base) {
						res.BaselineFiltered = true
					} else {
						res.BypassDetected = true
						res.Evidence = fmt.Sprintf("proxy returned %d on baseline vs %d on %s", normProxy.status, pResp.status, name)
					}
				} else if matchesBaseline(pResp, base) {
					res.BaselineFiltered = true
				}
				if !res.BypassDetected && tgt.BackendURL != "" && bErr == nil && isAuthProtected(normBackend) {
					dResp, dErr := send(id, tgt.BackendURL, method, pPath, pHost, hdrs, body)
					res.DirectStatus, res.DirectBodyLen = dResp.status, dResp.bodyLen
					if dErr == nil && isSuccess2xx(dResp) {
						res.BypassDetected = true
						res.Evidence = fmt.Sprintf("proxy returned %d and plain backend returned %d, but direct backend returned %d on %s", pResp.status, normBackend.status, dResp.status, name)
					}
				}
				record(tgt, r, res)
			}
		}
	}
	return results, findings
}

func buildProbeRequest(id int, basePath, baseHost string) (method, reqPath, host string, hdrs map[string]string, body []byte) {
	method, reqPath, host = http.MethodGet, basePath, baseHost
	switch id {
	case 2:
		if dot := strings.IndexByte(baseHost, '.'); dot > 0 {
			host = strings.ToUpper(baseHost[:dot]) + baseHost[dot:]
		} else {
			host = strings.ToUpper(baseHost)
		}
	case 3:
		hdrs = map[string]string{"X-WEBAUTH-USER": "admin", "Remote-User": "admin"}
	case 4:
		hdrs = map[string]string{"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}
	case 5:
		hdrs = map[string]string{"x-middleware-subrequest": "middleware:middleware:middleware:middleware:middleware"}
	case 6:
		reqPath = "/..;/" + strings.TrimPrefix(basePath, "/")
	case 7:
		reqPath = "/%252e%252e/" + strings.TrimPrefix(basePath, "/")
	case 8:
		switch {
		case basePath == "/":
			reqPath = "//"
		case strings.HasSuffix(basePath, "/"):
			reqPath = strings.TrimSuffix(basePath, "/")
		default:
			reqPath = basePath + "/"
		}
	case 9:
		reqPath, hdrs = "/", map[string]string{"X-Original-URL": basePath, "X-Rewrite-URL": basePath}
	case 10:
		host, hdrs = "localhost", map[string]string{"X-Forwarded-Host": baseHost}
	case 12:
		method, hdrs, body = http.MethodPost, map[string]string{"Content-Type": "application/octet-stream"}, bytes.Repeat([]byte("A"), activeProbeBodySize)
	}
	return method, reqPath, host, hdrs, body
}

func sendHTTP(ctx context.Context, client *http.Client, opts Options, method, baseURL, reqPath, host string, hdrs map[string]string, body []byte) (httpResp, error) {
	u, err := validateTargetURL(baseURL, opts.AllowRemote)
	if err != nil {
		return httpResp{}, err
	}
	var rdr io.Reader = http.NoBody
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(u.String(), "/")+reqPath, rdr)
	if err != nil {
		return httpResp{}, err
	}
	if host != "" {
		req.Host = host
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req) // #nosec G704 -- target IP validated in net.Dialer.Control pre-connect.
	if err != nil {
		return httpResp{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	return readBoundedHTTPResp(resp, opts.MaxBodyBytes, host, reqPath)
}

func sendRawHTTP10(ctx context.Context, dialer *net.Dialer, opts Options, baseURL, reqPath string) (httpResp, error) {
	u, err := validateTargetURL(baseURL, opts.AllowRemote)
	if err != nil {
		return httpResp{}, err
	}
	port := cmp.Or(u.Port(), "80")
	if u.Port() == "" && u.Scheme == "https" {
		port = "443"
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return httpResp{}, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(cmp.Or(opts.Timeout, defaultTimeout)))
	if u.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			return httpResp{}, err
		}
		conn = tc
	}
	safePath := strings.NewReplacer("\r", "", "\n", "").Replace(reqPath)
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.0\r\nUser-Agent: hoptruth/0.1\r\nConnection: close\r\n\r\n", safePath); err != nil {
		return httpResp{}, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, int64(rawHeaderBudget+opts.MaxBodyBytes+1))), nil)
	if err != nil {
		return httpResp{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	return readBoundedHTTPResp(resp, opts.MaxBodyBytes, "", reqPath)
}

func readBoundedHTTPResp(resp *http.Response, maxBody int, reqHost, reqPath string) (httpResp, error) {
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBody)+1))
	if err != nil {
		return httpResp{status: resp.StatusCode, location: resp.Header.Get("Location")}, err
	}
	var sizeErr error
	if len(b) > maxBody {
		b, sizeErr = b[:maxBody], ErrResponseTooLarge
	}
	norm := normalizeBody(b, reqHost, reqPath)
	return httpResp{status: resp.StatusCode, bodyLen: len(norm), simhash: computeSimHash(norm), location: resp.Header.Get("Location")}, sizeErr
}

func normalizeBody(b []byte, reqHost, reqPath string) string {
	s := strings.ToLower(string(b))
	if reqHost != "" {
		s = strings.ReplaceAll(s, strings.ToLower(reqHost), "")
	}
	if len(reqPath) > 1 {
		s = strings.ReplaceAll(s, strings.ToLower(reqPath), "")
	}
	return strings.Join(strings.Fields(s), " ")
}

func computeSimHash(s string) (out uint64) {
	var acc [64]int
	h := fnv.New64a()
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
		if len(tok) < 2 || (len(tok) >= 4 && strings.Trim(tok, "0123456789") == "") {
			continue
		}
		h.Reset()
		_, _ = h.Write([]byte(tok))
		for i, sum := 0, h.Sum64(); i < 64; i++ {
			acc[i] += int((sum>>i)&1)*2 - 1
		}
	}
	for i := range 64 {
		if acc[i] > 0 {
			out |= 1 << i
		}
	}
	return out
}

func isAuthProtected(r httpResp) bool {
	l := strings.ToLower(r.location)
	return r.status == http.StatusUnauthorized || r.status == http.StatusForbidden ||
		(r.status >= 300 && r.status < 400 && (strings.Contains(l, "login") || strings.Contains(l, "auth") || strings.Contains(l, "signin") || strings.Contains(l, "sso") || strings.Contains(l, "oauth")))
}

func isSuccess2xx(r httpResp) bool { return r.status >= 200 && r.status < 300 && !isAuthProtected(r) }

func matchesBaseline(r, base httpResp) bool {
	if base.status == 0 || r.status != base.status {
		return false
	}
	ham, maxL := bits.OnesCount64(r.simhash^base.simhash), max(r.bodyLen, base.bodyLen)
	diff := max(r.bodyLen-base.bodyLen, base.bodyLen-r.bodyLen)
	return ham <= 8 || maxL == 0 || (diff*20 <= maxL && ham <= 12)
}

func buildFinding(tgt *Target, r *model.TraefikRouter, res *model.ProbeResult, containers []model.ContainerInfo) (model.Finding, bool) {
	if !res.BypassDetected || res.BaselineFiltered {
		return model.Finding{}, false
	}
	var ctr *model.ContainerInfo
	for i := range containers {
		if c := &containers[i]; c.Labels["com.docker.compose.service"] == tgt.Service.Name || strings.TrimPrefix(c.Name, "/") == tgt.Service.Name {
			ctr = c
			break
		}
	}
	baseScore, scope := 5, "127.0.0.1/32"
	if tgt.Service.ProxyAddr.IsValid() && !tgt.Service.ProxyAddr.IsLoopback() {
		baseScore, scope = 20, "rfc1918"
		if !tgt.Service.ProxyAddr.IsPrivate() {
			baseScore, scope = 40, "0.0.0.0/0"
		}
	}
	if ctr != nil && slices.ContainsFunc(ctr.Ports, func(pb model.PortBinding) bool { return pb.HostIP.IsUnspecified() }) {
		baseScore, scope = 40, "0.0.0.0/0"
	}
	blast, reachesRoot := baseScore+35, false
	hops := []model.Hop{{Kind: "source", Label: scope}}
	if tgt.ProxyURL != "" {
		hops = append(hops, model.Hop{Kind: "proxy", Label: "Traefik (" + strings.TrimPrefix(tgt.ProxyURL, "http://") + ")"})
	}
	hops = append(hops, model.Hop{Kind: "proxy", Label: fmt.Sprintf("Probe #%d (%s)", res.ProbeID, res.ProbeName), Detail: res.Evidence})
	cHop := model.Hop{Kind: "container", Label: tgt.Service.Name, Container: tgt.Service.Name}
	if ctr != nil {
		cHop.PID = ctr.PID
	}
	hops = append(hops, cHop)
	switch {
	case ctr != nil && ctr.DockerSockRW:
		blast, reachesRoot = blast+50, true
		hops = append(hops, model.Hop{Kind: "capability", Label: "/var/run/docker.sock (RW)"}, model.Hop{Kind: "host", Label: "host:root"})
	case ctr != nil && (ctr.Privileged || ctr.HostNetwork):
		blast, reachesRoot = blast+40, true
		hops = append(hops, model.Hop{Kind: "capability", Label: "Privileged/HostNetwork"}, model.Hop{Kind: "host", Label: "host:root"})
	case ctr != nil:
		if ctr.DockerSockRO {
			blast += 25
		}
		if slices.ContainsFunc(ctr.CapAdd, func(s string) bool { return slices.Contains(dangerousCaps, strings.ToUpper(s)) }) {
			blast += 25
		}
	}
	blast, sev := min(100, blast), model.SeverityInfo
	switch {
	case blast >= 80:
		sev = model.SeverityCritical
	case blast >= 55:
		sev = model.SeverityHigh
	case blast >= 30:
		sev = model.SeverityMedium
	case blast >= 15:
		sev = model.SeverityLow
	}
	labels := make([]string, len(hops))
	for i := range hops {
		labels[i] = hops[i].Label
	}
	ruleID, port := fmt.Sprintf("HT%03d", 100+res.ProbeID), cmp.Or(tgt.Service.BackendPort, tgt.Service.ProxyPort)
	return model.Finding{
		ID:          model.ComputeFindingID("l7_auth_desync", ruleID, scope, tgt.Service.Name, "tcp", port, res.ProbeID),
		RuleID:      ruleID,
		Category:    "l7_auth_desync",
		Severity:    sev,
		Title:       fmt.Sprintf("%s: Probe #%d (%s) bypasses %s", tgt.Service.Name, res.ProbeID, res.ProbeName, r.Name),
		Target:      tgt.Service.Name,
		Proto:       "tcp",
		DstPort:     port,
		SrcScope:    scope,
		Path:        &model.AttackPath{Hops: hops, BlastScore: blast, Summary: strings.Join(labels, " -> "), ReachesHostRoot: reachesRoot},
		ProbeResult: res,
		Remediation: "Restrict direct backend port exposure to internal Docker network and strip/validate forwarded auth headers in Traefik.",
	}, true
}
