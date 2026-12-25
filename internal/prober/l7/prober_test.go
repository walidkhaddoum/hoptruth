package l7

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

func startFakeDNSServer(t *testing.T, answerIP [4]byte) string {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil || n < 12 {
				return
			}
			// Build minimal DNS A-record response echoing the question section.
			qEnd := 12
			for qEnd < n && buf[qEnd] != 0 {
				qEnd += int(buf[qEnd]) + 1
			}
			if qEnd+5 > n {
				continue
			}
			qEnd += 5
			resp := make([]byte, 0, qEnd+16)
			resp = append(resp, buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
			resp = append(resp, buf[12:qEnd]...)
			resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
			resp = append(resp, answerIP[:]...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestDialRejectsRebindToPublicIP(t *testing.T) {
	dnsAddr := startFakeDNSServer(t, [4]byte{8, 8, 8, 8})
	res := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "udp", dnsAddr)
		},
	}
	opts := Options{Timeout: time.Second, MaxBodyBytes: defaultMaxBodyBytes, Resolver: res}
	dialer := newGuardedDialer(opts)
	client := &http.Client{
		Timeout:       opts.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{DialContext: dialer.DialContext},
	}

	if _, err := sendHTTP(context.Background(), client, opts, http.MethodGet, "http://rebind.test:80", "/", "rebind.test", nil, nil); !errors.Is(err, ErrRemoteTargetBlocked) {
		t.Fatalf("expected ErrRemoteTargetBlocked on DNS rebind via http.Client, got %v", err)
	}
	if _, err := sendRawHTTP10(context.Background(), dialer, opts, "http://rebind.test:80", "/"); !errors.Is(err, ErrRemoteTargetBlocked) {
		t.Fatalf("expected ErrRemoteTargetBlocked on DNS rebind via raw HTTP/1.0 conn, got %v", err)
	}
}

func TestDialRejectsMetadataAndUnspecifiedIPs(t *testing.T) {
	blockedAlways := []string{"0.0.0.0", "0.1.2.3", "::", "169.254.169.254", "169.254.1.1", "fe80::1", "224.0.0.1", "ff02::1"}
	for _, s := range blockedAlways {
		addr := netip.MustParseAddr(s)
		if err := ValidateAddr(addr, false); err == nil {
			t.Fatalf("expected %s to be rejected in default mode", s)
		}
		if err := ValidateAddr(addr, true); !errors.Is(err, ErrBlockedIP) {
			t.Fatalf("expected %s to remain ErrBlockedIP with allowRemote=true, got %v", s, err)
		}
	}
	if err := ValidateAddr(netip.MustParseAddr("100.64.0.1"), false); !errors.Is(err, ErrRemoteTargetBlocked) {
		t.Fatalf("expected CGNAT 100.64.0.1 to be blocked in default mode")
	}
}

func TestDialRejectsIPv4MappedAndTransitionIPv6(t *testing.T) {
	bad := []string{"::ffff:8.8.8.8", "::ffff:169.254.169.254", "::ffff:0.0.0.0", "2002::1", "64:ff9b::8.8.8.8", "64:ff9b:1::1", "2001::1", "fec0::1", "::127.0.0.1"}
	for _, s := range bad {
		if err := ValidateAddr(netip.MustParseAddr(s), false); err == nil {
			t.Fatalf("expected %s to be rejected", s)
		}
	}
	allowed := []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.5", "172.16.5.4", "192.168.1.10"}
	for _, s := range allowed {
		if err := ValidateAddr(netip.MustParseAddr(s), false); err != nil {
			t.Fatalf("expected %s to be allowed in default mode, got %v", s, err)
		}
	}
}

func TestCheckRedirectRefusesCrossHostAndMetadata(t *testing.T) {
	var secondHits atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()

	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/meta" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		}
		http.Redirect(w, r, second.URL+"/secret", http.StatusFound)
	}))
	defer first.Close()

	opts := Options{Timeout: time.Second, MaxBodyBytes: defaultMaxBodyBytes}
	dialer := newGuardedDialer(opts)
	client := &http.Client{
		Timeout:       opts.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{DialContext: dialer.DialContext},
	}
	for _, p := range []string{"/meta", "/cross"} {
		resp, err := sendHTTP(context.Background(), client, opts, http.MethodGet, first.URL, p, "", nil, nil)
		if err != nil || resp.status != http.StatusFound {
			t.Fatalf("expected 302 without following redirect on %s, got status=%d err=%v", p, resp.status, err)
		}
	}
	if secondHits.Load() != 0 {
		t.Fatalf("cross-host redirect target must never be contacted, hits=%d", secondHits.Load())
	}
}

func TestProbeCapsResponseBodyRead(t *testing.T) {
	big := bytes.Repeat([]byte("X"), defaultMaxBodyBytes+256*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(big)))
		_, _ = w.Write(big)
	}))
	defer srv.Close()

	opts := Options{Timeout: 2 * time.Second, MaxBodyBytes: defaultMaxBodyBytes}
	dialer := newGuardedDialer(opts)
	client := &http.Client{Timeout: opts.Timeout, Transport: &http.Transport{DialContext: dialer.DialContext}}
	resp, err := sendHTTP(context.Background(), client, opts, http.MethodGet, srv.URL, "/", "", nil, nil)
	if !errors.Is(err, ErrResponseTooLarge) || resp.bodyLen != defaultMaxBodyBytes {
		t.Fatalf("expected ErrResponseTooLarge capped at %d, got len=%d err=%v", defaultMaxBodyBytes, resp.bodyLen, err)
	}
	rawResp, err := sendRawHTTP10(context.Background(), dialer, opts, srv.URL, "/")
	if !errors.Is(err, ErrResponseTooLarge) || rawResp.bodyLen != defaultMaxBodyBytes {
		t.Fatalf("expected raw HTTP/1.0 ErrResponseTooLarge capped at %d, got len=%d err=%v", defaultMaxBodyBytes, rawResp.bodyLen, err)
	}
}

func TestProbe12BlockedWithoutActiveProbes(t *testing.T) {
	var postCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			n, _ := io.Copy(io.Discard, r.Body)
			if n > 1<<20 {
				postCount.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("large body bypassed auth"))
				return
			}
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()

	tgt := Target{
		Service:  model.ComposeService{Name: "body-svc", Routers: []model.TraefikRouter{{Name: "r-body", Hosts: []string{"app.local"}, PathPrefixes: []string{"/api"}}}},
		ProxyURL: srv.URL,
	}
	res, finds := RunTargets(context.Background(), []Target{tgt}, nil, Options{ActiveProbes: false})
	if postCount.Load() != 0 {
		t.Fatalf("Probe #12 must not execute when ActiveProbes=false")
	}
	if len(finds) != 0 {
		t.Fatalf("expected 0 findings without --active-probes, got %+v", finds)
	}
	if res[11].ProbeID != 12 || !strings.Contains(res[11].Error, "--active-probes") {
		t.Fatalf("expected skipped Probe #12 error, got %+v", res[11])
	}

	resActive, findsActive := RunTargets(context.Background(), []Target{tgt}, nil, Options{ActiveProbes: true})
	if postCount.Load() == 0 || !resActive[11].BypassDetected || len(findsActive) != 1 || findsActive[0].RuleID != "HT112" {
		t.Fatalf("expected Probe #12 HT112 bypass with ActiveProbes=true, got posts=%d res12=%+v finds=%+v", postCount.Load(), resActive[11], findsActive)
	}
}

func TestRemoteTargetBlockedWithoutAllowRemote(t *testing.T) {
	tgt := Target{
		Service:  model.ComposeService{Name: "remote-svc", Routers: []model.TraefikRouter{{Name: "r-rem", PathPrefixes: []string{"/"}}}},
		ProxyURL: "http://93.184.216.34:80",
	}
	res, finds := RunTargets(context.Background(), []Target{tgt}, nil, Options{AllowRemote: false, Timeout: 200 * time.Millisecond})
	if len(finds) != 0 {
		t.Fatalf("expected 0 findings for blocked remote target, got %+v", finds)
	}
	if !strings.Contains(res[1].Error, ErrRemoteTargetBlocked.Error()) {
		t.Fatalf("expected ErrRemoteTargetBlocked, got %+v", res[1])
	}
}

func TestCatchAll200SuppressesAllFindings(t *testing.T) {
	catchAll := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "Hostname: catchall-pod\nIP: 127.0.0.1\nIP: 172.30.0.4\nRemoteAddr: "+html.EscapeString(r.RemoteAddr)+"\n"+html.EscapeString(r.Method)+" "+html.EscapeString(r.RequestURI)+" HTTP/1.1\nHost: "+html.EscapeString(r.Host)+"\nUser-Agent: Go-http-client/1.1\nAccept-Encoding: gzip\n")
	}))
	defer catchAll.Close()

	tgt := Target{
		Service:  model.ComposeService{Name: "ht-whoami-catchall", Routers: []model.TraefikRouter{{Name: "ht-catchall", PathPrefixes: []string{"/"}}}},
		ProxyURL: catchAll.URL,
	}
	res, finds := RunTargets(context.Background(), []Target{tgt}, nil, Options{})
	if len(finds) != 0 {
		t.Fatalf("catch-all 200 server must produce 0 findings, got %+v", finds)
	}
	for _, r := range res {
		if r.ProbeID <= 11 && !r.BaselineFiltered {
			t.Fatalf("expected probe #%d to be BaselineFiltered on catch-all 200, got %+v", r.ProbeID, r)
		}
	}
}

func TestAll12DifferentialProbes(t *testing.T) {
	for id := 1; id <= 12; id++ {
		t.Run(fmt.Sprintf("Probe%02d", id), func(t *testing.T) {
			var sawRawNoHost atomic.Bool
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if id == 1 {
					_, _ = w.Write([]byte("Hostname: backend-whoami\nIP: 172.19.0.5\nUser-Agent: Go-http-client/1.1\nAccept-Encoding: gzip\n"))
					return
				}
				if id == 3 && (r.Header.Get("X-WEBAUTH-USER") != "" || r.Header.Get("Remote-User") != "") {
					_, _ = w.Write([]byte("authenticated via spoofed header"))
					return
				}
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			}))
			defer backend.Close()

			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.Host, "ht-nonexistent") {
					_, _ = w.Write([]byte("Hostname: catchall-whoami\nIP: 172.19.0.2\nUser-Agent: Go-http-client/1.1\nAccept-Encoding: gzip\n"))
					return
				}
				ok := false
				switch id {
				case 2:
					ok = r.Host == "ADMIN.hoptruth.local"
				case 4:
					ok = r.Header.Get("X-Forwarded-For") == "127.0.0.1"
				case 5:
					ok = r.Header.Get("x-middleware-subrequest") != ""
				case 6:
					ok = strings.Contains(r.RequestURI, "/..;/")
				case 7:
					ok = strings.Contains(r.RequestURI, "%252e%252e")
				case 8:
					ok = r.URL.Path == "/admin/"
				case 9:
					ok = r.Header.Get("X-Original-URL") == "/admin"
				case 10:
					ok = r.Header.Get("X-Forwarded-Host") == "admin.hoptruth.local"
				case 11:
					if r.ProtoMajor == 1 && r.ProtoMinor == 0 && r.Host == "" {
						sawRawNoHost.Store(true)
						ok = true
					}
				case 12:
					n, _ := io.Copy(io.Discard, r.Body)
					ok = n > 1<<20
				}
				if ok {
					_, _ = w.Write([]byte("sensitive protected dashboard payload for admin user"))
					return
				}
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			}))
			defer proxy.Close()

			ctrs := []model.ContainerInfo{{Name: "svc", DockerSockRW: true, Ports: []model.PortBinding{{HostIP: netip.MustParseAddr("0.0.0.0"), HostPort: 80, ContainerPort: 80}}}}
			tgt := Target{
				Service: model.ComposeService{
					Name:        "svc",
					ProxyAddr:   netip.MustParseAddr("127.0.0.1"),
					ProxyPort:   binary.BigEndian.Uint16([]byte{0x46, 0xa0}),
					BackendPort: 80,
					Routers:     []model.TraefikRouter{{Name: "r-admin", Hosts: []string{"admin.hoptruth.local"}, PathPrefixes: []string{"/admin"}}},
				},
				ProxyURL:   proxy.URL,
				BackendURL: backend.URL,
			}
			_, finds := RunTargets(context.Background(), []Target{tgt}, ctrs, Options{ActiveProbes: id == 12})
			wantRule := fmt.Sprintf("HT%03d", 100+id)
			var matched bool
			for _, f := range finds {
				if f.RuleID == wantRule {
					matched = true
					if f.Severity != model.SeverityCritical || !f.Path.ReachesHostRoot {
						t.Fatalf("expected CRITICAL + ReachesHostRoot with DockerSockRW, got %+v", f)
					}
				}
			}
			if !matched {
				t.Fatalf("expected finding %s, got %+v", wantRule, finds)
			}
			if id == 11 && !sawRawNoHost.Load() {
				t.Fatalf("Probe #11 did not send raw HTTP/1.0 request without Host header")
			}
		})
	}
}
