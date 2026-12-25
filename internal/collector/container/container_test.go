package container

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCollectFromFixturesVulnerableAndHardened(t *testing.T) {
	vulnDir := filepath.Join("..", "..", "..", "testdata", "host-snapshot", "vulnerable")
	snap, err := CollectFromFixtures(vulnDir)
	if err != nil {
		t.Fatalf("CollectFromFixtures(vulnerable): %v", err)
	}
	if len(snap.Networks) != 3 || len(snap.Containers) != 6 {
		t.Fatalf("expected 3 networks and 6 containers, got %d nets, %d ctrs", len(snap.Networks), len(snap.Containers))
	}
	var iccFalse int
	for _, n := range snap.Networks {
		if !n.EnableICC {
			iccFalse++
		}
	}
	if iccFalse != 2 {
		t.Fatalf("expected 2 enable_icc=false networks, got %d", iccFalse)
	}
	var foundSockRW bool
	for _, c := range snap.Containers {
		if c.Name == "ht-dockersock" && c.DockerSockRW && len(c.Ports) == 1 && c.Ports[0].HostIP == netip.MustParseAddr("0.0.0.0") && c.Ports[0].HostPort == 9000 {
			foundSockRW = true
		}
	}
	if !foundSockRW {
		t.Fatal("vulnerable fixture missing ht-dockersock RW + 0.0.0.0:9000")
	}

	hardDir := filepath.Join("..", "..", "..", "testdata", "host-snapshot", "hardened")
	hsnap, err := CollectFromFixtures(hardDir)
	if err != nil {
		t.Fatalf("CollectFromFixtures(hardened): %v", err)
	}
	for _, c := range hsnap.Containers {
		if c.DockerSockRW {
			t.Fatalf("hardened fixture should not have DockerSockRW on %s", c.Name)
		}
	}
}

func TestSocketValidatorRejectsSymlinkAndTCPHost(t *testing.T) {
	// Reject non-unix:// DOCKER_HOST schemes.
	for _, bad := range []string{"tcp://127.0.0.1:2375", "http://localhost:2375", "ssh://root@host"} {
		if _, err := resolveSocketPath(bad, os.Getuid()); err == nil {
			t.Fatalf("expected DOCKER_HOST %q to be rejected", bad)
		}
	}

	// Reject regular file and symlink to Unix socket.
	tmp := t.TempDir()
	reg := filepath.Join(tmp, "not-a-socket.sock")
	if err := os.WriteFile(reg, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveSocketPath("unix://"+reg, os.Getuid()); err == nil {
		t.Fatal("expected regular file socket path to be rejected")
	}

	sockPath := filepath.Join(tmp, "real.sock")
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = ln.Close() }()

	symSock := filepath.Join(tmp, "sym.sock")
	if err := os.Symlink(sockPath, symSock); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveSocketPath("unix://"+symSock, os.Getuid()); err == nil {
		t.Fatal("expected symlinked unix socket to be rejected")
	}

	// Valid unix socket works for read-only GETs and refuses redirects.
	srv := &http.Server{
		ReadHeaderTimeout: time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Fatalf("expected read-only GET, got %s", r.Method)
			}
			switch r.URL.Path {
			case "/info":
				_, _ = w.Write([]byte(`{"ID":"HT1"}`))
			case "/networks":
				_, _ = w.Write([]byte(`[{"Id":"abcdef1234567890","Name":"ht-edge","Driver":"bridge","Options":{}}]`))
			case "/containers/json":
				_, _ = w.Write([]byte(`[{"Id":"ctr1"}]`))
			case "/containers/ctr1/json":
				_, _ = w.Write([]byte(`{"Id":"ctr1","Name":"/app","State":{"Running":true,"Pid":10},"Config":{"Image":"alpine"},"HostConfig":{"NetworkMode":"ht-edge"},"Mounts":[]}`))
			default:
				http.NotFound(w, r)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	snap, err := collectFromSocket(context.Background(), sockPath)
	if err != nil {
		t.Fatalf("collectFromSocket: %v", err)
	}
	if len(snap.Networks) != 1 || snap.Networks[0].BridgeName != "br-abcdef123456" || !snap.Networks[0].EnableICC {
		t.Fatalf("unexpected network bridge fallback: %+v", snap.Networks)
	}
	if len(snap.Containers) != 1 || snap.Containers[0].Name != "app" {
		t.Fatalf("unexpected containers: %+v", snap.Containers)
	}
}

func TestDockerClientCapsOversizedBody(t *testing.T) {
	tmp := t.TempDir()
	sockPath := filepath.Join(tmp, "cap.sock")
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = ln.Close() }()

	srv := &http.Server{
		ReadHeaderTimeout: time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redirect" {
				http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
				return
			}
			_, _ = w.Write([]byte(strings.Repeat("A", MaxBodyBytes+128)))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	if _, err := collectFromSocket(context.Background(), sockPath); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge, got %v", err)
	}

	// Verify ErrBodyTooLarge is also propagated when fetching /containers/<id>/json.
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/info":
			_, _ = w.Write([]byte(`{"ID":"HT1"}`))
		case "/networks":
			_, _ = w.Write([]byte(`[]`))
		case "/containers/json":
			_, _ = w.Write([]byte(`[{"Id":"ctr1"}]`))
		default:
			_, _ = w.Write([]byte(strings.Repeat("B", MaxBodyBytes+128)))
		}
	})
	if _, err := collectFromSocket(context.Background(), sockPath); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge on container inspect, got %v", err)
	}
}
