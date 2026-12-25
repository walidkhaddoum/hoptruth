package compose

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

func TestParseLabComposeAndJoinContainers(t *testing.T) {
	svcs, err := ParseFile(filepath.Join("..", "..", "..", "testdata", "host-snapshot", "docker-compose.yml"))
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if len(svcs) != 6 {
		t.Fatalf("expected 6 services, got %d", len(svcs))
	}

	ctrs := []model.ContainerInfo{
		{
			// Listed before ht-traefik (like Docker newest-first order) to ensure traefik/whoami is never mistaken for the proxy.
			Name: "ht-whoami-catchall", Image: "traefik/whoami",
			Labels:    map[string]string{"com.docker.compose.service": "ht-whoami-catchall"},
			Endpoints: []model.ContainerNetEndpoint{{IP: netip.MustParseAddr("172.30.0.4")}},
		},
		{
			Name: "ht-whoami-protected", Image: "traefik/whoami",
			Labels:    map[string]string{"com.docker.compose.service": "ht-whoami-protected"},
			Ports:     []model.PortBinding{{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: 18081, ContainerPort: 80, Proto: "tcp"}},
			Endpoints: []model.ContainerNetEndpoint{{IP: netip.MustParseAddr("172.30.0.3")}},
		},
		{
			Name: "ht-traefik", Image: "traefik:v3",
			Labels:    map[string]string{"com.docker.compose.service": "ht-traefik"},
			Ports:     []model.PortBinding{{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: 18080, ContainerPort: 80, Proto: "tcp"}},
			Endpoints: []model.ContainerNetEndpoint{{IP: netip.MustParseAddr("172.30.0.2")}},
		},
	}
	joined := JoinContainers(svcs, ctrs)
	var foundAdmin, foundCatchall bool
	for _, s := range joined {
		switch s.Name {
		case "ht-whoami-protected":
			foundAdmin = true
			if len(s.Routers) != 1 || s.Routers[0].Name != "ht-admin" {
				t.Fatalf("unexpected routers on protected: %+v", s.Routers)
			}
			r := s.Routers[0]
			if len(r.Hosts) != 1 || r.Hosts[0] != "admin.hoptruth.local" || len(r.PathPrefixes) != 1 || r.PathPrefixes[0] != "/admin" {
				t.Fatalf("unexpected rule parse: %+v", r)
			}
			if len(r.Middlewares) != 1 || r.Middlewares[0] != "ht-auth" {
				t.Fatalf("expected ht-auth middleware, got %+v", r.Middlewares)
			}
			if s.ProxyAddr != netip.MustParseAddr("127.0.0.1") || s.ProxyPort != 18080 {
				t.Fatalf("unexpected proxy endpoint: %v:%d", s.ProxyAddr, s.ProxyPort)
			}
			if s.BackendAddr != netip.MustParseAddr("127.0.0.1") || s.BackendPort != 18081 {
				t.Fatalf("unexpected backend endpoint: %v:%d", s.BackendAddr, s.BackendPort)
			}
		case "ht-whoami-catchall":
			foundCatchall = true
			if s.BackendAddr != netip.MustParseAddr("172.30.0.4") || s.BackendPort != 80 {
				t.Fatalf("expected catchall backend 172.30.0.4:80, got %v:%d", s.BackendAddr, s.BackendPort)
			}
		}
	}
	if !foundAdmin || !foundCatchall {
		t.Fatalf("missing expected services: admin=%v catchall=%v", foundAdmin, foundCatchall)
	}
}

func TestComposeRejectsAliasBombAndDeepNesting(t *testing.T) {
	// 1. Exponential billion-laughs alias bomb (<128 aliases but huge expansion).
	var bomb strings.Builder
	bomb.WriteString("services:\n  app:\n    image: alpine\n    labels:\n      a0: &a0 [\"x\", \"y\"]\n")
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&bomb, "      a%d: &a%d [*a%d, *a%d, *a%d]\n", i, i, i-1, i-1, i-1)
	}
	if _, err := ParseBytes([]byte(bomb.String())); !errors.Is(err, ErrUnsafeYAML) {
		t.Fatalf("expected ErrUnsafeYAML on exponential alias bomb, got %v", err)
	}

	// 2. >128 flat AliasNodes.
	var manyAliases strings.Builder
	manyAliases.WriteString("services:\n  app:\n    image: &img alpine\n    labels:\n")
	for i := range maxYAMLAliases + 5 {
		fmt.Fprintf(&manyAliases, "      k%d: *img\n", i)
	}
	if _, err := ParseBytes([]byte(manyAliases.String())); !errors.Is(err, ErrUnsafeYAML) {
		t.Fatalf("expected ErrUnsafeYAML on >128 aliases, got %v", err)
	}

	// 3. Deep nesting (>32).
	deep := "services:\n  app:\n    x: " + strings.Repeat("[", maxYAMLDepth+5) + "1" + strings.Repeat("]", maxYAMLDepth+5) + "\n"
	if _, err := ParseBytes([]byte(deep)); !errors.Is(err, ErrUnsafeYAML) {
		t.Fatalf("expected ErrUnsafeYAML on deep nesting, got %v", err)
	}

	// 4. Multi-document YAML stream.
	multi := "services:\n  a:\n    image: alpine\n---\nservices:\n  b:\n    image: alpine\n"
	if _, err := ParseBytes([]byte(multi)); !errors.Is(err, ErrUnsafeYAML) {
		t.Fatalf("expected ErrUnsafeYAML on multi-doc stream, got %v", err)
	}
}

func TestComposeRejectsSymlinkAndOversizedFile(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.yml")
	if err := os.WriteFile(realFile, []byte("services:\n  app:\n    image: alpine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symFile := filepath.Join(dir, "docker-compose.yml")
	if err := os.Symlink(realFile, symFile); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseFile(symFile); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}

	bigFile := filepath.Join(dir, "big.yml")
	big := bytes.Repeat([]byte("# comment\n"), maxComposeBytes/10+100)
	if err := os.WriteFile(bigFile, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseFile(bigFile); !errors.Is(err, ErrComposeTooLarge) {
		t.Fatalf("expected ErrComposeTooLarge, got %v", err)
	}
}

func TestTraefikParserCapsOversizedRuleAndLabels(t *testing.T) {
	// 1. >512 services.
	var svcs strings.Builder
	svcs.WriteString("services:\n")
	for i := range maxServices + 1 {
		fmt.Fprintf(&svcs, "  s%d:\n    image: alpine\n", i)
	}
	if _, err := ParseBytes([]byte(svcs.String())); !errors.Is(err, ErrTooManyServices) {
		t.Fatalf("expected ErrTooManyServices, got %v", err)
	}

	// 2. >256 labels per service.
	var lbls strings.Builder
	lbls.WriteString("services:\n  app:\n    labels:\n")
	for i := range maxLabelsPerSvc + 1 {
		fmt.Fprintf(&lbls, "      l%d: v\n", i)
	}
	if _, err := ParseBytes([]byte(lbls.String())); !errors.Is(err, ErrTooManyLabels) {
		t.Fatalf("expected ErrTooManyLabels, got %v", err)
	}

	// 3. >4096 byte label value.
	longLbl := fmt.Sprintf("services:\n  app:\n    labels:\n      k: %s\n", strings.Repeat("a", maxLabelLen+1))
	if _, err := ParseBytes([]byte(longLbl)); !errors.Is(err, ErrLabelTooLong) {
		t.Fatalf("expected ErrLabelTooLong, got %v", err)
	}

	// 4. >512 byte HostRegexp / PathRegexp.
	longRx := fmt.Sprintf("services:\n  app:\n    labels:\n      traefik.http.routers.r.rule: \"PathRegexp(%#q)\"\n", strings.Repeat("a", maxRegexpLen+1))
	if _, err := ParseBytes([]byte(longRx)); !errors.Is(err, ErrRuleTooLong) {
		t.Fatalf("expected ErrRuleTooLong, got %v", err)
	}
}
