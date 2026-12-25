package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

func TestScanFromFixturesJSONAndFailOn(t *testing.T) {
	vulnDir := filepath.Join("..", "..", "testdata", "host-snapshot", "vulnerable")
	var out, errBuf bytes.Buffer
	rc := run(context.Background(), []string{"scan", "--from-fixtures", vulnDir, "--json", "--fail-on", "critical"}, &out, &errBuf)
	if rc != 1 {
		t.Fatalf("expected exit code 1 on vulnerable --fail-on=critical, got %d (stderr=%s)", rc, errBuf.String())
	}
	var rep model.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if rep.SchemaVersion != model.ReportSchemaVersion || rep.SourceMode != "fixtures" || rep.Stats.CriticalCount == 0 || rep.Stats.HighCount == 0 {
		t.Fatalf("unexpected report: %+v", rep.Stats)
	}

	hardDir := filepath.Join("..", "..", "testdata", "host-snapshot", "hardened")
	out.Reset()
	errBuf.Reset()
	rc = run(context.Background(), []string{"scan", "--from-fixtures", hardDir, "--json", "--fail-on", "critical"}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("expected exit code 0 on hardened --fail-on=critical, got %d (stderr=%s)", rc, errBuf.String())
	}
}

func TestScanRequiresNoWriteSyscallsOrSetuid(t *testing.T) {
	// Verify all read-only subcommands and reject symlinked fixture directory.
	realDir := filepath.Join("..", "..", "testdata", "host-snapshot", "vulnerable")
	symDir := filepath.Join(t.TempDir(), "sym-fixtures")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	var out, errBuf bytes.Buffer
	if rc := run(context.Background(), []string{"scan", "--from-fixtures", symDir}, &out, &errBuf); rc != 2 {
		t.Fatalf("expected exit 2 on symlinked --from-fixtures, got %d", rc)
	}

	// Ensure production source under cmd/ and internal/ contains no firewall write verbs or setuid calls.
	for _, rel := range []string{
		"main.go",
		filepath.Join("..", "..", "internal", "collector", "netfilter", "netfilter.go"),
		filepath.Join("..", "..", "internal", "collector", "netlink", "netlink.go"),
	} {
		data, err := os.ReadFile(filepath.Clean(rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		src := string(data)
		for _, forbidden := range []string{"iptables-restore", "nft add rule", "syscall.Setuid", "unix.Setuid", "syscall.Setgid", "unix.Setgid"} {
			if strings.Contains(src, forbidden) {
				t.Fatalf("%s must not invoke %q", rel, forbidden)
			}
		}
	}

	// Unprivileged live scan (if non-root) must fail cleanly without panicking or writing.
	if os.Geteuid() != 0 {
		out.Reset()
		errBuf.Reset()
		rc := run(context.Background(), []string{"scan", "--json"}, &out, &errBuf)
		if rc != 2 || !strings.Contains(strings.ToLower(errBuf.String()), "permission") {
			t.Fatalf("expected clean permission error exit 2 when unprivileged, got rc=%d stderr=%q", rc, errBuf.String())
		}
	}
}

func TestScanComposeWiringAndSymlinkRejection(t *testing.T) {
	vulnDir := filepath.Join("..", "..", "testdata", "host-snapshot", "vulnerable")
	composeFile := filepath.Join("..", "..", "testdata", "host-snapshot", "docker-compose.yml")
	var out, errBuf bytes.Buffer
	rc := run(context.Background(), []string{"scan", "--from-fixtures", vulnDir, "--compose", composeFile, "--active-probes", "--allow-remote", "--json"}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("expected exit 0 with --compose on fixtures, got %d (stderr=%s)", rc, errBuf.String())
	}
	symCompose := filepath.Join(t.TempDir(), "sym-compose.yml")
	if err := os.Symlink(composeFile, symCompose); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := run(context.Background(), []string{"scan", "--from-fixtures", vulnDir, "--compose", symCompose}, &out, &errBuf); rc != 2 {
		t.Fatalf("expected exit 2 on symlinked --compose, got %d", rc)
	}

	var rep model.Report
	out.Reset()
	errBuf.Reset()
	rc = run(context.Background(), []string{"scan", "--from-fixtures", vulnDir, "--compose", composeFile, "--json"}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("expected exit 0, got %d", rc)
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Probes) == 0 || rep.Probes[0].Error != "skipped: offline" || rep.Stats.ProbesRun != 0 {
		t.Fatalf("expected skipped: offline probes in fixture mode, got probes=%+v stats=%+v", rep.Probes, rep.Stats)
	}

	var stats model.ReportStats
	merged := mergeL7Results(
		[]model.Finding{{ID: "ht-a", Severity: model.SeverityHigh}},
		[]model.Finding{{ID: "ht-b", Severity: model.SeverityCritical}},
		[]model.ProbeResult{{ProbeID: 1}},
		&stats,
	)
	if len(merged) != 2 || merged[0].Severity != model.SeverityCritical || stats.ProbesRun != 1 || stats.CriticalCount != 1 || stats.HighCount != 1 {
		t.Fatalf("unexpected mergeL7Results: merged=%+v stats=%+v", merged, stats)
	}
}

func TestScanSARIFHTMLAndDiffExitCodes(t *testing.T) {
	vulnDir := filepath.Join("..", "..", "testdata", "host-snapshot", "vulnerable")
	hardDir := filepath.Join("..", "..", "testdata", "host-snapshot", "hardened")
	composeFile := filepath.Join("..", "..", "testdata", "host-snapshot", "docker-compose.yml")
	tmp := t.TempDir()
	sarifOut := filepath.Join(tmp, "out.sarif")
	htmlOut := filepath.Join(tmp, "out.html")
	baseJSON := filepath.Join(tmp, "baseline.json")
	fixedJSON := filepath.Join(tmp, "fixed.json")

	var out, errBuf bytes.Buffer
	rc := run(context.Background(), []string{"scan", "--from-fixtures", vulnDir, "--compose", composeFile, "--sarif", sarifOut, "--html", htmlOut, "--fail-on=critical"}, &out, &errBuf)
	if rc != 1 {
		t.Fatalf("expected exit 1 on critical fail-on with CLI/SARIF/HTML, got %d (stderr=%s)", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "127.0.0.1:9000:80") || !strings.Contains(out.String(), "docker.sock") {
		t.Fatalf("CLI output missing remediation details:\n%s", out.String())
	}
	if _, err := os.Stat(sarifOut); err != nil {
		t.Fatalf("missing sarif output: %v", err)
	}
	if _, err := os.Stat(htmlOut); err != nil {
		t.Fatalf("missing html output: %v", err)
	}

	out.Reset()
	if rc := run(context.Background(), []string{"scan", "--from-fixtures", vulnDir, "--compose", composeFile, "--json"}, &out, &errBuf); rc != 0 {
		t.Fatalf("baseline json failed: %d", rc)
	}
	if err := os.WriteFile(baseJSON, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if rc := run(context.Background(), []string{"scan", "--from-fixtures", hardDir, "--compose", composeFile, "--json"}, &out, &errBuf); rc != 0 {
		t.Fatalf("fixed json failed: %d", rc)
	}
	if err := os.WriteFile(fixedJSON, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	if rc := run(context.Background(), []string{"diff", baseJSON, fixedJSON}, &out, &errBuf); rc != 0 {
		t.Fatalf("diff expected exit 0, got %d (%s)", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "Resolved (") || !strings.Contains(out.String(), "CRITICAL:1") {
		t.Fatalf("unexpected diff human output:\n%s", out.String())
	}
	if rc := run(context.Background(), []string{"diff", baseJSON, fixedJSON, "--fail-on=critical"}, &out, &errBuf); rc != 0 {
		t.Fatalf("diff --fail-on=critical on fixed expected 0, got %d", rc)
	}
	if rc := run(context.Background(), []string{"diff", fixedJSON, baseJSON, "--fail-on=critical"}, &out, &errBuf); rc != 1 {
		t.Fatalf("diff --fail-on=critical on unfixed expected 1, got %d", rc)
	}
	if rc := run(context.Background(), []string{"diff", baseJSON}, &out, &errBuf); rc != 2 {
		t.Fatalf("diff missing arg expected 2, got %d", rc)
	}
}

// Applying a suggested firewall rule must clear exactly the finding it was suggested for.
func TestSuggestedFirewallRuleClosesOnlyItsFinding(t *testing.T) {
	vulnDir := filepath.Join("..", "..", "testdata", "host-snapshot", "vulnerable")
	scan := func(dir string) map[string]model.Finding {
		var out, errBuf bytes.Buffer
		if rc := run(context.Background(), []string{"scan", "--from-fixtures", dir, "--json"}, &out, &errBuf); rc != 0 {
			t.Fatalf("scan %s: exit %d: %s", dir, rc, errBuf.String())
		}
		var rep model.Report
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		byID := make(map[string]model.Finding)
		for i := range rep.Findings {
			byID[rep.Findings[i].ID] = rep.Findings[i]
		}
		return byID
	}

	before, tested := scan(vulnDir), 0
	for id := range before {
		rule, ok := strings.CutPrefix(before[id].SnippetFirewall, "iptables -I DOCKER-USER ")
		if !ok {
			continue
		}
		tested++
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(vulnDir)); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		data, err := root.ReadFile("iptables-save.txt")
		if err != nil {
			t.Fatal(err)
		}
		patched := strings.Replace(string(data), "\n-A DOCKER-USER", "\n-A DOCKER-USER "+rule+"\n-A DOCKER-USER", 1)
		if err := root.WriteFile("iptables-save.txt", []byte(patched), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = root.Close()
		after := scan(dir)
		if _, still := after[id]; still {
			t.Errorf("rule %q did not close %q", rule, before[id].Title)
		}
		if len(after) != len(before)-1 {
			t.Errorf("rule %q changed %d findings, want 1", rule, len(before)-len(after))
		}
	}
	if tested < 2 {
		t.Fatalf("expected at least 2 DOCKER-USER suggestions, tested %d", tested)
	}
}
