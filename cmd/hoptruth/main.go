// Command hoptruth solves Linux Netfilter, Netlink, and container reachability paths.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/walidkhaddoum/hoptruth/internal/collector/container"
	"github.com/walidkhaddoum/hoptruth/internal/collector/netfilter"
	"github.com/walidkhaddoum/hoptruth/internal/collector/netlink"
	"github.com/walidkhaddoum/hoptruth/internal/model"
	"github.com/walidkhaddoum/hoptruth/internal/prober/l7"
	"github.com/walidkhaddoum/hoptruth/internal/report"
	"github.com/walidkhaddoum/hoptruth/internal/solver/trie"
	"github.com/walidkhaddoum/hoptruth/internal/topology/compose"
)

var version = "0.1.0"

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(ctx, args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "version":
		_, _ = fmt.Fprintf(stdout, "hoptruth %s\n", version)
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: hoptruth <scan|diff|version> [flags]")
}

func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	composePath := fs.String("compose", "", "Path to docker-compose.yml")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON report")
	sarifPath := fs.String("sarif", "", "Write SARIF v2.1.0 report")
	htmlPath := fs.String("html", "", "Write self-contained HTML report")
	failOn := fs.String("fail-on", "", "Exit non-zero if findings meet or exceed critical or high")
	fixturesDir := fs.String("from-fixtures", "", "Read offline snapshot fixtures from directory")
	activeProbes := fs.Bool("active-probes", false, "Enable Probe #12 (>1 MB body AuthZ check)")
	allowRemote := fs.Bool("allow-remote", false, "Allow L7 probes against non-RFC1918 targets")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	failSev, ok := parseFailOn(*failOn, stderr)
	if !ok {
		return 2
	}
	for _, p := range []string{*composePath, *sarifPath, *htmlPath} {
		if p != "" {
			if err := validateNoSymlinkPath(p); err != nil {
				_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
				return 2
			}
		}
	}
	snap, mode, err := collectSnapshot(ctx, *fixturesDir)
	if err != nil {
		if isPermissionError(err) {
			_, _ = fmt.Fprintf(stderr, "permission denied: %v\nhint: run with sudo / CAP_NET_ADMIN+CAP_NET_RAW+CAP_SYS_PTRACE or pass --from-fixtures <dir>\n", err)
		} else {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		}
		return 2
	}

	var probes []model.ProbeResult
	var l7Findings []model.Finding
	if *composePath != "" {
		svcs, cErr := compose.ParseFile(*composePath)
		if cErr != nil {
			_, _ = fmt.Fprintf(stderr, "error parsing compose: %v\n", cErr)
			return 2
		}
		snap.Services = compose.JoinContainers(svcs, snap.Containers)
		if mode == "live" {
			probes, l7Findings = l7.Run(ctx, snap.Services, snap.Containers, l7.Options{ActiveProbes: *activeProbes, AllowRemote: *allowRemote})
		} else {
			probes = offlineSkippedProbes(snap.Services)
		}
	}

	findings, stats := trie.Solve(&snap)
	findings = mergeL7Results(findings, l7Findings, probes, &stats)
	if mode == "fixtures" {
		stats.ProbesRun = 0
	}
	report.EnrichRemediations(findings)
	rep := model.Report{
		SchemaVersion: model.ReportSchemaVersion,
		ToolVersion:   version,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		SourceMode:    mode,
		Stats:         stats,
		Findings:      findings,
		Probes:        probes,
	}

	if *sarifPath != "" {
		if err := report.WriteSARIF(*sarifPath, &rep, *composePath); err != nil {
			_, _ = fmt.Fprintf(stderr, "error writing sarif: %v\n", err)
			return 2
		}
	}
	if *htmlPath != "" {
		if err := report.WriteHTML(*htmlPath, &rep); err != nil {
			_, _ = fmt.Fprintf(stderr, "error writing html: %v\n", err)
			return 2
		}
	}
	if *jsonOut {
		if err := report.WriteJSON(stdout, &rep); err != nil {
			_, _ = fmt.Fprintf(stderr, "error encoding json: %v\n", err)
			return 2
		}
	} else {
		report.WriteCLI(stdout, &rep)
	}
	if failSev != "" && exceedsSeverity(findings, failSev) {
		return 1
	}
	return 0
}

func offlineSkippedProbes(services []model.ComposeService) []model.ProbeResult {
	var out []model.ProbeResult
	for i := range services {
		for j := range services[i].Routers {
			out = append(out, model.ProbeResult{
				ProbeName:   "all differential probes",
				ServiceName: services[i].Name,
				RouterName:  services[i].Routers[j].Name,
				Error:       "skipped: offline",
			})
		}
	}
	return out
}

func parseFailOn(raw string, stderr io.Writer) (model.Severity, bool) {
	if raw == "" {
		return "", true
	}
	sev, err := model.ParseSeverity(raw)
	if err != nil || (sev != model.SeverityCritical && sev != model.SeverityHigh) {
		_, _ = fmt.Fprintf(stderr, "error: invalid --fail-on %q (expected critical or high)\n", raw)
		return "", false
	}
	return sev, true
}

func exceedsSeverity(findings []model.Finding, minSev model.Severity) bool {
	for i := range findings {
		if findings[i].Severity.Rank() >= minSev.Rank() {
			return true
		}
	}
	return false
}

func collectSnapshot(ctx context.Context, fixturesDir string) (model.HostSnapshot, string, error) {
	if fixturesDir != "" {
		clean := filepath.Clean(fixturesDir)
		info, err := os.Lstat(clean)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return model.HostSnapshot{}, "", fmt.Errorf("invalid --from-fixtures directory %q", clean)
		}
		rs, err := netfilter.CollectFromFixtures(clean)
		if err != nil {
			return model.HostSnapshot{}, "", err
		}
		nlSnap, err := netlink.CollectFromFixtures(clean)
		if err != nil {
			return model.HostSnapshot{}, "", err
		}
		ctrSnap, err := container.CollectFromFixtures(clean)
		if err != nil {
			return model.HostSnapshot{}, "", err
		}
		return model.HostSnapshot{
			Ruleset: rs, Ifaces: nlSnap.Ifaces, PolicyRules: nlSnap.PolicyRules, Routes: nlSnap.Routes,
			Sockets: nlSnap.Sockets, Conntrack: nlSnap.Conntrack, Networks: ctrSnap.Networks, Containers: ctrSnap.Containers,
		}, "fixtures", nil
	}

	rs, err := netfilter.Collect(ctx)
	if err != nil {
		return model.HostSnapshot{}, "", err
	}
	nlSnap, err := netlink.Collect(ctx)
	if err != nil {
		return model.HostSnapshot{}, "", err
	}
	ctrSnap, err := container.Collect(ctx)
	if err != nil {
		return model.HostSnapshot{}, "", err
	}
	return model.HostSnapshot{
		Ruleset: rs, Ifaces: nlSnap.Ifaces, PolicyRules: nlSnap.PolicyRules, Routes: nlSnap.Routes,
		Sockets: nlSnap.Sockets, Conntrack: nlSnap.Conntrack, Networks: ctrSnap.Networks, Containers: ctrSnap.Containers,
	}, "live", nil
}

func validateNoSymlinkPath(p string) error {
	clean := filepath.Clean(p)
	if info, err := os.Lstat(clean); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("path %q must not be a symlink", clean)
	}
	return nil
}

func isPermissionError(err error) bool {
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "permission denied") || strings.Contains(msg, "operation not permitted")
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "Emit machine-readable DiffReport JSON")
	failOn := fs.String("fail-on", "", "Exit 1 if remaining findings meet or exceed critical or high")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return 2
	}
	failSev, ok := parseFailOn(*failOn, stderr)
	if !ok {
		return 2
	}
	pos := fs.Args()
	if len(pos) != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: hoptruth diff [--json] [--fail-on=critical|high] <baseline.json> <fixed.json>")
		return 2
	}
	base, err := report.LoadReport(pos[0])
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error reading baseline: %v\n", err)
		return 2
	}
	target, err := report.LoadReport(pos[1])
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error reading target: %v\n", err)
		return 2
	}
	diff := report.ComputeDiff(&base, &target)
	if err := report.WriteDiff(stdout, &diff, *jsonOut); err != nil {
		_, _ = fmt.Fprintf(stderr, "error writing diff: %v\n", err)
		return 2
	}
	if failSev != "" && (exceedsSeverity(diff.Added, failSev) || exceedsSeverity(diff.Unchanged, failSev)) {
		return 1
	}
	return 0
}

func reorderFlagsFirst(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--fail-on" && i+1 < len(args):
			flags = append(flags, a, args[i+1])
			i++
		case strings.HasPrefix(a, "-"):
			flags = append(flags, a)
		default:
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func mergeL7Results(findings, l7Findings []model.Finding, probes []model.ProbeResult, stats *model.ReportStats) []model.Finding {
	findings = append(findings, l7Findings...)
	if findings == nil {
		findings = []model.Finding{}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := findings[i].Severity.Rank(), findings[j].Severity.Rank()
		return ri > rj || (ri == rj && findings[i].ID < findings[j].ID)
	})
	stats.ProbesRun = len(probes)
	stats.CriticalCount, stats.HighCount, stats.MediumCount, stats.LowCount, stats.InfoCount = 0, 0, 0, 0, 0
	for i := range findings {
		switch findings[i].Severity {
		case model.SeverityCritical:
			stats.CriticalCount++
		case model.SeverityHigh:
			stats.HighCount++
		case model.SeverityMedium:
			stats.MediumCount++
		case model.SeverityLow:
			stats.LowCount++
		case model.SeverityInfo:
			stats.InfoCount++
		}
	}
	return findings
}
