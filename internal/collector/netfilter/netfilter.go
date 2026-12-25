// Package netfilter collects and normalizes nftables and iptables/ip6tables rulesets.
package netfilter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

// MaxRulesetBytes caps live command stdout and fixture reads at 16 MiB.
const MaxRulesetBytes = 16 << 20

// ErrOutputTooLarge is returned when ruleset input exceeds MaxRulesetBytes.
var ErrOutputTooLarge = errors.New("netfilter output exceeds maximum allowed size")

var trustedDirs = []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"}

type commandRunner func(ctx context.Context, bin string, argv []string) ([]byte, error)

// Collect reads live nftables, iptables-save, and ip6tables-save rulesets.
func Collect(ctx context.Context) (model.Ruleset, error) {
	return collectLive(ctx, runFixedCommand, trustedDirs)
}

func collectLive(ctx context.Context, runner commandRunner, dirs []string) (model.Ruleset, error) {
	cmds := []struct {
		name string
		argv []string
	}{{"iptables-save", nil}, {"ip6tables-save", nil}, {"nft", []string{"-j", "list", "ruleset"}}}
	var raw [3][]byte
	var errs []error
	ran := 0
	for i, c := range cmds {
		bin, err := resolveTrustedBinary(c.name, dirs)
		if err != nil {
			continue
		}
		ran++
		if raw[i], err = runner(ctx, bin, c.argv); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.name, err))
		}
	}
	if ran == 0 {
		return model.Ruleset{}, errors.New("no nft or iptables-save binaries found in trusted system paths")
	}
	if len(errs) == ran {
		return model.Ruleset{}, errors.Join(errs...)
	}
	return parseAndMerge(raw[0], raw[1], raw[2])
}

// CollectFromFixtures loads and merges rulesets from an offline snapshot directory.
func CollectFromFixtures(dir string) (model.Ruleset, error) {
	cleanRoot := filepath.Clean(dir)
	if info, err := os.Lstat(cleanRoot); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return model.Ruleset{}, fmt.Errorf("fixture dir %q must be an existing non-symlink directory", cleanRoot)
	}
	var raw [3][]byte
	for i, f := range []string{"iptables-save.txt", "ip6tables-save.txt", "nft.json"} {
		b, err := readBoundedFixtureFile(cleanRoot, f)
		if err != nil {
			return model.Ruleset{}, fmt.Errorf("%s: %w", f, err)
		}
		raw[i] = b
	}
	return parseAndMerge(raw[0], raw[1], raw[2])
}

func parseAndMerge(b4, b6, bn []byte) (model.Ruleset, error) {
	var rs [3]model.Ruleset
	var err error
	if len(b4) > 0 {
		rs[0], err = ParseIPTablesSave(bytes.NewReader(b4), "iptables", model.FamilyIP)
	}
	if err == nil && len(b6) > 0 {
		rs[1], err = ParseIPTablesSave(bytes.NewReader(b6), "ip6tables", model.FamilyIP6)
	}
	if err == nil && len(bn) > 0 {
		rs[2], err = ParseNFTJSON(bytes.NewReader(bn))
	}
	if err != nil {
		return model.Ruleset{}, err
	}
	return MergeRulesets(rs[0], rs[1], rs[2]), nil
}

func resolveTrustedBinary(name string, dirs []string) (string, error) {
	if strings.ContainsRune(name, filepath.Separator) {
		return "", fmt.Errorf("invalid binary name %q", name)
	}
	for _, dir := range dirs {
		cand := filepath.Join(dir, name)
		info, err := os.Lstat(cand)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := filepath.EvalSymlinks(cand)
			if err != nil || !slices.Contains(dirs, filepath.Dir(filepath.Clean(target))) {
				continue
			}
			if info, err = os.Lstat(target); err != nil {
				continue
			}
		}
		if isTrustedFileMode(info.Mode()) {
			return cand, nil
		}
	}
	return "", fmt.Errorf("trusted binary %q not found", name)
}

func isTrustedFileMode(m os.FileMode) bool {
	return m.IsRegular() && m.Perm()&0o002 == 0 && m&(os.ModeSetuid|os.ModeSetgid) == 0
}

func runFixedCommand(ctx context.Context, bin string, argv []string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// #nosec G204 -- bin is resolved from fixed trusted system directories and argv is constant.
	cmd := exec.CommandContext(cctx, bin, argv...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	data, readErr := readLimited(stdout, MaxRulesetBytes)
	if waitErr := cmd.Wait(); readErr != nil {
		return nil, readErr
	} else if waitErr != nil {
		return nil, fmt.Errorf("%w: %s", waitErr, strings.TrimSpace(stderr.String()))
	}
	return data, nil
}

func readBoundedFixtureFile(root, name string) ([]byte, error) {
	if strings.Contains(name, "..") || filepath.IsAbs(name) {
		return nil, fmt.Errorf("invalid fixture filename %q", name)
	}
	target := filepath.Join(root, name)
	if rel, err := filepath.Rel(root, target); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("fixture path %q escapes root", target)
	}
	if info, err := os.Lstat(target); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("fixture file %q must be a regular non-symlink file", target)
	}
	f, err := os.DirFS(root).Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return readLimited(f, MaxRulesetBytes)
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil && int64(len(data)) > limit {
		return nil, ErrOutputTooLarge
	}
	return data, err
}

// MergeRulesets combines iptables-save, ip6tables-save, and nft rulesets,
// keeping iptables-save authoritative for xtables-managed (family, table, chain) tuples.
func MergeRulesets(ipt4, ipt6, nftRS model.Ruleset) model.Ruleset {
	type chainKey struct {
		family       model.PolicyFamily
		table, chain string
	}
	xtChains, seenChains := make(map[chainKey]struct{}), make(map[string]struct{})
	var out model.Ruleset
	addChain := func(c model.ChainInfo) {
		k := string(c.Family) + "|" + c.Backend + "|" + c.Table + "|" + c.Name
		if _, ok := seenChains[k]; !ok {
			seenChains[k] = struct{}{}
			out.Chains = append(out.Chains, c)
		}
	}
	for _, rs := range []model.Ruleset{ipt4, ipt6} {
		for _, c := range rs.Chains {
			addChain(c)
		}
		for i := range rs.Rules {
			r := rs.Rules[i]
			xtChains[chainKey{r.Family, r.Table, r.Chain}] = struct{}{}
			out.Rules = append(out.Rules, r)
		}
	}
	for _, c := range nftRS.Chains {
		if _, ok := xtChains[chainKey{c.Family, c.Table, c.Name}]; !ok {
			addChain(c)
		}
	}
	for i := range nftRS.Rules {
		r := nftRS.Rules[i]
		if _, ok := xtChains[chainKey{r.Family, r.Table, r.Chain}]; !ok {
			out.Rules = append(out.Rules, r)
		}
	}
	return out
}
