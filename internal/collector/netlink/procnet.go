package netlink

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

const (
	maxProcFileBytes  = 16 << 20
	maxProcScanLine   = 64 << 10
	maxProcNetEntries = 200000
)

// ErrInputTooLarge is returned when a /proc or fixture input exceeds safety bounds.
var ErrInputTooLarge = errors.New("netlink input exceeds maximum allowed size")

// ParseProcNet parses Linux `/proc/net/{tcp,tcp6,udp,udp6,raw}` tables.
func ParseProcNet(r io.Reader, proto, netns string) ([]model.SocketBind, error) {
	sc := bufio.NewScanner(io.LimitReader(r, maxProcFileBytes+1))
	sc.Buffer(make([]byte, 0, 4096), maxProcScanLine)
	var out []model.SocketBind
	var totalBytes int64
	for i := 0; sc.Scan(); i++ {
		line := sc.Text()
		if totalBytes += int64(len(line)) + 1; totalBytes > maxProcFileBytes {
			return nil, ErrInputTooLarge
		}
		f := strings.Fields(line)
		if i == 0 || len(f) < 10 {
			continue
		}
		st := ""
		if f[3] == "0A" {
			st = "LISTEN"
		} else if f[3] == "07" && (strings.HasPrefix(proto, "udp") || proto == "raw") {
			st = "CLOSE"
		}
		if addr, port, ok := parseHexAddrPort(f[1]); st != "" && ok {
			uid, _ := strconv.ParseUint(f[7], 10, 32)
			inode, _ := strconv.ParseUint(f[9], 10, 64)
			out = append(out, model.SocketBind{Proto: proto, LocalAddr: addr, LocalPort: port, State: st, UID: uint32(uid), Inode: inode, NetNS: netns})
			if len(out) > maxProcNetEntries {
				return nil, ErrInputTooLarge
			}
		}
	}
	return out, sc.Err()
}

func parseHexAddrPort(s string) (netip.Addr, uint16, bool) {
	ipHex, portHex, ok := strings.Cut(s, ":")
	portVal, err := strconv.ParseUint(portHex, 16, 16)
	raw, err2 := hex.DecodeString(ipHex)
	if !ok || err != nil || err2 != nil {
		return netip.Addr{}, 0, false
	}
	if len(raw) == 4 {
		return netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]}), uint16(portVal), true
	}
	if len(raw) == 16 {
		var b [16]byte
		for i := 0; i+3 < 16 && i+3 < len(raw); i += 4 {
			b[i], b[i+1], b[i+2], b[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		return netip.AddrFrom16(b).Unmap(), uint16(portVal), true
	}
	return netip.Addr{}, 0, false
}

type pidMeta struct {
	pid           int
	comm, cmdline string
}

func collectLiveSockets(procRoot string) ([]model.SocketBind, error) {
	selfNS, _ := os.Readlink(filepath.Join(procRoot, "self", "ns", "net"))
	names, err := readDirNames(procRoot)
	if err != nil {
		return nil, err
	}
	seenNS, wanted, inodePID := make(map[string]struct{}), make(map[uint64]struct{}), make(map[uint64]pidMeta)
	var sockets []model.SocketBind
	addNS := func(netDir, nsKey string) error {
		if _, dup := seenNS[nsKey]; nsKey == "" || dup {
			return nil
		}
		tag := nsKey
		if nsKey == selfNS {
			tag = ""
		}
		if ok, err := readNetNSSockets(netDir, tag, &sockets, wanted); err != nil {
			return err
		} else if ok {
			seenNS[nsKey] = struct{}{}
		}
		return nil
	}
	if err := addNS(filepath.Join(procRoot, "self", "net"), selfNS); err != nil {
		return nil, err
	}
	for _, name := range names {
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 {
			continue
		}
		pidDir := filepath.Join(procRoot, name)
		if ns, err := os.Readlink(filepath.Join(pidDir, "ns", "net")); err == nil {
			if err := addNS(filepath.Join(pidDir, "net"), ns); err != nil {
				return nil, err
			}
		}
		scanPIDFDs(pidDir, pid, wanted, inodePID)
	}
	for i := range sockets {
		if m, ok := inodePID[sockets[i].Inode]; ok {
			sockets[i].PID, sockets[i].Comm, sockets[i].Cmdline = m.pid, m.comm, m.cmdline
		}
	}
	return sockets, nil
}

func readNetNSSockets(netDir, netnsTag string, out *[]model.SocketBind, wanted map[uint64]struct{}) (bool, error) {
	anyRead := false
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6", "raw"} {
		f, err := os.Open(filepath.Join(netDir, proto)) // #nosec G304 -- reading /proc/<pid>/net/* tables.
		if err != nil {
			continue
		}
		binds, err := ParseProcNet(f, proto, netnsTag)
		_ = f.Close()
		if errors.Is(err, ErrInputTooLarge) {
			return false, err
		}
		if err != nil {
			continue
		}
		anyRead = true
		for i := range binds {
			if binds[i].Inode > 0 {
				wanted[binds[i].Inode] = struct{}{}
			}
			*out = append(*out, binds[i])
		}
	}
	return anyRead, nil
}

func scanPIDFDs(pidDir string, pid int, wanted map[uint64]struct{}, inodePID map[uint64]pidMeta) {
	fdDir := filepath.Join(pidDir, "fd")
	fds, err := readDirNames(fdDir)
	if err != nil {
		return
	}
	var meta *pidMeta
	for _, fd := range fds {
		target, err := os.Readlink(filepath.Join(fdDir, fd))
		if err != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
			continue
		}
		inode, err := strconv.ParseUint(target[8:len(target)-1], 10, 64)
		if _, ok := wanted[inode]; err != nil || !ok || inodePID[inode].pid != 0 {
			continue
		}
		if meta == nil {
			meta = &pidMeta{pid: pid, comm: strings.TrimSpace(string(readProcSmall(filepath.Join(pidDir, "comm"), 256))), cmdline: strings.TrimSpace(string(bytes.ReplaceAll(readProcSmall(filepath.Join(pidDir, "cmdline"), 4096), []byte{0}, []byte{' '})))}
		}
		inodePID[inode] = *meta
	}
}

func readProcSmall(path string, limit int64) []byte {
	f, err := os.Open(path) // #nosec G304 -- reading /proc/<pid>/{comm,cmdline}.
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	b, _ := io.ReadAll(io.LimitReader(f, limit))
	return b
}

func readDirNames(dir string) ([]string, error) {
	d, err := os.Open(dir) // #nosec G304 -- reading /proc directory.
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	return d.Readdirnames(-1)
}
