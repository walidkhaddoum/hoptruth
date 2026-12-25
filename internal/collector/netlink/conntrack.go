package netlink

import (
	"bufio"
	"cmp"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"

	ct "github.com/ti-mo/conntrack"
	"github.com/walidkhaddoum/hoptruth/internal/model"
)

const (
	maxConntrackBytes   = 64 << 20
	maxConntrackEntries = 100000
)

var (
	tcpStateNames = map[uint8]string{1: "SYN_SENT", 2: "SYN_RECV", 3: "ESTABLISHED", 4: "FIN_WAIT", 5: "CLOSE_WAIT", 6: "LAST_ACK", 7: "TIME_WAIT", 8: "CLOSE", 9: "LISTEN"}
	ctProtoNames  = map[uint8]string{6: "tcp", 17: "udp", 1: "icmp", 58: "icmpv6"}
)

func collectConntrack() []model.ConntrackEntry {
	if c, err := ct.Dial(nil); err == nil {
		flows, dumpErr := c.Dump(nil)
		_ = c.Close()
		if dumpErr == nil {
			out := make([]model.ConntrackEntry, 0, min(len(flows), maxConntrackEntries))
			for i := range min(len(flows), maxConntrackEntries) {
				fl, st := &flows[i], ""
				if fl.ProtoInfo.TCP != nil {
					st = tcpStateNames[fl.ProtoInfo.TCP.State]
				}
				out = append(out, model.ConntrackEntry{
					Proto: cmp.Or(ctProtoNames[fl.TupleOrig.Proto.Protocol], strconv.Itoa(int(fl.TupleOrig.Proto.Protocol))), State: st,
					OrigSrc: fl.TupleOrig.IP.SourceAddress.Unmap(), OrigDst: fl.TupleOrig.IP.DestinationAddress.Unmap(),
					OrigSPort: fl.TupleOrig.Proto.SourcePort, OrigDPort: fl.TupleOrig.Proto.DestinationPort,
					ReplySrc: fl.TupleReply.IP.SourceAddress.Unmap(), ReplyDst: fl.TupleReply.IP.DestinationAddress.Unmap(),
					ReplySPort: fl.TupleReply.Proto.SourcePort, ReplyDPort: fl.TupleReply.Proto.DestinationPort, Assured: fl.Status.Assured(),
				})
			}
			return out
		}
	}
	if f, err := os.Open("/proc/net/nf_conntrack"); err == nil {
		defer func() { _ = f.Close() }()
		entries, _ := ParseConntrackText(f)
		return entries
	}
	return nil
}

// ParseConntrackText parses `/proc/net/nf_conntrack` or `conntrack -L` text with strict line/entry caps.
func ParseConntrackText(r io.Reader) ([]model.ConntrackEntry, error) {
	sc := bufio.NewScanner(io.LimitReader(r, maxConntrackBytes+1))
	sc.Buffer(make([]byte, 0, 4096), maxProcScanLine)
	var out []model.ConntrackEntry
	var totalBytes int64
	for sc.Scan() {
		line := sc.Text()
		if totalBytes += int64(len(line)) + 1; totalBytes > maxConntrackBytes {
			return nil, ErrInputTooLarge
		}
		f := strings.Fields(line)
		if len(f) < 6 || ((f[0] == "ipv4" || f[0] == "ipv6") && len(f) < 8) {
			continue
		}
		proto := f[0]
		if proto == "ipv4" || proto == "ipv6" {
			proto = f[2]
		}
		e, seen := model.ConntrackEntry{Proto: proto}, [4]bool{}
		for _, tok := range f {
			if tok == "[ASSURED]" {
				e.Assured = true
				continue
			}
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				if e.State == "" && len(tok) >= 3 && tok == strings.ToUpper(tok) && tok[0] >= 'A' && tok[0] <= 'Z' {
					e.State = tok
				}
				continue
			}
			if a, err := netip.ParseAddr(v); err == nil && k == "src" {
				assignPair(&e.OrigSrc, &e.ReplySrc, &seen[0], a)
			} else if err == nil && k == "dst" {
				assignPair(&e.OrigDst, &e.ReplyDst, &seen[1], a)
			} else if p, err := strconv.ParseUint(v, 10, 16); err == nil && k == "sport" {
				assignPair(&e.OrigSPort, &e.ReplySPort, &seen[2], uint16(p))
			} else if err == nil && k == "dport" {
				assignPair(&e.OrigDPort, &e.ReplyDPort, &seen[3], uint16(p))
			}
		}
		if e.OrigSrc.IsValid() {
			out = append(out, e)
			if len(out) > maxConntrackEntries {
				return nil, ErrInputTooLarge
			}
		}
	}
	return out, sc.Err()
}

func assignPair[T any](orig, reply *T, seen *bool, v T) {
	if !*seen {
		*orig, *seen = v, true
	} else {
		*reply = v
	}
}
