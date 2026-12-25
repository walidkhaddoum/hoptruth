// Package model defines the shared intermediate-representation (IR) types for hoptruth.
package model

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Severity represents finding severity levels ordered from INFO to CRITICAL.
type Severity string

// HookTag annotates an interface with special packet-processing hooks.
type HookTag string

// PolicyFamily identifies the Netfilter address family.
type PolicyFamily string

// HookPoint identifies a Netfilter hook stage.
type HookPoint string

// RuleAction identifies a normalized Netfilter rule verdict.
type RuleAction string

// Schema versions, severities, hook tags, and Netfilter IR enums.
const (
	ReportSchemaVersion              = "hoptruth.report/v1"
	DiffSchemaVersion                = "hoptruth.diff/v1"
	SeverityCritical    Severity     = "CRITICAL"
	SeverityHigh        Severity     = "HIGH"
	SeverityMedium      Severity     = "MEDIUM"
	SeverityLow         Severity     = "LOW"
	SeverityInfo        Severity     = "INFO"
	HookOpaqueEBPF      HookTag      = "OPAQUE_EBPF_HOOK"
	FamilyIP            PolicyFamily = "ip"
	FamilyIP6           PolicyFamily = "ip6"
	FamilyInet          PolicyFamily = "inet"
	HookPrerouting      HookPoint    = "prerouting"
	HookInput           HookPoint    = "input"
	HookForward         HookPoint    = "forward"
	HookOutput          HookPoint    = "output"
	HookPostrouting     HookPoint    = "postrouting"
	ActionAccept        RuleAction   = "accept"
	ActionDrop          RuleAction   = "drop"
	ActionReject        RuleAction   = "reject"
	ActionJump          RuleAction   = "jump"
	ActionReturn        RuleAction   = "return"
	ActionDNAT          RuleAction   = "dnat"
	ActionSNAT          RuleAction   = "snat"
	ActionMasquerade    RuleAction   = "masquerade"
	ActionLog           RuleAction   = "log"
	ActionContinue      RuleAction   = "continue"
)

var (
	severityRanks  = map[Severity]int{SeverityCritical: 4, SeverityHigh: 3, SeverityMedium: 2, SeverityLow: 1, SeverityInfo: 0}
	severityByName = map[string]Severity{"critical": SeverityCritical, "high": SeverityHigh, "medium": SeverityMedium, "low": SeverityLow, "info": SeverityInfo}
)

// Rank returns an integer ordering for severity comparison (-1 if unknown).
func (s Severity) Rank() int {
	if r, ok := severityRanks[s]; ok {
		return r
	}
	return -1
}

// ParseSeverity parses a case-insensitive severity flag string.
func ParseSeverity(v string) (Severity, error) {
	if sev, ok := severityByName[strings.ToLower(strings.TrimSpace(v))]; ok {
		return sev, nil
	}
	return "", fmt.Errorf("invalid severity %q (expected critical or high)", v)
}

// EBPFHook describes an attached XDP or tc eBPF program on an interface.
type EBPFHook struct {
	Kind      string `json:"kind"`
	Direction string `json:"direction"`
	ProgName  string `json:"prog_name,omitempty"`
	ProgID    uint32 `json:"prog_id,omitempty"`
}

// Iface represents a host network interface, addresses, rp_filter, and hooks.
type Iface struct {
	Index     int            `json:"index"`
	Name      string         `json:"name"`
	Flags     []string       `json:"flags,omitempty"`
	Addrs     []netip.Prefix `json:"addrs,omitempty"`
	RPFilter  int            `json:"rp_filter"`
	Hooks     []HookTag      `json:"hooks,omitempty"`
	EBPFHooks []EBPFHook     `json:"ebpf_hooks,omitempty"`
}

// PolicyRouteRule represents an `ip rule` policy-routing entry.
type PolicyRouteRule struct {
	Priority int          `json:"priority"`
	Family   string       `json:"family"`
	Src      netip.Prefix `json:"src,omitempty"`
	Dst      netip.Prefix `json:"dst,omitempty"`
	InIface  string       `json:"iif,omitempty"`
	OutIface string       `json:"oif,omitempty"`
	FWMark   uint32       `json:"fwmark,omitempty"`
	FWMask   uint32       `json:"fwmask,omitempty"`
	Invert   bool         `json:"invert,omitempty"`
	Table    string       `json:"table"`
}

// Route represents a kernel routing table entry.
type Route struct {
	Family   string       `json:"family"`
	Table    string       `json:"table"`
	Dst      netip.Prefix `json:"dst"`
	Gateway  netip.Addr   `json:"gateway,omitempty"`
	PrefSrc  netip.Addr   `json:"prefsrc,omitempty"`
	OutIface string       `json:"dev"`
	Type     string       `json:"type,omitempty"`
	Scope    string       `json:"scope,omitempty"`
	Metric   int          `json:"metric,omitempty"`
}

// ConntrackEntry represents an active Netfilter connection tracking flow.
type ConntrackEntry struct {
	Proto      string     `json:"proto"`
	State      string     `json:"state"`
	OrigSrc    netip.Addr `json:"orig_src"`
	OrigDst    netip.Addr `json:"orig_dst"`
	OrigSPort  uint16     `json:"orig_sport"`
	OrigDPort  uint16     `json:"orig_dport"`
	ReplySrc   netip.Addr `json:"reply_src"`
	ReplyDst   netip.Addr `json:"reply_dst"`
	ReplySPort uint16     `json:"reply_sport"`
	ReplyDPort uint16     `json:"reply_dport"`
	Assured    bool       `json:"assured,omitempty"`
}

// PortRange represents an inclusive L4 port range.
type PortRange struct {
	Start uint16 `json:"start"`
	End   uint16 `json:"end"`
}

// RuleNegation records inverted match criteria on a PolicyRule.
type RuleNegation struct {
	InIface  bool `json:"in_iface,omitempty"`
	OutIface bool `json:"out_iface,omitempty"`
	Src      bool `json:"src,omitempty"`
	Dst      bool `json:"dst,omitempty"`
	Proto    bool `json:"proto,omitempty"`
}

// ChainInfo describes a Netfilter chain and optional base hook metadata.
type ChainInfo struct {
	Backend  string       `json:"backend"`
	Family   PolicyFamily `json:"family"`
	Table    string       `json:"table"`
	Name     string       `json:"name"`
	Hook     HookPoint    `json:"hook,omitempty"`
	Priority int          `json:"priority"`
	Policy   RuleAction   `json:"policy,omitempty"`
}

// PolicyRule represents a normalized nftables or iptables/ip6tables rule.
type PolicyRule struct {
	Backend     string         `json:"backend"`
	Family      PolicyFamily   `json:"family"`
	Table       string         `json:"table"`
	Chain       string         `json:"chain"`
	Hook        HookPoint      `json:"hook,omitempty"`
	Priority    int            `json:"priority"`
	Order       int            `json:"order"`
	InIface     string         `json:"in_iface,omitempty"`
	OutIface    string         `json:"out_iface,omitempty"`
	SrcPrefixes []netip.Prefix `json:"src_prefixes,omitempty"`
	DstPrefixes []netip.Prefix `json:"dst_prefixes,omitempty"`
	Proto       string         `json:"proto,omitempty"`
	SrcPorts    []PortRange    `json:"src_ports,omitempty"`
	DstPorts    []PortRange    `json:"dst_ports,omitempty"`
	// OrigDstPorts matches the conntrack original destination port, i.e. the port before DNAT.
	OrigDstPorts []PortRange  `json:"orig_dst_ports,omitempty"`
	CTState      []string     `json:"ct_state,omitempty"`
	MatchSet     string       `json:"match_set,omitempty"`
	MatchSetDir  string       `json:"match_set_dir,omitempty"`
	Negated      RuleNegation `json:"negated,omitempty"`
	Action       RuleAction   `json:"action"`
	JumpTarget   string       `json:"jump_target,omitempty"`
	DNATAddr     netip.Addr   `json:"dnat_addr,omitempty"`
	DNATPort     uint16       `json:"dnat_port,omitempty"`
	Raw          string       `json:"raw,omitempty"`
}

// Ruleset holds unified Netfilter chains and rules.
type Ruleset struct {
	Chains []ChainInfo  `json:"chains"`
	Rules  []PolicyRule `json:"rules"`
}

// SocketBind represents a host or container-netns listening socket and owning process.
type SocketBind struct {
	Proto     string     `json:"proto"`
	LocalAddr netip.Addr `json:"local_addr"`
	LocalPort uint16     `json:"local_port"`
	State     string     `json:"state"`
	UID       uint32     `json:"uid"`
	Inode     uint64     `json:"inode"`
	PID       int        `json:"pid,omitempty"`
	Comm      string     `json:"comm,omitempty"`
	Cmdline   string     `json:"cmdline,omitempty"`
	NetNS     string     `json:"netns,omitempty"`
}

// Network describes a Docker or Podman network/bridge.
type Network struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Driver     string         `json:"driver"`
	BridgeName string         `json:"bridge_name,omitempty"`
	Subnets    []netip.Prefix `json:"subnets,omitempty"`
	Gateways   []netip.Addr   `json:"gateways,omitempty"`
	EnableICC  bool           `json:"enable_icc"`
	Internal   bool           `json:"internal"`
}

// PortBinding describes a published container port on the host.
type PortBinding struct {
	HostIP        netip.Addr `json:"host_ip"`
	HostPort      uint16     `json:"host_port"`
	ContainerPort uint16     `json:"container_port"`
	Proto         string     `json:"proto"`
}

// MountInfo describes a container filesystem or socket mount.
type MountInfo struct {
	Type        string `json:"type"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	RW          bool   `json:"rw"`
}

// ContainerNetEndpoint describes a container attachment to a network.
type ContainerNetEndpoint struct {
	NetworkID   string     `json:"network_id"`
	NetworkName string     `json:"network_name"`
	IP          netip.Addr `json:"ip"`
	PrefixLen   uint8      `json:"prefix_len"`
	Gateway     netip.Addr `json:"gateway,omitempty"`
}

// ContainerInfo captures security-relevant container runtime metadata.
type ContainerInfo struct {
	ID           string                 `json:"id"`
	Name         string                 `json:"name"`
	Image        string                 `json:"image"`
	Running      bool                   `json:"running"`
	PID          int                    `json:"pid,omitempty"`
	NetworkMode  string                 `json:"network_mode"`
	HostNetwork  bool                   `json:"host_network"`
	Privileged   bool                   `json:"privileged"`
	CapAdd       []string               `json:"cap_add,omitempty"`
	DockerSockRW bool                   `json:"docker_sock_rw"`
	DockerSockRO bool                   `json:"docker_sock_ro"`
	Mounts       []MountInfo            `json:"mounts,omitempty"`
	Ports        []PortBinding          `json:"ports,omitempty"`
	Endpoints    []ContainerNetEndpoint `json:"endpoints,omitempty"`
	Labels       map[string]string      `json:"labels,omitempty"`
}

// TraefikRouter holds extracted Traefik v2/v3 HTTP router configuration.
type TraefikRouter struct {
	Name         string   `json:"name"`
	Service      string   `json:"service"`
	Rule         string   `json:"rule"`
	Hosts        []string `json:"hosts,omitempty"`
	PathPrefixes []string `json:"path_prefixes,omitempty"`
	Middlewares  []string `json:"middlewares,omitempty"`
	EntryPoints  []string `json:"entrypoints,omitempty"`
	BackendPort  uint16   `json:"backend_port,omitempty"`
}

// ComposeService links a Compose service to its Traefik routers and addresses.
type ComposeService struct {
	Name        string          `json:"name"`
	Image       string          `json:"image,omitempty"`
	Ports       []PortBinding   `json:"ports,omitempty"`
	Networks    []string        `json:"networks,omitempty"`
	Routers     []TraefikRouter `json:"routers,omitempty"`
	BackendAddr netip.Addr      `json:"backend_addr,omitempty"`
	BackendPort uint16          `json:"backend_port,omitempty"`
	ProxyAddr   netip.Addr      `json:"proxy_addr,omitempty"`
	ProxyPort   uint16          `json:"proxy_port,omitempty"`
}

// Probe defines a single L7 differential HTTP probe request.
type Probe struct {
	ID          int               `json:"id"`
	Name        string            `json:"name"`
	Kind        string            `json:"kind"`
	ActiveOnly  bool              `json:"active_only"`
	ProxyURL    string            `json:"proxy_url"`
	BackendURL  string            `json:"backend_url,omitempty"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	Headers     map[string]string `json:"headers,omitempty"`
	BodyBytes   int               `json:"body_bytes,omitempty"`
	ServiceName string            `json:"service_name"`
	RouterName  string            `json:"router_name,omitempty"`
}

// ProbeResult captures the outcome of a differential L7 probe.
type ProbeResult struct {
	ProbeID          int    `json:"probe_id"`
	ProbeName        string `json:"probe_name"`
	ServiceName      string `json:"service_name"`
	RouterName       string `json:"router_name,omitempty"`
	ProxyStatus      int    `json:"proxy_status"`
	DirectStatus     int    `json:"direct_status,omitempty"`
	BaselineStatus   int    `json:"baseline_status,omitempty"`
	ProxyBodyLen     int    `json:"proxy_body_len"`
	DirectBodyLen    int    `json:"direct_body_len,omitempty"`
	ProxySimHash     uint64 `json:"proxy_simhash,omitempty"`
	BaselineSimHash  uint64 `json:"baseline_simhash,omitempty"`
	BypassDetected   bool   `json:"bypass_detected"`
	BaselineFiltered bool   `json:"baseline_filtered"`
	Evidence         string `json:"evidence"`
	Error            string `json:"error,omitempty"`
}

// Hop describes one step in a multi-layer network or privilege attack path.
type Hop struct {
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	Detail    string `json:"detail,omitempty"`
	Container string `json:"container,omitempty"`
	Iface     string `json:"iface,omitempty"`
	PID       int    `json:"pid,omitempty"`
}

// AttackPath represents a scored reachability path across layers.
type AttackPath struct {
	Hops            []Hop  `json:"hops"`
	BlastScore      int    `json:"blast_score"`
	Summary         string `json:"summary"`
	BypassedUFW     bool   `json:"bypassed_ufw,omitempty"`
	ReachesHostRoot bool   `json:"reaches_host_root,omitempty"`
}

// Finding represents a single actionable security or topology observation.
type Finding struct {
	ID              string       `json:"id"`
	RuleID          string       `json:"rule_id"`
	Category        string       `json:"category"`
	Severity        Severity     `json:"severity"`
	Title           string       `json:"title"`
	Target          string       `json:"target"`
	Proto           string       `json:"proto,omitempty"`
	DstPort         uint16       `json:"dst_port,omitempty"`
	SrcScope        string       `json:"src_scope,omitempty"`
	Path            *AttackPath  `json:"path,omitempty"`
	ProbeResult     *ProbeResult `json:"probe_result,omitempty"`
	BlastRadius     string       `json:"blast_radius,omitempty"`
	Remediation     string       `json:"remediation"`
	SnippetFirewall string       `json:"snippet_firewall,omitempty"`
	SnippetCompose  string       `json:"snippet_compose,omitempty"`
}

// ReportStats records scan timings and summary counts.
type ReportStats struct {
	SolveDurationMS int64 `json:"solve_duration_ms"`
	Bridges         int   `json:"bridges"`
	Sockets         int   `json:"sockets"`
	Containers      int   `json:"containers"`
	RulesEvaluated  int   `json:"rules_evaluated"`
	ProbesRun       int   `json:"probes_run"`
	CriticalCount   int   `json:"critical_count"`
	HighCount       int   `json:"high_count"`
	MediumCount     int   `json:"medium_count"`
	LowCount        int   `json:"low_count"`
	InfoCount       int   `json:"info_count"`
}

// Report is the top-level JSON output schema for `hoptruth scan --json`.
type Report struct {
	SchemaVersion string        `json:"schema_version"`
	ToolVersion   string        `json:"tool_version"`
	GeneratedAt   string        `json:"generated_at"`
	SourceMode    string        `json:"source_mode"`
	Stats         ReportStats   `json:"stats"`
	Findings      []Finding     `json:"findings"`
	Probes        []ProbeResult `json:"probes,omitempty"`
}

// DiffReport is the top-level output schema for `hoptruth diff`.
type DiffReport struct {
	SchemaVersion string    `json:"schema_version"`
	BaselineTime  string    `json:"baseline_time"`
	TargetTime    string    `json:"target_time"`
	Added         []Finding `json:"added"`
	Resolved      []Finding `json:"resolved"`
	Unchanged     []Finding `json:"unchanged"`
}

// ComputeFindingID produces a deterministic, restart-stable finding ID for `hoptruth diff`.
func ComputeFindingID(category, ruleID, srcScope, target, proto string, dstPort uint16, probeID int) string {
	key := strings.Join([]string{category, ruleID, srcScope, target, proto, strconv.Itoa(int(dstPort)), strconv.Itoa(probeID)}, "|")
	sum := sha256.Sum256([]byte(key))
	return fmt.Sprintf("ht-%x", sum[:8])
}

// HostSnapshot bundles collected host, netfilter, netlink, and container state.
type HostSnapshot struct {
	Ruleset     Ruleset           `json:"ruleset"`
	Ifaces      []Iface           `json:"ifaces"`
	PolicyRules []PolicyRouteRule `json:"policy_rules"`
	Routes      []Route           `json:"routes"`
	Sockets     []SocketBind      `json:"sockets"`
	Conntrack   []ConntrackEntry  `json:"conntrack"`
	Networks    []Network         `json:"networks"`
	Containers  []ContainerInfo   `json:"containers"`
	Services    []ComposeService  `json:"services,omitempty"`
}
