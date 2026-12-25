#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${REPO_ROOT}/testdata/host-snapshot/live-lab"

# shellcheck source=test/harness/common.sh
source "${SCRIPT_DIR}/common.sh"

trap teardown_lab EXIT ERR INT

require_sudo_n "ip netns exec ${HT_NETNS}"
command -v jq >/dev/null 2>&1 || { echo "FAIL: jq is required" >&2; exit 1; }

"${SCRIPT_DIR}/up.sh"

# Generate one real lab conntrack entry inside ht-lab without touching external networks.
curl -s -m 2 http://10.200.1.2:8080/ >/dev/null || true

mkdir -p "${OUT_DIR}"

# 1. metadata.json
cat > "${OUT_DIR}/metadata.json" <<'EOF'
{
  "schema_version": "1",
  "scenario": "live-lab",
  "captured": true,
  "synthetic": false,
  "notes": "Captured from live ht-lab netns + hoptruth-lab Docker Compose stack; sanitized (no public IPs, real hostnames, or real MACs)"
}
EOF

# 2. nft.json, iptables-save.txt, ip6tables-save.txt (captured from isolated ht-lab netns)
run_sudo ip netns exec "${HT_NETNS}" nft -j list ruleset | jq '.' > "${OUT_DIR}/nft.json"
run_sudo ip netns exec "${HT_NETNS}" iptables-save > "${OUT_DIR}/iptables-save.txt"
run_sudo ip netns exec "${HT_NETNS}" ip6tables-save > "${OUT_DIR}/ip6tables-save.txt"

# 3. ip-rule.json and routes.json (captured from ht-lab netns; strip link-local fe80 MAC-derived routes if any? keep only non-MAC or sanitize fe80)
run_sudo ip netns exec "${HT_NETNS}" ip -j rule show | jq '.' > "${OUT_DIR}/ip-rule.json"
run_sudo ip netns exec "${HT_NETNS}" ip -j route show table all | jq '
  map(select((.dst // "") | startswith("fe80::") | not))
' > "${OUT_DIR}/routes.json"

# 4. addrs.json (captured from ht-lab netns; sanitize MAC addresses and EUI-64 fe80 addresses)
run_sudo ip netns exec "${HT_NETNS}" ip -j addr show | jq '
  to_entries | map(
    .key as $idx | .value |
    if .address? and .address != "00:00:00:00:00:00" then
      .address = ("02:00:00:00:00:" + (if ($idx + 1) < 10 then "0" else "" end) + (($idx + 1) | tostring))
    else . end |
    .addr_info = ((.addr_info // []) | map(select(.family == "inet" or .local == "::1")))
  )
' > "${OUT_DIR}/addrs.json"

# 5. links.json (captured from ht-lab netns + tc -j filter show; sanitize MAC addresses)
tc_veth1_ingress="$(run_sudo ip netns exec "${HT_NETNS}" tc -j filter show dev "${HT_VETH_NS}" ingress 2>/dev/null || echo '[]')"
tc_veth1_egress="$(run_sudo ip netns exec "${HT_NETNS}" tc -j filter show dev "${HT_VETH_NS}" egress 2>/dev/null || echo '[]')"
run_sudo ip netns exec "${HT_NETNS}" ip -j -d link show | jq \
  --argjson ing "${tc_veth1_ingress}" \
  --argjson egr "${tc_veth1_egress}" \
  --arg veth "${HT_VETH_NS}" '
  to_entries | map(
    .key as $idx | .value |
    if .address? and .address != "00:00:00:00:00:00" then
      .address = ("02:00:00:00:00:" + (if ($idx + 1) < 10 then "0" else "" end) + (($idx + 1) | tostring))
    else . end |
    if .ifname == $veth then
      . + {
        tc_filters: (
          ([$ing[]? | select(.options? != null or .kind? != null) | . + {direction: "ingress"}] +
           [$egr[]? | select(.options? != null or .kind? != null) | . + {direction: "egress"}])
        )
      }
    else . end
  )
' > "${OUT_DIR}/links.json"

# 6. /proc/net/{tcp,tcp6,udp,udp6} (captured from ht-lab-ctr + ht-lab; live lab sockets only)
run_sudo ip netns exec "${HT_CTR_NETNS}" cat /proc/net/tcp > "${OUT_DIR}/proc-net-tcp"
run_sudo ip netns exec "${HT_CTR_NETNS}" cat /proc/net/tcp6 > "${OUT_DIR}/proc-net-tcp6"
run_sudo ip netns exec "${HT_CTR_NETNS}" cat /proc/net/udp > "${OUT_DIR}/proc-net-udp"
run_sudo ip netns exec "${HT_CTR_NETNS}" cat /proc/net/udp6 > "${OUT_DIR}/proc-net-udp6"

# 7. pid-map.json (map captured ht-lab-ctr TCP listener inode to its real PID + comm)
ctr_pid="$(run_sudo ip netns pids "${HT_CTR_NETNS}" 2>/dev/null | head -n 1 || true)"
ctr_comm="python3"
if [[ -n "${ctr_pid}" && -r "/proc/${ctr_pid}/comm" ]]; then
  ctr_comm="$(cat "/proc/${ctr_pid}/comm" 2>/dev/null || echo "python3")"
fi
ctr_inode="$(awk 'NR>1 && $4=="0A" {print $10; exit}' "${OUT_DIR}/proc-net-tcp")"
if [[ -n "${ctr_pid}" && -n "${ctr_inode}" ]]; then
  jq -n --argjson inode "${ctr_inode}" --argjson pid "${ctr_pid}" --arg comm "${ctr_comm}" '
    [
      {
        inode: $inode,
        pid: $pid,
        comm: $comm,
        cmdline: "python3 -m http.server 8080",
        uid: 0
      }
    ]
  ' > "${OUT_DIR}/pid-map.json"
else
  echo '[]' > "${OUT_DIR}/pid-map.json"
fi

# 8. sysctl-rp_filter.json (captured from ht-lab netns)
rp_all="$(run_sudo ip netns exec "${HT_NETNS}" cat /proc/sys/net/ipv4/conf/all/rp_filter)"
rp_def="$(run_sudo ip netns exec "${HT_NETNS}" cat /proc/sys/net/ipv4/conf/default/rp_filter)"
rp_veth="$(run_sudo ip netns exec "${HT_NETNS}" cat "/proc/sys/net/ipv4/conf/${HT_VETH_NS}/rp_filter")"
rp_br="$(run_sudo ip netns exec "${HT_NETNS}" cat "/proc/sys/net/ipv4/conf/${HT_BR_NS}/rp_filter")"
jq -n \
  --argjson all "${rp_all}" \
  --argjson def "${rp_def}" \
  --argjson veth "${rp_veth}" \
  --argjson br "${rp_br}" \
  --arg veth_name "${HT_VETH_NS}" \
  --arg br_name "${HT_BR_NS}" \
  '{all: $all, default: $def, ($veth_name): $veth, ($br_name): $br}' > "${OUT_DIR}/sysctl-rp_filter.json"

# 9. conntrack.txt (captured inside ht-lab netns, fallback to filtered lab-subnet entries on host)
ct_out="$(run_sudo ip netns exec "${HT_NETNS}" conntrack -L 2>/dev/null || true)"
if [[ -z "${ct_out}" ]]; then
  ct_out="$(run_sudo conntrack -L 2>/dev/null | grep -E 'src=10\.200\.' || true)"
fi
printf '%s\n' "${ct_out}" | sed '/^$/d' > "${OUT_DIR}/conntrack.txt"

# 10. docker-info.json (captured via sudo -n docker info, sanitized ID/Name)
docker_cmd info --format '{{json .}}' | jq '{
  ID: "HTLAB-LIVE",
  Name: "ht-lab-host",
  ServerVersion: .ServerVersion,
  Driver: .Driver,
  SecurityOptions: .SecurityOptions
}' > "${OUT_DIR}/docker-info.json"

# 11. docker-networks.json (captured exclusively for hoptruth-lab networks ht-edge, ht-isolated-a, ht-isolated-b)
docker_cmd network inspect ht-edge ht-isolated-a ht-isolated-b | jq '
  map({
    Id,
    Name,
    Driver,
    Scope,
    Internal,
    EnableIPv6,
    IPAM,
    Options,
    Labels
  })
' > "${OUT_DIR}/docker-networks.json"

# 12. docker-containers.json (captured exclusively for hoptruth-lab containers; MACs and host paths sanitized)
docker_cmd inspect ht-traefik ht-whoami-protected ht-whoami-catchall ht-desync-backend ht-sock-exposed ht-isolated-peer | jq --arg root "${REPO_ROOT}" '
  map({
    Id,
    Name,
    State: {
      Running: .State.Running,
      Status: .State.Status,
      Pid: .State.Pid
    },
    Config: {
      ExposedPorts: .Config.ExposedPorts,
      Labels: ((.Config.Labels // {}) |
        if has("com.docker.compose.project.config_files") then .["com.docker.compose.project.config_files"] = "/opt/hoptruth/test/harness/docker-compose.yml" else . end |
        if has("com.docker.compose.project.working_dir") then .["com.docker.compose.project.working_dir"] = "/opt/hoptruth/test/harness" else . end)
    },
    HostConfig: {
      NetworkMode: .HostConfig.NetworkMode,
      Privileged: .HostConfig.Privileged,
      CapAdd: .HostConfig.CapAdd,
      CapDrop: .HostConfig.CapDrop,
      PortBindings: .HostConfig.PortBindings
    },
    Mounts: [(.Mounts // [])[] | {
      Type,
      Source: ((.Source // "") | if startswith($root) then ("/opt/hoptruth" + ltrimstr($root)) else . end),
      Destination,
      RW,
      Mode
    }],
    NetworkSettings: {
      Ports: .NetworkSettings.Ports,
      Networks: ((.NetworkSettings.Networks // {}) | with_entries(.value |= {
        NetworkID,
        IPAddress,
        IPPrefixLen,
        Gateway
      }))
    }
  })
' > "${OUT_DIR}/docker-containers.json"

echo "fixtures-capture: captured sanitized live-lab snapshot into ${OUT_DIR}"
