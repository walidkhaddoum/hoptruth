#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/harness/common.sh
source "${SCRIPT_DIR}/common.sh"

on_abort() {
  teardown_lab
}
trap on_abort EXIT ERR INT

require_sudo_n "ip netns add ${HT_NETNS}"
ensure_packages

# Idempotent pre-clean in case an earlier run left partial state.
teardown_lab
mkdir -p "${HT_STATE_DIR}"

# 1. Isolated network namespaces + veth pair + dummy tc clsact filter.
# Never modifies host ufw, host firewall, or host default routing.
run_sudo ip netns add "${HT_NETNS}"
run_sudo ip netns add "${HT_CTR_NETNS}"

run_sudo ip link add "${HT_VETH_HOST}" type veth peer name "${HT_VETH_NS}"
run_sudo ip link set "${HT_VETH_NS}" netns "${HT_NETNS}"

run_sudo ip addr add "${HT_HOST_CIDR}" dev "${HT_VETH_HOST}"
run_sudo ip link set "${HT_VETH_HOST}" up

# Dummy tc clsact ingress filter on host-side lab veth so host-netns scans observe OPAQUE_EBPF_HOOK.
run_sudo tc qdisc add dev "${HT_VETH_HOST}" clsact
run_sudo tc filter add dev "${HT_VETH_HOST}" ingress matchall action ok

run_sudo ip netns exec "${HT_NETNS}" ip link set lo up
run_sudo ip netns exec "${HT_NETNS}" ip addr add "${HT_NS_CIDR}" dev "${HT_VETH_NS}"
run_sudo ip netns exec "${HT_NETNS}" ip link set "${HT_VETH_NS}" up
run_sudo ip netns exec "${HT_NETNS}" ip link set "${HT_VETH_NS}" promisc off

# Internal bridge + simulated container netns so PREROUTING DNAT forwards past INPUT (UFW bypass).
run_sudo ip netns exec "${HT_NETNS}" ip link add "${HT_BR_NS}" type bridge
run_sudo ip netns exec "${HT_NETNS}" ip addr add "${HT_BR_CIDR}" dev "${HT_BR_NS}"
run_sudo ip netns exec "${HT_NETNS}" ip link set "${HT_BR_NS}" up

run_sudo ip netns exec "${HT_NETNS}" ip link add "${HT_CETH_NS}" type veth peer name "${HT_CETH_CTR}"
run_sudo ip netns exec "${HT_NETNS}" ip link set "${HT_CETH_NS}" master "${HT_BR_NS}"
run_sudo ip netns exec "${HT_NETNS}" ip link set "${HT_CETH_NS}" up
run_sudo ip netns exec "${HT_NETNS}" ip link set "${HT_CETH_CTR}" netns "${HT_CTR_NETNS}"

run_sudo ip netns exec "${HT_CTR_NETNS}" ip link set lo up
run_sudo ip netns exec "${HT_CTR_NETNS}" ip addr add "${HT_CTR_CIDR}" dev "${HT_CETH_CTR}"
run_sudo ip netns exec "${HT_CTR_NETNS}" ip link set "${HT_CETH_CTR}" up
run_sudo ip netns exec "${HT_CTR_NETNS}" ip route add default via "${HT_CTR_GW}"

# Enable forwarding strictly inside ht-lab netns.
run_sudo ip netns exec "${HT_NETNS}" sysctl -q -w net.ipv4.ip_forward=1

# Dummy tc clsact ingress filter inside netns to exercise OPAQUE_EBPF_HOOK detection.
run_sudo ip netns exec "${HT_NETNS}" tc qdisc add dev "${HT_VETH_NS}" clsact
run_sudo ip netns exec "${HT_NETNS}" tc filter add dev "${HT_VETH_NS}" ingress matchall action ok

# 2. Load UFW-style ruleset (ufw-user-input DENY :8080 + PREROUTING DNAT :8080) inside ht-lab only.
run_sudo ip netns exec "${HT_NETNS}" iptables-restore < "${SCRIPT_DIR}/ufw-netns-rules.v4"

# Start a self-exiting HTTP listener inside ht-lab-ctr on 10.200.2.2:8080.
if command -v python3 >/dev/null 2>&1; then
  run_sudo ip netns exec "${HT_CTR_NETNS}" python3 -c '
import http.server, os, socketserver, threading, time
def watch():
    while os.path.exists("/var/run/netns/ht-lab-ctr"):
        time.sleep(0.2)
    os._exit(0)
threading.Thread(target=watch, daemon=True).start()
class QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ht-lab-listener\n")
    def log_message(self, *args): pass
socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("10.200.2.2", 8080), QuietHandler) as httpd:
    httpd.serve_forever()
' >/dev/null 2>&1 &
fi

# 3. Docker multi-bridge + docker.sock RW + Traefik v3 compose lab (project hoptruth-lab).
DC_CMD="$(compose_cmd)"
if docker info >/dev/null 2>&1; then
  ${DC_CMD} -p "${HT_COMPOSE_PROJECT}" -f "${SCRIPT_DIR}/docker-compose.yml" up -d
else
  run_sudo ${DC_CMD} -p "${HT_COMPOSE_PROJECT}" -f "${SCRIPT_DIR}/docker-compose.yml" up -d
fi

# Setup succeeded; disarm EXIT trap so the lab remains active until down.sh.
trap - EXIT

# Wait briefly for Traefik routers and the netns DNAT listener so subsequent probes see ready state.
for _ in $(seq 1 30); do
  code_auth="$(curl -s -m 1 -o /dev/null -w '%{http_code}' -H 'Host: admin.hoptruth.local' http://127.0.0.1:18080/admin || true)"
  code_desync="$(curl -s -m 1 -o /dev/null -w '%{http_code}' -H 'Host: desync.hoptruth.local' -H 'X-WEBAUTH-USER: admin' http://127.0.0.1:18080/desync || true)"
  code_desync_direct="$(curl -s -m 1 -o /dev/null -w '%{http_code}' -H 'X-WEBAUTH-USER: admin' http://127.0.0.1:18082/desync || true)"
  code_all="$(curl -s -m 1 -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/ || true)"
  code_dnat="$(curl -s -m 1 -o /dev/null -w '%{http_code}' http://10.200.1.2:8080/ || true)"
  if [[ "$code_auth" == "401" && "$code_desync" == "401" && "$code_desync_direct" == "200" && "$code_all" == "200" && "$code_dnat" == "200" ]]; then
    break
  fi
  sleep 0.5
done

echo "harness-up: ht-lab netns and hoptruth-lab compose stack are up."
