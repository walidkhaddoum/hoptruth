#!/usr/bin/env bash
# Shared helpers and resource names for the Hoptruth verification lab.
# Every kernel/network/container resource is prefixed ht- or uses project hoptruth-lab.

HT_NETNS="ht-lab"
HT_CTR_NETNS="ht-lab-ctr"
HT_VETH_HOST="ht-veth0"
HT_VETH_NS="ht-veth1"
HT_BR_NS="ht-br0"
HT_CETH_NS="ht-ceth0"
HT_CETH_CTR="ht-ceth1"
HT_HOST_CIDR="10.200.1.1/24"
HT_NS_CIDR="10.200.1.2/24"
HT_BR_CIDR="10.200.2.1/24"
HT_CTR_CIDR="10.200.2.2/24"
HT_CTR_IP="10.200.2.2"
HT_CTR_GW="10.200.2.1"
HT_NS_IP="10.200.1.2"
HT_COMPOSE_PROJECT="hoptruth-lab"
HT_HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HT_STATE_DIR="/tmp/hoptruth-lab-state"

require_sudo_n() {
  if ! sudo -n ip -V >/dev/null 2>&1; then
    echo "@coordinator [blocked] sudo: sudo -n $*" >&2
    return 1
  fi
}

run_sudo() {
  sudo -n "$@"
}

compose_cmd() {
  if command -v docker-compose >/dev/null 2>&1; then
    echo "docker-compose"
  elif docker compose version >/dev/null 2>&1; then
    echo "docker compose"
  else
    return 1
  fi
}

docker_cmd() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  else
    sudo -n docker "$@"
  fi
}

ensure_packages() {
  local missing=()
  command -v docker >/dev/null 2>&1 || missing+=("docker.io")
  if ! command -v docker-compose >/dev/null 2>&1 && ! docker compose version >/dev/null 2>&1; then
    missing+=("docker-compose")
  fi
  command -v conntrack >/dev/null 2>&1 || missing+=("conntrack")
  command -v nft >/dev/null 2>&1 || missing+=("nftables")
  command -v ip >/dev/null 2>&1 || missing+=("iproute2")
  command -v iptables-restore >/dev/null 2>&1 || missing+=("iptables")
  command -v /usr/bin/time >/dev/null 2>&1 || missing+=("time")

  if [[ ${#missing[@]} -gt 0 ]]; then
    require_sudo_n "apt-get install -y ${missing[*]}"
    run_sudo apt-get update -qq
    run_sudo apt-get install -y "${missing[@]}"
  fi
}

teardown_lab() {
  set +e

  if command -v docker >/dev/null 2>&1; then
    local dc
    dc="$(compose_cmd 2>/dev/null || true)"
    if [[ -n "$dc" ]]; then
      if docker info >/dev/null 2>&1; then
        $dc -p "${HT_COMPOSE_PROJECT}" -f "${HT_HARNESS_DIR}/docker-compose.yml" down -v --remove-orphans 2>/dev/null || true
      else
        sudo -n $dc -p "${HT_COMPOSE_PROJECT}" -f "${HT_HARNESS_DIR}/docker-compose.yml" down -v --remove-orphans 2>/dev/null || true
      fi
    fi
    for cid in $(docker_cmd ps -aq --filter "name=ht-" 2>/dev/null || true); do
      docker_cmd rm -f "$cid" >/dev/null 2>&1 || true
    done
    for net in $(docker_cmd network ls --format '{{.Name}}' 2>/dev/null | grep -E '^(ht-|hoptruth-lab)' || true); do
      docker_cmd network rm "$net" >/dev/null 2>&1 || true
    done
  fi

  if sudo -n ip -V >/dev/null 2>&1; then
    for ns in "${HT_CTR_NETNS}" "${HT_NETNS}"; do
      if sudo -n ip netns list 2>/dev/null | awk '{print $1}' | grep -qx "${ns}"; then
        # Removing the netns signals the self-watching listener to exit cleanly.
        sudo -n ip netns del "${ns}" 2>/dev/null || true
      fi
    done
    if ip link show "${HT_VETH_HOST}" >/dev/null 2>&1; then
      sudo -n ip link del "${HT_VETH_HOST}" 2>/dev/null || true
    fi
  fi

  rm -rf "${HT_STATE_DIR}"
}
