#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/harness/common.sh
source "${SCRIPT_DIR}/common.sh"

failures=0

if ip netns list 2>/dev/null | awk '{print $1}' | grep -q '^ht-'; then
  echo "FAIL: leftover ht-* netns found:" >&2
  ip netns list | grep '^ht-' >&2
  failures=$((failures + 1))
fi

if ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d'@' -f1 | grep -q '^ht-'; then
  echo "FAIL: leftover ht-* host links found:" >&2
  ip -o link show | grep 'ht-' >&2
  failures=$((failures + 1))
fi

if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1 || sudo -n docker info >/dev/null 2>&1; then
    if docker_cmd ps -a --format '{{.Names}}' | grep -qE '^(ht-|hoptruth-lab)'; then
      echo "FAIL: leftover ht-/hoptruth-lab containers found:" >&2
      docker_cmd ps -a --format '{{.Names}}' | grep -E '^(ht-|hoptruth-lab)' >&2
      failures=$((failures + 1))
    fi
    if docker_cmd network ls --format '{{.Name}}' | grep -qE '^(ht-|hoptruth-lab)'; then
      echo "FAIL: leftover ht-/hoptruth-lab networks found:" >&2
      docker_cmd network ls --format '{{.Name}}' | grep -E '^(ht-|hoptruth-lab)' >&2
      failures=$((failures + 1))
    fi
  else
    echo "WARN: docker daemon unreachable without sudo; skipping docker container/network check."
  fi
fi

if sudo -n nft -v >/dev/null 2>&1; then
  if sudo -n nft list ruleset 2>/dev/null | grep -qE 'ht-veth|hoptruth-lab'; then
    echo "FAIL: leftover ht-veth/hoptruth-lab nftables rules found." >&2
    failures=$((failures + 1))
  fi
  if sudo -n iptables-save 2>/dev/null | grep -qE 'ht-veth|hoptruth-lab'; then
    echo "FAIL: leftover ht-veth/hoptruth-lab iptables rules found." >&2
    failures=$((failures + 1))
  fi
else
  echo "FAIL: sudo -n unavailable; cannot verify host nft/iptables stray rules." >&2
  failures=$((failures + 1))
fi

if [[ "$failures" -ne 0 ]]; then
  exit 1
fi

echo "harness-check-clean: OK (zero ht-* netns, veths, or hoptruth-lab containers/networks)."
