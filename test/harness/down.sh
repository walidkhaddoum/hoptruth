#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/harness/common.sh
source "${SCRIPT_DIR}/common.sh"

teardown_lab
echo "harness-down: ht-* and hoptruth-lab resources removed."
