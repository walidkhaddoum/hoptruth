# Hoptruth Makefile
# Toolchain versions:
#   Go:            go1.27.5 (linux/amd64)
#   golangci-lint: v2.16.0
#   govulncheck:   v1.11.0
#   gosec:         v2.30.0

export PATH := $(HOME)/.local/go/bin:$(HOME)/go/bin:$(PATH)

SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

BIN_DIR := bin
BIN_AMD64 := $(BIN_DIR)/hoptruth
BIN_RELEASE_AMD64 := $(BIN_DIR)/hoptruth-linux-amd64
BIN_ARM64 := $(BIN_DIR)/hoptruth-linux-arm64
CMD_PKG := ./cmd/hoptruth
SARIF_FILE ?= $(BIN_DIR)/e2e.sarif
MAX_BIN_BYTES := 18000000
MAX_RSS_KB := 40960
MAX_SOLVE_NS := 200000000

.PHONY: all lint test race bench vuln gosec build-static size-check rss-check release \
        sarif-validate harness-up harness-down harness-check-clean fixtures fixtures-capture \
        lab-netns lab-docker lab-probes e2e-offline e2e-live check clean

all: check

lint:
	golangci-lint run ./...

test:
	go test -v ./...

race:
	go test -race ./...

bench:
	@out="$$(go test -run='^$$' -bench=. -benchmem ./...)"; \
	echo "$$out"; \
	if echo "$$out" | grep -q '^Benchmark'; then \
		echo "$$out" | awk -v max=$(MAX_SOLVE_NS) '/^Benchmark.*Solve/ { \
			for (i=1; i<=NF; i++) if ($$i == "ns/op" && $$(i-1)+0 >= max) { \
				printf "FAIL: %s took %.0f ns/op (budget < %d ns)\n", $$1, $$(i-1)+0, max; exit 1 \
			} \
		}'; \
	fi

vuln:
	govulncheck ./...

gosec:
	gosec -tests ./...

build-static:
	@mkdir -p $(BIN_DIR); \
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o $(BIN_AMD64) $(CMD_PKG); \
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags='-s -w' -o $(BIN_ARM64) $(CMD_PKG); \
	ls -lh $(BIN_AMD64) $(BIN_ARM64)

size-check:
	@for b in $(BIN_AMD64) $(BIN_ARM64); do \
		test -f "$$b" || { echo "FAIL: missing binary $$b (run make build-static)"; exit 1; }; \
		sz=$$(stat -c%s "$$b"); \
		echo "$$b: $$sz bytes (limit < $(MAX_BIN_BYTES))"; \
		if [[ "$$sz" -ge $(MAX_BIN_BYTES) ]]; then \
			echo "FAIL: $$b exceeds 18 MB static budget ($$sz >= $(MAX_BIN_BYTES))"; exit 1; \
		fi; \
		file_out="$$(file "$$b")"; \
		echo "$$file_out"; \
		if ! echo "$$file_out" | grep -qiE 'statically linked|static-pie linked'; then \
			echo "FAIL: $$b is not statically linked according to file(1)"; exit 1; \
		fi; \
	done; \
	ldd_out="$$(ldd $(BIN_AMD64) 2>&1 || true)"; \
	echo "ldd $(BIN_AMD64): $$ldd_out"; \
	if ! echo "$$ldd_out" | grep -qiE 'not a dynamic executable|statically linked'; then \
		echo "FAIL: $(BIN_AMD64) is dynamically linked"; exit 1; \
	fi

rss-check:
	@test -x $(BIN_AMD64) || { echo "FAIL: missing $(BIN_AMD64) (run make build-static)"; exit 1; }; \
	command -v /usr/bin/time >/dev/null 2>&1 || { echo "FAIL: /usr/bin/time not installed"; exit 1; }; \
	tmp_err="$$(mktemp)"; \
	trap 'rm -f "$$tmp_err"' EXIT; \
	set +e; \
	/usr/bin/time -v $(BIN_AMD64) scan --from-fixtures ./testdata/host-snapshot/vulnerable --compose ./testdata/host-snapshot/docker-compose.yml --json >/dev/null 2>"$$tmp_err"; \
	rc=$$?; \
	set -e; \
	if [[ "$$rc" -ne 0 && "$$rc" -ne 1 ]]; then \
		cat "$$tmp_err" >&2; exit "$$rc"; \
	fi; \
	rss=$$(awk -F: '/Maximum resident set size/ { gsub(/[^0-9]/, "", $$2); print $$2 }' "$$tmp_err"); \
	test -n "$$rss" || { echo "FAIL: could not parse Maximum resident set size"; cat "$$tmp_err" >&2; exit 1; }; \
	echo "Peak RSS: $${rss} KB (limit < $(MAX_RSS_KB) KB)"; \
	if [[ "$$rss" -ge $(MAX_RSS_KB) ]]; then \
		echo "FAIL: peak RSS $${rss} KB >= $(MAX_RSS_KB) KB"; exit 1; \
	fi

release: build-static size-check
	@cp $(BIN_AMD64) $(BIN_RELEASE_AMD64); \
	(cd $(BIN_DIR) && sha256sum hoptruth-linux-amd64 hoptruth-linux-arm64 > SHA256SUMS && sha256sum -c SHA256SUMS); \
	ls -lh $(BIN_RELEASE_AMD64) $(BIN_ARM64) $(BIN_DIR)/SHA256SUMS

sarif-validate:
	@if ! python3 -c 'import jsonschema' 2>/dev/null; then \
		sudo -n apt-get update -qq && sudo -n apt-get install -y python3-jsonschema; \
	fi; \
	if [[ ! -f "$(SARIF_FILE)" ]]; then \
		$(MAKE) build-static; \
		set +e; \
		$(BIN_AMD64) scan --from-fixtures ./testdata/host-snapshot/vulnerable --compose ./testdata/host-snapshot/docker-compose.yml --sarif $(SARIF_FILE) >/dev/null; \
		rc=$$?; \
		set -e; \
		if [[ "$$rc" -ne 0 && "$$rc" -ne 1 ]]; then exit "$$rc"; fi; \
	fi; \
	python3 -c 'import json, jsonschema, sys; schema=json.load(open("testdata/sarif-schema-2.1.0.json")); doc=json.load(open(sys.argv[1])); jsonschema.validate(instance=doc, schema=schema); print("sarif-validate: OK (" + sys.argv[1] + ")")' "$(SARIF_FILE)"

harness-up:
	./test/harness/up.sh

harness-down:
	./test/harness/down.sh

harness-check-clean:
	./test/harness/check-clean.sh

fixtures:
	go test -v ./test/fixtures/...

fixtures-capture:
	./test/harness/capture.sh

lab-netns:
	@set -euo pipefail; \
	cleanup() { $(MAKE) harness-down; }; \
	trap cleanup EXIT; \
	$(MAKE) harness-up; \
	$(MAKE) build-static; \
	time sudo -n ip netns exec ht-lab $(BIN_AMD64) scan --json > $(BIN_DIR)/lab-netns.json; \
	$(MAKE) harness-down; \
	trap - EXIT; \
	$(MAKE) harness-check-clean; \
	ls -lh $(BIN_DIR)/lab-netns.json

lab-docker:
	@set -euo pipefail; \
	cleanup() { $(MAKE) harness-down; }; \
	trap cleanup EXIT; \
	$(MAKE) harness-up; \
	$(MAKE) build-static; \
	sudo -n $(CURDIR)/$(BIN_AMD64) scan --json > $(BIN_DIR)/lab-docker.json; \
	jq -e '[.findings[] | select(.category == "lateral_icc" and (((.src_scope // "") | test("ht-isolated-a|ht-isolated-b")) or ((.path.summary // "") | test("ht-isolated-a|ht-isolated-b")) or ((.target // "") | test("ht-sock-exposed|ht-isolated-peer"))))] | length == 0' $(BIN_DIR)/lab-docker.json >/dev/null || { echo "FAIL: lab-docker lateral finding leaked on enable_icc=false network"; exit 1; }; \
	jq -e '[.findings[] | select(.category == "lateral_icc" and (((.src_scope // "") | test("ht-edge")) or ((.path.summary // "") | test("ht-edge|ht-whoami|ht-traefik"))))] | length >= 1' $(BIN_DIR)/lab-docker.json >/dev/null || { echo "FAIL: lab-docker missing lateral finding on enable_icc=true ht-edge network"; exit 1; }; \
	jq -e '[.findings[] | select(.severity == "CRITICAL" and .category == "docker_sock_exposure" and (((.target // "") | test("ht-sock-exposed")) or ((.path.summary // "") | test("ht-sock-exposed|9000"))))] | length >= 1' $(BIN_DIR)/lab-docker.json >/dev/null || { echo "FAIL: lab-docker missing CRITICAL finding for 0.0.0.0:9000 + RW docker.sock"; exit 1; }; \
	jq -e '[.findings[] | select(.category == "opaque_ebpf" and (((.title // "") | test("OPAQUE_EBPF_HOOK")) or ((.target // "") | test("ht-veth0"))))] | length >= 1' $(BIN_DIR)/lab-docker.json >/dev/null || { echo "FAIL: lab-docker missing host-netns OPAQUE_EBPF_HOOK finding"; exit 1; }; \
	jq -e '.stats.solve_duration_ms < 200' $(BIN_DIR)/lab-docker.json >/dev/null || { echo "FAIL: lab-docker solve_duration_ms >= 200"; exit 1; }; \
	$(MAKE) harness-down; \
	trap - EXIT; \
	$(MAKE) harness-check-clean; \
	echo "lab-docker: PASS"

lab-probes:
	@set -euo pipefail; \
	cleanup() { $(MAKE) harness-down; }; \
	trap cleanup EXIT; \
	$(MAKE) harness-up; \
	$(MAKE) build-static; \
	sudo -n $(CURDIR)/$(BIN_AMD64) scan --compose test/harness/docker-compose.yml --json > $(BIN_DIR)/lab-probes.json; \
	jq -e '[.findings[] | select(.category == "l7_auth_desync" and .probe_result.probe_id == 1 and (((.target // "") | test("ht-whoami-protected")) or ((.probe_result.service_name // "") == "ht-whoami-protected")))] | length >= 1' $(BIN_DIR)/lab-probes.json >/dev/null || { echo "FAIL: lab-probes missing probe #1 finding for ht-whoami-protected"; exit 1; }; \
	jq -e '[.findings[] | select(.category == "l7_auth_desync" and .probe_result.probe_id == 3 and (((.target // "") | test("ht-desync-backend")) or ((.probe_result.service_name // "") == "ht-desync-backend")))] | length >= 1' $(BIN_DIR)/lab-probes.json >/dev/null || { echo "FAIL: lab-probes missing probe #3 desync finding for ht-desync-backend"; exit 1; }; \
	jq -e '[.findings[] | select(.category == "l7_auth_desync" and (((.target // "") | test("ht-catchall|ht-whoami-catchall")) or ((.probe_result.service_name // "") | test("ht-whoami-catchall")) or ((.probe_result.router_name // "") | test("ht-catchall"))))] | length == 0' $(BIN_DIR)/lab-probes.json >/dev/null || { echo "FAIL: lab-probes false positive probe finding attributed to catch-all"; exit 1; }; \
	jq -e '[.probes[]? | select(.probe_id == 12 and ((.error // "") | test("skip|refus|active-probes"; "i")))] | length >= 1' $(BIN_DIR)/lab-probes.json >/dev/null || { echo "FAIL: lab-probes probe #12 not recorded as skipped/refused without --active-probes"; exit 1; }; \
	jq -e '[.findings[] | select(.probe_result?.probe_id == 12)] | length == 0' $(BIN_DIR)/lab-probes.json >/dev/null || { echo "FAIL: lab-probes probe #12 emitted finding without --active-probes"; exit 1; }; \
	sudo -n $(CURDIR)/$(BIN_AMD64) scan --compose test/harness/docker-compose.yml --active-probes --json > $(BIN_DIR)/lab-probes-active.json; \
	jq -e '[.probes[]? | select(.probe_id == 12 and (((.error // "") | test("skip|refus"; "i")) | not) and ((.service_name // "") | test("^ht-")))] | length >= 1' $(BIN_DIR)/lab-probes-active.json >/dev/null || { echo "FAIL: lab-probes probe #12 did not execute against lab target with --active-probes"; exit 1; }; \
	$(MAKE) harness-down; \
	trap - EXIT; \
	$(MAKE) harness-check-clean; \
	echo "lab-probes: PASS"

e2e-offline:
	@set -euo pipefail; \
	$(MAKE) build-static; \
	set +e; \
	$(BIN_AMD64) scan --from-fixtures ./testdata/host-snapshot/vulnerable --compose ./testdata/host-snapshot/docker-compose.yml --fail-on=critical >/dev/null; \
	rc=$$?; \
	set -e; \
	if [[ "$$rc" -ne 1 ]]; then echo "FAIL: e2e-offline --fail-on=critical expected exit 1, got $$rc"; exit 1; fi; \
	$(BIN_AMD64) scan --from-fixtures ./testdata/host-snapshot/vulnerable --compose ./testdata/host-snapshot/docker-compose.yml --sarif $(BIN_DIR)/e2e.sarif --html $(BIN_DIR)/e2e.html --json > $(BIN_DIR)/baseline.json; \
	test -s $(BIN_DIR)/e2e.sarif || { echo "FAIL: missing/empty $(BIN_DIR)/e2e.sarif"; exit 1; }; \
	test -s $(BIN_DIR)/e2e.html || { echo "FAIL: missing/empty $(BIN_DIR)/e2e.html"; exit 1; }; \
	if grep -qiE '(src|href)[[:space:]]*=[[:space:]]*["'\'']?https?://' $(BIN_DIR)/e2e.html; then \
		echo "FAIL: e2e.html references external http(s) URL"; exit 1; \
	fi; \
	$(MAKE) sarif-validate SARIF_FILE=$(BIN_DIR)/e2e.sarif; \
	$(BIN_AMD64) scan --from-fixtures ./testdata/host-snapshot/hardened --compose ./testdata/host-snapshot/docker-compose.yml --json > $(BIN_DIR)/fixed.json; \
	jq -e '.stats.critical_count == 0' $(BIN_DIR)/fixed.json >/dev/null || { echo "FAIL: hardened fixture still has critical findings"; exit 1; }; \
	$(BIN_AMD64) diff $(BIN_DIR)/baseline.json $(BIN_DIR)/fixed.json > $(BIN_DIR)/diff-offline.txt; \
	echo "e2e-offline: PASS"

e2e-live: e2e-offline
	@set -euo pipefail; \
	cleanup() { $(MAKE) harness-down; }; \
	trap cleanup EXIT; \
	$(MAKE) harness-up; \
	$(MAKE) build-static; \
	sudo -n $(CURDIR)/$(BIN_AMD64) scan --compose test/harness/docker-compose.yml --json > $(BIN_DIR)/live-baseline.json; \
	jq -e '[.findings[] | select(.severity == "CRITICAL" and (((.snippet_compose // "") | test("127\\.0\\.0\\.1|docker\\.sock")) or ((.remediation // "") | test("127\\.0\\.0\\.1|docker\\.sock"))))] | length >= 1' $(BIN_DIR)/live-baseline.json >/dev/null || { echo "FAIL: e2e-live live CRITICAL missing compose remediation"; exit 1; }; \
	if docker info >/dev/null 2>&1; then \
		docker compose -p hoptruth-lab -f test/harness/docker-compose.yml -f test/harness/docker-compose.fixed.yml up -d --force-recreate ht-sock-exposed; \
	else \
		sudo -n docker compose -p hoptruth-lab -f test/harness/docker-compose.yml -f test/harness/docker-compose.fixed.yml up -d --force-recreate ht-sock-exposed; \
	fi; \
	sudo -n $(CURDIR)/$(BIN_AMD64) scan --compose test/harness/docker-compose.yml --json > $(BIN_DIR)/live-fixed.json; \
	jq -e '.stats.critical_count == 0' $(BIN_DIR)/live-fixed.json >/dev/null || { echo "FAIL: e2e-live live-fixed still has critical findings"; exit 1; }; \
	$(BIN_AMD64) diff $(BIN_DIR)/live-baseline.json $(BIN_DIR)/live-fixed.json > $(BIN_DIR)/diff-live.txt; \
	command -v /usr/bin/time >/dev/null 2>&1 || { echo "FAIL: /usr/bin/time not installed"; exit 1; }; \
	tmp_err="$$(mktemp)"; \
	trap 'rm -f "$$tmp_err"; $(MAKE) harness-down' EXIT; \
	/usr/bin/time -v sudo -n $(CURDIR)/$(BIN_AMD64) scan --compose test/harness/docker-compose.yml --json >/dev/null 2>"$$tmp_err"; \
	rss=$$(awk -F: '/Maximum resident set size/ { gsub(/[^0-9]/, "", $$2); print $$2 }' "$$tmp_err"); \
	rm -f "$$tmp_err"; \
	test -n "$$rss" || { echo "FAIL: could not parse live Maximum resident set size"; exit 1; }; \
	echo "Live full-scan peak RSS: $${rss} KB (limit < $(MAX_RSS_KB) KB)"; \
	if [[ "$$rss" -ge $(MAX_RSS_KB) ]]; then echo "FAIL: live peak RSS $${rss} KB >= $(MAX_RSS_KB) KB"; exit 1; fi; \
	$(MAKE) harness-down; \
	trap - EXIT; \
	$(MAKE) harness-check-clean; \
	echo "e2e-live: PASS"

check: lint test vuln bench build-static size-check

clean:
	rm -rf $(BIN_DIR) *.sarif report.html baseline.json fixed.json coverage.out
