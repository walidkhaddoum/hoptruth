# Architecture

Hoptruth takes a read-only snapshot of the host, simulates a new inbound packet against it, and reports the ones that arrive somewhere they shouldn't.

```text
collector/netfilter ─┐
collector/netlink   ─┼─> model.HostSnapshot ─> solver/trie ─┐
collector/container ─┘            │                          ├─> report
topology/compose ─────────────────┴────────> prober/l7 ──────┘
```

| Package | Job |
| :--- | :--- |
| `cmd/hoptruth` | Flags, exit codes, and the only place packages are wired together |
| `internal/model` | Shared types. Standard library only |
| `internal/collector/netfilter` | Parses `nft -j list ruleset`, `iptables-save` and `ip6tables-save` |
| `internal/collector/netlink` | Routes, `ip rule`, addresses, `rp_filter`, tc/XDP hooks, conntrack, sockets and their PIDs |
| `internal/collector/container` | Docker/Podman API over the Unix socket: networks, ports, mounts, capabilities |
| `internal/topology/compose` | Reads Compose services and Traefik labels |
| `internal/solver/trie` | Simulates packets and scores the paths it finds |
| `internal/prober/l7` | Compares proxy and backend HTTP responses |
| `internal/report` | CLI, JSON, SARIF, HTML, diffs and suggested fixes |

Everything except `cmd` depends only on `internal/model`, never on a sibling package.

## How a packet is evaluated

For each external interface and each candidate port:

1. **`rp_filter`**: drop the packet if strict mode would reject its source.
2. **`PREROUTING`**: apply DNAT. The original port is remembered, because `--ctorigdstport` rules match on it later.
3. **Routing**: walk `ip rule`, then the longest matching route.
4. **`INPUT`** if the destination is the host, **`FORWARD`** if it is anything else. Jumps are followed up to 16 levels, with cycle detection.
5. **Listener**: match the final address and port to a socket, PID and container.

When a packet was DNATed, the solver also asks what `INPUT` would have done with the original. If `INPUT` would have dropped it, the finding is marked as a firewall bypass.

Only new connections count, so a rule limited to `ESTABLISHED,RELATED` never makes a port reachable.

On hosts using `iptables-nft`, the same rules appear in both `iptables-save` and `nft`. The `iptables-save` copy wins, and native nftables tables are kept alongside it.

### Containers reaching containers

Pairs of containers are tested through `FORWARD` using their bridge interfaces, respecting `enable_icc` and Docker's isolation chains. Ordinary pairs are reported once per network. A pair gets its own finding only when the destination could lead to host access.

## Scoring

| Factor | Points |
| :--- | ---: |
| Reachable from the internet | 40 |
| Reachable from a private network | 20 |
| Skips an `INPUT` rule that would have dropped it | 20 |
| `docker.sock` mounted read-write | 50 |
| `docker.sock` mounted read-only | 25 |
| Privileged or host network | 40 |
| Dangerous capability, such as `SYS_ADMIN` | 25 |
| Proxy login bypass confirmed | 35 |

80 and above is critical, 55 high, 30 medium, 15 low. Scores are capped at 100.

## Suggested firewall rules

`FORWARD` runs after DNAT, so a packet sent to published port 9000 may already say port 80 by the time `DOCKER-USER` sees it. Suggested rules therefore match conntrack's original destination port:

```bash
iptables -I DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 9000 --ctdir ORIGINAL -j DROP
```

They are inserted rather than appended, since the chain may end in `RETURN`. `TestSuggestedFirewallRuleClosesOnlyItsFinding` applies each suggestion to a snapshot, scans again, and checks that exactly one finding disappears.

## Safety

The tool usually runs as root and reads data that containers can influence.

- Collectors run fixed commands with a timeout and never go through a shell.
- Every read is size-limited: rulesets, Docker responses, `/proc` tables and HTTP bodies.
- Compose files are checked for nesting depth and alias count before decoding.
- Probe addresses are validated after DNS resolution, immediately before connecting. Link-local and cloud metadata addresses are always refused.
- Redirects are recorded, not followed.
- Input and output paths that are symlinks are rejected.
- HTML reports use `html/template` and load nothing from the network.

## Offline snapshots

`--from-fixtures` reads a directory of saved command output. `testdata/host-snapshot/` holds three examples: `vulnerable`, `hardened` and `live-lab`.

| File | Source |
| :--- | :--- |
| `nft.json` | `nft -j list ruleset` |
| `iptables-save.txt`, `ip6tables-save.txt` | the commands of the same name |
| `ip-rule.json`, `routes.json`, `addrs.json` | `ip -j rule`, `ip -j route show table all`, `ip -j addr` |
| `links.json` | `ip -j -d link show`, with an optional `tc_filters` array per link |
| `proc-net-{tcp,tcp6,udp,udp6}` | `/proc/net/*` |
| `pid-map.json` | socket inode to PID and command |
| `sysctl-rp_filter.json` | `rp_filter` per interface |
| `conntrack.txt` | `/proc/net/nf_conntrack` |
| `docker-{info,networks,containers}.json` | Docker API responses |
| `metadata.json` | where the snapshot came from |

`test/harness/capture.sh` shows how each file is produced.

## Tests

```bash
make check         # lint, tests, vulnerability scan, benchmarks, static build
make e2e-offline   # full CLI run against the saved snapshots
make e2e-live      # builds a real Docker + Traefik lab; needs root
```
