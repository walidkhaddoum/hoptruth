<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
    <img src="docs/logo.png" alt="Hoptruth logo: an orange line passing over a brick wall" width="320">
  </picture>
</p>

# Hoptruth

**Find the Docker ports your firewall isn't blocking.**

[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/platform-Linux-FCC624?logo=linux&logoColor=black)](#requirements)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

You block port 5432 in UFW, then run `docker run -p 5432:5432 postgres`. `ufw status` still says the port is blocked, but anyone who can reach your server can connect to it.

Docker forwards that traffic before UFW's rules get to see it. Hoptruth reads your real iptables, nftables, routing and Docker setup, works out what can be reached from outside, and shows the path and how to close it.

It's a single Linux binary with no agent or daemon, and it never changes your firewall.

## Try it without root

The repo includes a snapshot of a badly configured server:

```bash
git clone https://github.com/walidkhaddoum/hoptruth
cd hoptruth
make build-static
./bin/hoptruth scan --from-fixtures testdata/host-snapshot/vulnerable
```

```text
[CRITICAL] WAN (0.0.0.0/0) -> ht-dockersock (192.0.2.10:9000) -> /var/run/docker.sock (RW) -> Host Root
  Path: 0.0.0.0/0 -> eth0 -> PREROUTING (DNAT -> 172.28.0.11:80) -> FORWARD (FORWARD->DOCKER, DOCKER:accept) -> ...
  Blast Radius: /var/run/docker.sock mounted RW -> host root escalation
  Fix: Rebind "127.0.0.1:9000:80" and remove the /var/run/docker.sock mount in docker-compose.yml. ...
       iptables -I DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 9000 --ctdir ORIGINAL -j DROP

[HIGH    ] PREROUTING DNAT bypasses UFW INPUT on tcp/8080 -> 172.28.0.10:8080 (PID 4812, whoami)
```

Paths and fixes are shortened here.

## Scan your server

```bash
sudo ./bin/hoptruth scan
```

Add your Compose file to also test whether the login on your Traefik proxy can be skipped:

```bash
sudo ./bin/hoptruth scan --compose docker-compose.yml --html report.html
```

## What it finds

- **Firewall bypasses:** published Docker ports that UFW or your `INPUT` rules look like they block
- **Paths to root:** reachable containers with `docker.sock`, privileged mode, host networking or dangerous capabilities
- **Container-to-container access:** networks where one compromised container can reach the others
- **Proxy login bypasses:** 12 checks comparing Traefik's response with the app behind it
- **Blind spots:** interfaces with eBPF programs attached, which it can't analyze and tells you about

<details>
<summary>The 12 proxy checks</summary>

| # | Check |
| ---: | :--- |
| 1 | The app answers directly, without the proxy's login |
| 2 | Mixed-case hostname, as in CVE-2026-77560 (Tinyauth) |
| 3 | Spoofed identity headers such as `X-WEBAUTH-USER` |
| 4 | `X-Forwarded-For: 127.0.0.1` |
| 5 | `x-middleware-subrequest`, as in CVE-2025-29927 (Next.js) |
| 6 | `/..;/` in the path |
| 7 | Double URL encoding |
| 8 | Trailing slash |
| 9 | `X-Original-URL` and `X-Rewrite-URL` |
| 10 | Mismatched `X-Forwarded-Host` |
| 11 | HTTP/1.0 without a `Host` header |
| 12 | Request body over 1 MB. Only runs with `--active-probes` |

Checks 1 to 11 send `GET` requests. By default, only loopback and private addresses are contacted.

</details>

## Use it in CI

Save a snapshot of a server, then fail the build when something critical is exposed:

```bash
hoptruth scan --from-fixtures ./snapshot --fail-on critical --sarif hoptruth.sarif
```

The SARIF file works with GitHub code scanning. To check that a fix worked, compare two JSON reports:

```bash
hoptruth diff before.json after.json
```

The [architecture notes](docs/ARCHITECTURE.md#offline-snapshots) list the files a snapshot needs.

## Options

| Flag | What it does |
| :--- | :--- |
| `--compose <file>` | Read Traefik routes from a Compose file and run the proxy checks |
| `--json` | Print the report as JSON |
| `--html <file>` | Write a self-contained HTML report |
| `--sarif <file>` | Write a SARIF 2.1.0 report |
| `--fail-on <level>` | Exit with code 1 on `critical`, or on `high` and above |
| `--from-fixtures <dir>` | Scan a saved snapshot instead of this machine |
| `--active-probes` | Also run check 12 |
| `--allow-remote` | Let proxy checks contact public addresses |

## How is this different from ufw-docker?

[ufw-docker](https://github.com/chaifeng/ufw-docker) changes your UFW rules so they apply to Docker. Hoptruth changes nothing. It shows what's exposed now, including what an attacker could reach next, and you can run it again to confirm a fix worked. They work well together.

## Limitations

- Inbound paths are checked for IPv4 only.
- Firewall conditions it doesn't recognize, such as rate limits, are ignored. A rule that uses one may be treated as matching more traffic than it really does.
- Proxy checks support Traefik labels in Compose files, over plain HTTP.
- Suggested `DOCKER-USER` rules need Docker's iptables backend, and they're lost on reboot. Binding to `127.0.0.1` is the lasting fix.
- It can't see firewalls outside the server, such as cloud security groups.

A clean report isn't proof that a server is secure. For anything important, also scan it from another machine.

## Requirements

- Linux on amd64 or arm64
- Root for live scans, to read firewall rules and match ports to processes
- Go 1.27.5 or later to build

## Contributing

Bug reports are welcome, especially cases where Hoptruth gets a real server wrong. Remove public IP addresses and hostnames from any snapshot before you share it.

Run `make check` before opening a pull request. [How it works](docs/ARCHITECTURE.md) explains the design.

## License

[Apache 2.0](LICENSE)
