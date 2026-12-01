# Aquatic BitTorrent Tracker (Enhanced)

[**English**](README.md) | [中文](README-zh.md)

A high-performance open-source BitTorrent tracker based on
[aquatic](https://github.com/greatest-ape/aquatic), extended with the
production features we kept needing: banning, request filtering, auto-ban,
Prometheus metrics and multi-distro deployment tooling.

## Protocols

| Module | Protocol | Requirements |
|---|---|---|
| `aquatic_udp` | BitTorrent over UDP | Linux / Windows |
| `aquatic_http` | BitTorrent over HTTP (optional TLS) | Linux 5.8+ |
| `aquatic_ws` | WebTorrent over WebSocket (optional TLS) | Linux 5.8+ |

One binary contains all three; each runs as its own process.

## Core features

- Multithreaded design (glommio / io_uring for HTTP and WebSocket)
- All state in memory — no database
- IPv4 and IPv6, dual-stack listeners
- Info-hash allow/ban lists
- Prometheus metrics export
- Automated CI with full file-transfer tests

## Enhanced features (this fork)

| Feature | Summary |
|---|---|
| **IP banning** | Single IPs and CIDR ranges (IPv4/IPv6), inline comments, CRLF/BOM tolerant |
| **Client banning** | peer-id prefix blocklist for vampire clients (Thunder, QQ, BitComet…) |
| **Spoofed client detection** | peer-id format validation and peer-id/User-Agent mismatch checks (`off`/`warn`/`enforce`) |
| **Request filtering** | SQL injection, path traversal, crawler UA, missing UA, private IPs |
| **Auto-ban** | Tiered bans with escalation; vampire clients get fixed 1-day bans; **private/loopback sources are never banned** |
| **Connection protection** | TCP keepalive, per-worker connection cap, configurable socket buffers |
| **Hot reload** | `SIGUSR1` config/TLS, `SIGUSR2` ban lists — no restart |
| **Ops tooling** | systemd units, multi-distro kernel tuner (`deploy/tracker-tune.sh`), log rotation guidance |

## Quick start

```bash
# 1. Download from Releases
#    https://github.com/lj5645/tracker-enhanced/releases
#    Linux: aquatic-linux-x86_64    Windows: aquatic-windows-x86_64.exe (UDP only)

# 2. Runtime requirements (Linux): glibc >= 2.34 and, for HTTP/WS, kernel >= 5.8.
#    No extra shared libraries are needed (official builds exclude CPU pinning).

# 3. Generate a config and run one process per protocol
./aquatic-linux-x86_64 -p > config.toml
./aquatic-linux-x86_64 udp  -c config.toml
./aquatic-linux-x86_64 http -c config.toml
./aquatic-linux-x86_64 ws   -c config.toml
```

## Documentation

**All documentation lives in the [Wiki](https://github.com/lj5645/tracker-enhanced/wiki)**:

| Topic | English | 中文 |
|---|---|---|
| Overview & navigation | [Home](https://github.com/lj5645/tracker-enhanced/wiki/Home) | [首页](https://github.com/lj5645/tracker-enhanced/wiki/Home-zh) |
| Download, requirements, first run, troubleshooting | [Getting Started](https://github.com/lj5645/tracker-enhanced/wiki/Getting-Started) | [快速开始](https://github.com/lj5645/tracker-enhanced/wiki/Getting-Started-zh) |
| **Every configuration option** with defaults and examples | [Configuration](https://github.com/lj5645/tracker-enhanced/wiki/Configuration) | [配置说明](https://github.com/lj5645/tracker-enhanced/wiki/Configuration-zh) |
| Banning, filtering, auto-ban internals | [Features](https://github.com/lj5645/tracker-enhanced/wiki/Features) | [增强功能](https://github.com/lj5645/tracker-enhanced/wiki/Features-zh) |
| Prometheus + Grafana | [Monitoring](https://github.com/lj5645/tracker-enhanced/wiki/Monitoring) | [监控](https://github.com/lj5645/tracker-enhanced/wiki/Monitoring-zh) |
| Kernel tuning, NOTRACK, tuner script | [Performance Tuning](https://github.com/lj5645/tracker-enhanced/wiki/Performance-Tuning) | [性能调优](https://github.com/lj5645/tracker-enhanced/wiki/Performance-Tuning-zh) |
| systemd, upgrades, logs, backups | [Deployment](https://github.com/lj5645/tracker-enhanced/wiki/Deployment) | [部署](https://github.com/lj5645/tracker-enhanced/wiki/Deployment-zh) |
| Release history | [Changelog](https://github.com/lj5645/tracker-enhanced/wiki/Changelog) | [更新日志](https://github.com/lj5645/tracker-enhanced/wiki/Changelog-zh) |

## Repository layout

```
crates/          # tracker implementation (udp / http / ws / common / protocols)
deploy/          # systemd units and the multi-distro tuning script
docs/            # performance-tuning.md (detailed tuning rationale)
config/          # example config and ban lists
scripts/         # upstream dev/bench/smoke scripts
```

## License

Apache-2.0, same as the upstream project.

## Upstream

Fork of [greatest-ape/aquatic](https://github.com/greatest-ape/aquatic).
See the [changelog](https://github.com/lj5645/tracker-enhanced/wiki/Changelog)
for what this fork adds on top.
