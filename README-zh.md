# Aquatic BitTorrent Tracker（增强版）

[English](README.md) | [**中文**](README-zh.md)

基于 [aquatic](https://github.com/greatest-ape/aquatic) 增强的高性能开源
BitTorrent Tracker，补齐了生产环境常用能力：封禁、请求过滤、自动封禁、
Prometheus 监控与多发行版部署工具。

## 协议支持

| 模块 | 协议 | 运行要求 |
|---|---|---|
| `aquatic_udp` | BitTorrent over UDP | Linux / Windows |
| `aquatic_http` | BitTorrent over HTTP（可选 TLS） | Linux 5.8+ |
| `aquatic_ws` | WebTorrent over WebSocket（可选 TLS） | Linux 5.8+ |

一个二进制包含三种协议，按进程分别启动。

## 核心特性

- 多线程设计（HTTP/WebSocket 基于 glommio / io_uring）
- 全部数据驻留内存，无需数据库
- IPv4 与 IPv6，双栈监听
- info hash 允许/禁止列表
- Prometheus 指标导出
- 自动化 CI 全流程文件传输测试

## 增强功能（本仓库）

| 功能 | 说明 |
|---|---|
| **IP 封禁** | 单 IP 与 CIDR 网段（IPv4/IPv6），支持行尾注释、CRLF/BOM |
| **客户端封禁** | 按 peer_id 前缀封禁吸血客户端（迅雷、QQ旋风、BitComet 等） |
| **伪装客户端检测** | peer_id 格式校验 + peer_id/UA 一致性校验（`off`/`warn`/`enforce`） |
| **请求过滤** | SQL 注入、路径遍历、爬虫 UA、缺失 UA、私网地址 |
| **自动封禁** | 分档 + 累进升级；吸血客户端固定封 1 天；**私网/回环地址永不封禁** |
| **连接保护** | TCP Keepalive、每 worker 连接上限、可配置 Socket 缓冲 |
| **热重载** | `SIGUSR1` 重载配置/TLS，`SIGUSR2` 重载封禁列表，无需重启 |
| **运维工具** | systemd 单元、多发行版内核调优脚本（`deploy/tracker-tune.sh`）、日志轮转方案 |

## 快速开始

```bash
# 1. 从 Releases 下载
#    https://github.com/lj5645/tracker-enhanced/releases
#    Linux: aquatic-linux-x86_64    Windows: aquatic-windows-x86_64.exe（仅 UDP）

# 2. 运行要求（Linux）：glibc >= 2.34；HTTP/WS 另需内核 >= 5.8
#    官方构建不含 CPU 绑定，无额外动态库依赖。

# 3. 生成配置并按协议启动
./aquatic-linux-x86_64 -p > config.toml
./aquatic-linux-x86_64 udp  -c config.toml
./aquatic-linux-x86_64 http -c config.toml
./aquatic-linux-x86_64 ws   -c config.toml
```

## 文档

**全部文档已迁移至 [Wiki](https://github.com/lj5645/tracker-enhanced/wiki)**：

| 主题 | 中文 | English |
|---|---|---|
| 项目概览与导航 | [首页](https://github.com/lj5645/tracker-enhanced/wiki/Home-zh) | [Home](https://github.com/lj5645/tracker-enhanced/wiki/Home) |
| 下载、环境要求、首次运行、故障排查 | [快速开始](https://github.com/lj5645/tracker-enhanced/wiki/Getting-Started-zh) | [Getting Started](https://github.com/lj5645/tracker-enhanced/wiki/Getting-Started) |
| **全部配置项**（含默认值与示例） | [配置说明](https://github.com/lj5645/tracker-enhanced/wiki/Configuration-zh) | [Configuration](https://github.com/lj5645/tracker-enhanced/wiki/Configuration) |
| 封禁、过滤、自动封禁原理 | [增强功能](https://github.com/lj5645/tracker-enhanced/wiki/Features-zh) | [Features](https://github.com/lj5645/tracker-enhanced/wiki/Features) |
| Prometheus + Grafana | [监控](https://github.com/lj5645/tracker-enhanced/wiki/Monitoring-zh) | [Monitoring](https://github.com/lj5645/tracker-enhanced/wiki/Monitoring) |
| 内核参数、NOTRACK、调优脚本 | [性能调优](https://github.com/lj5645/tracker-enhanced/wiki/Performance-Tuning-zh) | [Performance Tuning](https://github.com/lj5645/tracker-enhanced/wiki/Performance-Tuning) |
| systemd、升级、日志、备份 | [部署](https://github.com/lj5645/tracker-enhanced/wiki/Deployment-zh) | [Deployment](https://github.com/lj5645/tracker-enhanced/wiki/Deployment) |
| 版本历史 | [更新日志](https://github.com/lj5645/tracker-enhanced/wiki/Changelog-zh) | [Changelog](https://github.com/lj5645/tracker-enhanced/wiki/Changelog) |

## 仓库结构

```
crates/          # tracker 实现（udp / http / ws / common / 协议库）
deploy/          # systemd 单元与多发行版调优脚本
docs/            # performance-tuning.md（调优参数详解）
config/          # 示例配置与封禁列表
scripts/         # 上游开发/基准/冒烟脚本
```

## 许可证

Apache-2.0，与上游一致。

## 上游

Fork 自 [greatest-ape/aquatic](https://github.com/greatest-ape/aquatic)。
本仓库在上游基础上新增的内容见[更新日志](https://github.com/lj5645/tracker-enhanced/wiki/Changelog-zh)。
