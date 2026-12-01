# 更新日志

## v1.5.21

### 构建：官方 Release 不再编译 CPU 绑定（cpu-pinning）功能

- **原因**：`cpu-pinning` 通过 pkg-config **动态链接 `libhwloc.so.15`**，导致所有
  部署（即使从不开启该功能）都必须在系统里安装 hwloc 库，否则启动即报
  `error while loading shared libraries: libhwloc.so.15: cannot open shared
  object file`。这是"换台机器跑不起来"的隐藏门槛之一
- **改动**：发布构建的 features 中去掉 `cpu-pinning`（`udp,http,ws,prometheus,mimalloc`）
- **影响**：
  - 二进制**除 glibc 外不再依赖任何额外动态库**，下载即用
  - 配置项 `[http.cpu_pinning]` 仍然存在于配置解析中，但该功能**未被编译**，
    设置 `active = true` 不会生效（也不会报错）
  - 需要 CPU 绑定的用户请自行编译：`--features cpu-pinning`（编译时需
    `libhwloc-dev`）
- **发布页与 README 已明确标注**"本版本未编译 CPU 绑定功能"，并补充了：
  - glibc ≥ 2.35 要求
  - HTTP / WebSocket 需要内核 ≥ 5.8（io_uring，UDP 不受限）
  - 容器内需放开 seccomp（`--security-opt seccomp=unconfined`）

## v1.5.20

### 构建：Linux 二进制改用 Debian 11 基线，提升跨发行版兼容性

- **现象**：在其它服务器（glibc 较低）运行 release 二进制时报
  `./aquatic-linux-x86_64: /lib/x86_64-linux-gnu/libc.so.6: version
  'GLIBC_2.38' not found`，进程无法启动
- **原因**：release 在 `ubuntu-24.04`（glibc 2.39）上编译，产物带上
  `GLIBC_2.38` 符号版本要求
- **修复**：Linux 构建改在 `debian:bullseye` 容器内完成（glibc 2.31），
  runner 仍为 ubuntu-24.04（glommio 0.9 的内置 liburing 无法在更新的
  26.04 内核头文件上编译）
- **兼容范围**：Debian 11+、Ubuntu 20.04+、Alibaba Cloud Linux 3、
  CentOS Stream 8/9 等（glibc ≥ 2.31）；CentOS 7（glibc 2.17）仍不支持
- 验证方法：`objdump -T aquatic-linux-x86_64 | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1`

## v1.5.19

### 修复：私网封禁的恢复路径缺口

- **背景**：v1.5.18 让 `record_violation` 不再封禁私网地址，但
  `parse_client_ban_lines`（重启时恢复 `client-ban-ips.txt` 的临时封禁）
  仍会**原样恢复**旧版本写入的私网条目——实测中一条 v1.5.17 时代写入的
  `127.0.0.1` 封禁在每次重启后复活
- **修复**：恢复解析时跳过私网/回环/链路本地地址，旧条目不再跨重启存续；
  配套单元测试 `client_ban_restore_skips_private_addresses`

## v1.5.18

### 修复：自动封禁不再封禁私有 / 回环 / 链路本地地址

- **生产事故**（2026-11-10）：家用宽带下的服务器启用 hairpin NAT 后，内网
  所有客户端经公网域名访问 tracker 时，源 IP 都变成**路由器地址**
  （`192.168.66.254`）。该地址因一次 SQL 注入误判（v1.5.17 修复的 peer_id
  随机 `--` 问题）被**永久封禁**，导致全内网 tracker 不可用，客户端报
  `IP banned`
- **修复**：`record_violation` 开头直接跳过私有地址——
  - IPv4：`10/8`、`172.16/12`、`192.168/16`、`127/8`、`169.254/16`
  - IPv6：`::1`、`fc00::/7`（unique local）、`fe80::/10`（link local）
- 理由：私网源地址只可能来自内网直连、hairpin NAT 或上游代理，封一个等于
  封整个内网；恶意公网客户端的封禁逻辑不受影响
- 测试同步：既有用例的封禁目标改用 RFC 5737 公网测试段
  （`203.0.113.0/24`、`198.51.100.0/24`），新增
  `private_sources_are_never_banned` 覆盖 8 类私网地址

## v1.5.17

### 修复：SQL 注入 / 路径遍历过滤器误伤正常客户端（"Request filtered"）

- **现象**：客户端（qBittorrent、vmsBt 等）偶尔收到
  `failure reason: Request filtered`，过一段时间又恢复正常
- **根因**：`is_sql_injection` / `is_path_traversal` 对**整个 URI（含
  info_hash 与 peer_id 的原始值）**做模式匹配。这两个参数是 20 字节
  随机/二进制数据（URL 编码），本身就可能包含 `--`、`/*`、`%2e%2e`、
  `..%2f` 等字节序列——例如 peer_id `-qB5240-!68mu--xmH-w` 中的 `--`
  被当作 SQL 注释直接拒绝。按随机分布估算，正常客户端每几十次 announce
  就会被误杀一次
- **修复**：新增 `uri_without_opaque_params`——检查时跳过 `info_hash`、
  `peer_id`、`key` 三个不透明参数的值（零分配，路径名与参数名仍参与
  检查）；路径部分与其余参数（含自定义参数）依旧完整检查，真实 SQL
  注入与路径遍历仍会被拦截
- 单元测试覆盖：peer_id/info_hash 内含 `--`、`union select`、`..%2f`
  时放行；路径中的 `../../etc/passwd` 与非不透明参数中的 `union select`
  仍然拒绝

## v1.5.16

### 补齐 WS 协议的完成下载计数（与 HTTP/UDP 对齐）

- **现状梳理**：三个协议的 scrape 都带 `downloaded`/`completed` 字段
  （下载完成次数），但实现程度不同——HTTP 内部有计数（v1.5.15 修复了序列化
  写死 0 的问题）；UDP 一直返回真实值；**WS 此前完全没有实现**
  （`TorrentData` 无计数字段，scrape 里 `downloaded: 0, // No implementation
  planned`）
- **本次**：WS 的 `TorrentData` 增加 `completed_count`，在
  `insert_or_update_peer` 中收到 `event=completed` 时累加（与 HTTP/UDP
  语义一致，同 torrent 重复的 completed 事件也计数），scrape 响应返回真实值
- 该计数为内存累计，进程重启后从 0 开始（与 HTTP/UDP 相同）

## v1.5.15

### 修复：HTTP scrape 响应的 downloaded 字段恒为 0

- **现象**：BT 客户端在对 HTTP tracker 做 scrape 时，"下载完成次数"
  （downloaded / completed）永远显示 0，而 UDP tracker 能看到
- **根因**：`ScrapeStatistics` 内部统计是正确的——`peer_map.completed_count`
  在收到 `event=completed` 的 announce 时累加，`scrape_statistics()` 也正确
  填充了 `downloaded` 字段；但手写的 `ScrapeResponse::write_bytes`
  把该字段序列化成了字面量 0（`b"e10:downloadedi0e10:incompletei"`），
  内部数值从未被写出
- **修复**：序列化时使用 `statistics.downloaded` 的真实值
- 影响：HTTP scrape 响应现在返回真实的累计完成次数（内存计数，
  进程重启后从 0 开始重新累计）；UDP scrape 一直正常

## v1.5.14

### 修复：记录上限改为自动扩容，彻底根治静默失效

- **v1.5.12 的修复不彻底**：仅在恢复时一次性扩容
  `max(原上限, 恢复数) + 100,000`，但封禁增速随规模增长（实测约
  100,000+ 条/天），headroom 一到两天即耗尽，记录表再次涨满，
  自动封禁再次对新 IP 静默失效（11-02 生产复现，告警上限值已从
  100,000 涨到 340,362）
- **根治**：容量保护改为**自动扩容**——记录表满时上限翻倍
  （`max_records *= 2`）并继续正常追踪新违规，同时打 WARN 说明扩容
  与当前内存占用；仅在达到绝对硬上限 `HARD_MAX_RECORDS = 2,000,000`
  （约 400 MB 内存）时才真正丢弃新违规并告警
- 事件计数器等指标不受影响；恢复时扩容逻辑保持不变

## v1.5.13

### HTTP 收发字节指标（补齐流量面板）

- 新增 `aquatic_rx_bytes{worker_index}`（counter）：HTTP 每次从 socket 读入
  字节后累计；`aquatic_tx_bytes{worker_index}`（counter）：正常响应按写出
  字节数、Bad Request 响应按固定长度累计
- 指标名与 UDP 侧对齐（此前仅 UDP 统计收发字节，`aquatic_rx/tx_bytes` 在
  HTTP 不存在），Grafana 流量面板可直接按 job 出 UDP/TCP 两条线
- HTTP 的 rx 统计包含畸形请求字节（在读入点累计）；tx 覆盖正常响应与
  Bad Request
- 仅编译 `metrics` feature 时存在

## v1.5.12

### 修复：恢复的客户端封禁会挤爆记录上限，导致自动封禁静默失效

- **严重**：`load_client_bans()` 把 `client-ban-ips.txt` 的记录恢复进内存
  记录表，但 `max_records` 硬编码为 100,000。一旦恢复的封禁数量达到上限
  （本次事故：107,000 条），`record_violation` 的容量保护会**拒绝追踪任何
  新 IP 的违规**——爬虫、SQL 注入、非标 peer_id 的封禁全部静默失效，仅剩
  已在名单内的 IP 会被拒绝。仅日志中以 60 秒一条的 WARN 提示
  （`auto-ban: record limit (100000 IPs) reached`），极易被当作正常噪音忽略
- **修复**：`load_client_bans()` 恢复完成后自动扩容记录上限至
  `max(原上限, 恢复数量) + 100,000`，保证始终有追踪新违规的空间；
  扩容写入 info 日志
- 触发条件：客户端封禁数量随运行时间累积超过 10 万（本例约 30 小时高流量
  运行即达到）；首次达峰发生在重启恢复时，运行中则表现为封禁事件逐渐停止
- 建议部署了 v1.5.9+ 且启用了客户端封禁的实例尽快升级

### 新增

- `aquatic_auto_bans_total{reason, tier}`（counter）与
  `aquatic_auto_ban_active{kind}`（gauge）两个 Prometheus 指标
  （详见 v1.5.11），供仪表盘分别统计封禁原因与当前生效数量

## v1.5.11

### 自动封禁指标导出

- 新增 Prometheus 指标，用于在 Grafana 上分别统计封禁数据：
  - `aquatic_auto_bans_total{reason, tier}`（counter）：每次自动封禁事件 +1，
    `reason` 为 `sql_injection` / `path_traversal` / `crawler` /
    `missing_user_agent` / `client_banned` / `private_ip` /
    `non_standard_peer_id` / `peer_id_user_agent_mismatch`
  - `aquatic_auto_ban_active{kind}`（gauge）：当前生效中的封禁数量，
    `kind` 为 `temporary`（临时）或 `permanent`（永久），随每轮清理刷新
- 配套仪表盘新增「自动封禁统计」行：按原因的封禁速率趋势、当前生效封禁
  （临时/永久）趋势、累计封禁总数、当前临时/永久数量
- 指标仅编译 `prometheus` feature 时存在，无该 feature 时零开销

## v1.5.10

### 爬虫与缺 User-Agent 首犯即封

- **行为变更**：`crawler`（python-requests / curl / bot 等扫描器签名）与
  `missing_user_agent`（无 User-Agent 头）从**可疑档**（计数达到 `threshold` 才封）
  移入**高危档**：**首次违规立即封禁**，不再等 60 秒内凑满次数
- 动机：这类请求的 UA 本身就是明确信号——正常 BitTorrent 客户端不会声明
  `python-requests`，也几乎不会省略 User-Agent；对无反向代理、peer_ip 即真实
  客户端 IP 的部署，逐个计数只是拖延
- 封禁时长仍由既有配置决定：`immediate_ban_secs = 0` 时沿用 `ban_duration_secs`
  （默认 0 = **永久**）；如需可逆的首封，把 `immediate_ban_secs` 设为非零值
- `private_ip` 仍留在可疑档继续计数：NAT 后部署时公网请求的源 IP 不可能是
  私有地址，该过滤器实际只拦内网误用，保留计数缓冲以免误伤
- 非标准 peer_id / peer_id 与 UA 不一致（启发式档）行为不变，仍按
  `escalation_steps` 累进

### 测试

- 原以 `Crawler` 充当可疑档代表的 8 处计数测试改用 `PrivateIp`（仍属可疑档），
  阈值 / 独立 IP / 过期重置 / flush 语义的验证意图不变
- 新增 `test_crawler_and_missing_ua_ban_on_first_hit`：阈值 20 下爬虫与缺 UA
  仍首犯即封

## v1.5.9

### 客户端封禁改为固定临时时长 + 独立持久化文件

- **修复**：`client_banned` 属于 Immediate 档。默认配置（`immediate_ban_secs = 0`、
  `ban_duration_secs = 0`）下**首次命中即永久封禁并立即写盘**；开启 `escalation_enabled`
  时第二次命中还会直接转为永久。一次流量涌入可在几分钟内永久封禁上万个 IP，
  其中大量是 NAT 出口后面的正常用户
- 新增 `client_ban_duration_secs`（默认 86400）：客户端封禁固定一天，
  **不参与升级阶梯**，第 N 次命中仍是临时封禁
- 新增 `client_ban_jitter_secs`（默认 1800）：到期时间按 IP 派生 ±30 分钟偏移，
  分散解封时刻，避免同一批封禁同时失效造成请求尖峰
- 新增 `client_ban_list_path`（默认 `./client-ban-ips.txt`）：客户端封禁写入
  `<ip> <expire_unix>` 格式的独立文件，**重启后仍然生效**（此前临时封禁仅在内存）
- 后台线程每天清理该文件一次，删除过期条目；重写采用临时文件 + 原子替换
- 启动时加载未过期的客户端封禁，日志输出恢复条数
- SQL 注入 / 路径遍历行为不变，仍按 `ban_duration_secs` 处理并写入 `ip-ban-list.txt`

### 测试

- 客户端封禁在 `escalation_enabled = true` 下仍为临时，且不写入永久封禁列表
- 抖动有界，且对同一 IP 稳定（重启不改变到期时间）
- 客户端封禁文件往返：过期条目丢弃、非法行跳过、清理只保留未过期条目
- 启动加载忽略已过期条目
- Runtime Smoke 的 `udp_autoban` / `http_autoban` / `ws_autoban`：断言封禁落在
  `client-ban-ips.txt` 且为临时（约一天，含抖动），不再校验 `ip-ban-list.txt`

## v1.5.8

### 修复

- **Windows 上 `[privileges]` 段会让服务启动失败**：`PrivilegeConfig` 的字段都带
  `#[cfg(unix)]`，在 Windows 上退化成零字段结构，配合 `deny_unknown_fields`，任何
  `[privileges]` 表都会报 `unknown field`。这与合并配置文件"一份文件跨平台共用"的
  目的直接冲突
- 现在字段在三个平台都存在，改为**值校验**：Windows 上 `drop_privileges = true` 时
  启动报错 `privileges are not supported on this platform`；`false`（默认值）完全正常。
  既保留"不会让人误以为降权已生效"的保护，也不再阻碍配置文件共用
- `PrivilegeDropper` 在非 Unix 平台同样保留配置，不再在构造时丢弃

### 测试

- 新增 `PrivilegeConfig` 的 TOML 往返测试（三个平台都跑）
- 新增"完整 privileges 段可被解析"的测试：跨平台共用文件时该段不再报未知字段
- 新增非 Unix 平台下 `drop_privileges = true` 必须报错的测试（Windows CI 上执行）

## v1.5.7

### 自动封禁分级

- 违规原因按严重程度分为三档，不再一律走计数：
  - **高危**（SQL 注入、路径遍历、客户端封禁）：首次即封禁，时长取新增的 `immediate_ban_secs`（默认 0，即沿用 `ban_duration_secs`）
  - **可疑**（爬虫、缺少 User-Agent、私有 IP）：维持计数，达到 `threshold` 后封禁，时长取 `ban_duration_secs`
  - **启发式**（非标准 peer_id、peer_id 与 UA 不一致）：计数达到阈值后按阶梯升级
- 新增累进封禁（默认关闭）：`escalation_enabled`、`escalation_steps`、`offense_decay_secs`。
  同一 IP 反复违规时按阶梯加长，阶梯用完后转为永久封禁；`offense_decay_secs` 内没有新违规则清空前科
- 违规历史此前随临时封禁到期一起清零，导致"再犯"与"初犯"完全等价、永远升不到永久封禁；
  现在单独保存（`IpRecord::offenses`），只按 `offense_decay_secs` 衰减
- 启动校验加强：
  - `immediate_ban_secs` 与每个 `escalation_steps` 条目都必须不超过 10 年
  - `escalation_steps` 含非数字条目时拒绝启动
  - 开启累进后 `offense_decay_secs` 必须大于 0
  - **永久封禁的持久化校验不再只由 `ban_duration_secs = 0` 触发**：开启累进同样会产生永久封禁，
    因此也必须配置可持久化的封禁列表，否则拒绝启动
- 封禁日志补充档位与第几次违规：
  `Auto-ban IP 1.2.3.4 (reason: sql_injection, tier: immediate, count: 1/10, offence: 1, temporary)`
- 兼容性：新增字段都有默认值，旧配置无需修改；`escalation_enabled` 默认 `false`，
  与 v1.5.6 的差别只是高危档改为首次即封禁，不再等到 10 次

### 测试

- 新增 4 个单元测试：高危档首次封禁、高危档第二次转永久、启发式档走完阶梯转永久、前科随时间衰减
- 原有阈值测试改用 `Crawler`（可疑档），与高危档语义分开验证
- Runtime Smoke 的 `http_autoban` 场景改为断言命中高危档后第二次请求返回 `IP auto-banned`
  （此前编码的是"两次都返回 Client banned"的旧语义）

## v1.5.6

### 合并配置文件

- 一份 `config.toml` 可以同时描述三个协议，每个协议一张表（`[udp]` / `[http]` / `[ws]`），共享设置（封禁列表路径、日志级别、自动封禁阈值等）只需维护一处：

  ```bash
  aquatic udp  -c config.toml &
  aquatic http -c config.toml &
  aquatic ws   -c config.toml &
  ```

  - 协议仍由启动命令决定，一个进程一个协议；不为"该跑哪个"增加配置开关
  - 只有被选中的协议表会被解析，未选中的表原样忽略，因此同一份文件可以在 Linux（跑三个）与 Windows（只有 UDP）之间共用
  - 命令行给的协议在文件里没有对应表时报错 `Config file <path> has no [xxx] section`
  - 给了 `--config-file` 却没有协议参数时报错，并列出本构建支持的协议
  - 文件里没有 `[udp]`/`[http]`/`[ws]` 表时按旧版单协议文件处理，`aquatic udp -c aquatic-udp-config.toml` 行为不变

- **`aquatic -p` 生成合并模板**：不带协议时打印三段完整配置（带注释，约 320 行）。模板已错开端口（UDP 6969 / HTTP 8080 / WS 8081，指标 9001–9003 仅监听本机），避免 HTTP 与 WebSocket 同为 TCP 时的端口冲突。`aquatic udp -p` 仍输出单协议默认配置，与之前逐字节一致

- **仓库新增 `config.toml`**：合并格式的最小可用示例，只写常用字段，其余取默认值

### 变更

- `--help` 的用法行改为 `Usage: <path> [PROTOCOL] [OPTIONS]`
- 不带协议执行 `-v` 时打印统一二进制的版本号（与协议 crate 同源，字符串一致）
- 只给 `--config-file` 而不给协议时不再尝试从配置文件推断，直接报错并列出可用协议

### 测试

- 新增 `multiconfig` 单元测试：合并段提取、缺失协议表报错、旧格式透传、模板段落重命名

## v1.5.5

### 修复

- **UDP / HTTP 返回的 peer 数量少于请求值**：`LargePeerMap` 在做随机取样时把每半区的数量算成 `numwant / 2`，导致 `numwant=1` 时返回空列表、奇数 `numwant` 时少返回一个 peer。现在奇数多出的一个分配给前半区，两段取样各自限制在所属半区内，返回数量等于 `numwant` 且不会出现重复 peer（`numwant` 接近 swarm 大小时原先两段范围会重叠）
- **HTTP 拒绝 `numwant=-1`**：部分客户端沿用 UDP 约定用 `-1` 表示“使用 tracker 默认值”，HTTP 侧之前会整条 announce 报错。现在负值按“无偏好”处理，即回落到 `max_peers`（超出 `usize` 范围的数值同样回退默认值，不再报错）

### 测试

- 新增 HTTP / UDP `extract_response_peers` 的单元测试，覆盖 `numwant` 为 1 至 4 的返回数量，以及 `numwant` 接近 swarm 大小时不返回重复 peer

## v1.5.4

### 变更

- **移除客户端白名单**：`[client_whitelist]` 配置段、`client-whitelist.txt` 文件以及 UDP/HTTP/WebSocket 三条链路上的白名单检查已全部删除。IP 封禁、客户端封禁、请求过滤、自动封禁和身份检测不受影响，访问控制变为纯黑名单模型
- **配置不兼容**：配置文件里残留的 `[client_whitelist]` 段会导致启动失败（`unknown field 'client_whitelist'`），升级时请删除该段及对应文件
- `peer_id_allowlist_path`（身份检测豁免）保留，与已移除的访问白名单是两个不同机制
- 自动封禁的违规来源少一项（不再有 `not_whitelisted`）

## v1.5.3

### 修复

- **`peer_id_allowlist_path` 不豁免 User-Agent 一致性检查**：之前只有 `peer_id_strictness` 会查询 allowlist，UA 判定不一致的客户端即使写进 allowlist 仍会被拒绝，误判没有逃生通道。现在两项检测都会跳过 allowlist 中命中的 peer_id
- **`enforce` 拒绝时没有可见日志**：之前只打 `debug`，默认日志级别下服务端没有任何提示，用户只会看到“连不上”。现在限频写入 warn 日志（`client rejected: ...`），并与 `warn` 模式的日志窗口分开计数，互不挤占
- **`enforce` 与自动封禁叠加无提示**：服务启动时若 `auto_ban.enabled = true` 且任一身份检测为 `enforce`，打印显式警告。该组合下每次拒绝都计为违规，一次误判可能在 `window_secs` 内触发永久封禁

### 测试

- 新增 allowlist 豁免 UA 一致性检查的单元测试（命中前缀跳过、其他 peer_id 仍被检查）

## v1.5.2

### 修复

- **伪装客户端无法识别**（UDP / HTTP / WebSocket 通用）：封禁列表只能匹配固定前缀，伪造版本号或冒用其他客户端身份的 peer_id 无法拦截。新增两项检测：
  - `peer_id_strictness`：校验 peer_id 是否为合法的 Azureus（`-XX1234-`）或 Mainline（`M4-3-0--`）格式，并识别不可能存在的客户端大版本号（如 `-UT9999-`，uTorrent 最高 3.x）
  - `peer_id_user_agent_mismatch`：检测 peer_id 与 User-Agent 声称的客户端家族是否一致（HTTP / WebSocket）。UA 无法识别为 BT 客户端时跳过，浏览器中的 WebTorrent 不会被误判
  - 两者均支持 `off` / `warn` / `enforce`：`warn` 只限频写日志并累加 `aquatic_client_identity_checks_total` 指标，`enforce` 拒绝 announce 并计入自动封禁
  - `peer_id_allowlist_path`：额外放行的 peer_id 前缀文件
  - 检测与 `[client_ban] mode` 解耦，可在不启用封禁列表时单独使用

- **默认封禁列表误封全部 uTorrent**：`client-ban-list.txt` 中的 `-ut0` ~ `-ut9` 会匹配 `-UT3550-` 这类正常 peer_id 的第 4 个字符（版本首位），实际上封禁了所有 uTorrent 版本；`-tx0` ~ `-tx9`、`-bc0` ~ `-bc9` 同理。已移除这些规则，伪造版本号改由 `peer_id_strictness` 检测
- **内置 FrostWire 前缀写错**：内置吸血客户端前缀 `-fs` 改为 FrostWire 实际使用的 `-fw`
- `-bt` 同时匹配正版 BitTorrent（`-BT`），已在列表文件中注明该副作用

### 测试

- Runtime Smoke 新增 UDP/HTTP/WS 的 `peer_id_strictness` enforce/warn、UA 不一致、以及仓库自带封禁列表回归场景（真实 `-UT3550-` 必须放行）

## v1.5.1

### 修复

- **永久封禁立即落盘**：自动封禁触发时立即把 IP 追加到 `ban_list_path`，不再等待 `flush_interval_secs`。之前封禁产生后到下一次批量写入之间存在窗口，进程此时重启会让被封禁的 IP 重新获得访问权限
- **封禁持久化配置校验**：`ban_duration_secs = 0`（永久封禁）时，若 `ban_list_path` 为空或 `[ip_ban] mode = "off"`，现在直接拒绝启动并给出修复提示。之前只打印警告，封禁只存在于内存，重启即失效；文件也不会被加载
- **记录上限不再造成 O(n) 热路径**：记录数达到 100000 后，之前每次违规都会在全局写锁内对全部记录做一次 `retain`，而“已封禁”记录又永远不会被清除，导致内存继续增长且每个新违规都要扫描 10 万条。现在容量清理最多每秒执行一次，仍然满员时停止跟踪新 IP 并限频告警，内存与 CPU 都有硬上界
- **封禁时长溢出**：`ban_duration_secs` 超过 10 年会在 `Instant + Duration` 时 panic，panic 发生在写锁内会毒化锁，之后所有请求路径的自动封禁检查都会 panic。现在启动校验拒绝超过 10 年的值，运行期改用 `checked_add` 作为兜底
- **路径比较**：配置文件尚未创建时 `canonicalize` 失败，`./ip-ban-list.txt` 与 `ip-ban-list.txt` 会被判为不同文件并拒绝启动。现在回退到词法规范化比较
- **重复写入**：新增立即写盘后，周期 flush 在加锁后会重新确认 `persisted` 状态，同一 IP 不会被追加两次

### 变更

- **`ban_duration_secs` 默认值改为 `0`**：之前默认 3600（临时封禁，仅内存）。只写 `enabled = true` 的配置会在重启后丢失全部封禁，正好是需要避免的情况。现在默认即为永久封禁，配合启动校验强制要求可持久化的配置
- 示例配置和 README 更新：永久封禁触发即写盘；启用永久自动封禁必须先开启 `[ip_ban]` 并让 `ban_list_path` 指向同一文件；临时封禁仍为内存-only

## v1.5.0

### 修复

- **双栈监听下 IP 封禁失效**：WebSocket 绑定 `[::]` 且 `only_ipv6 = false` 时，IPv4 客户端会被内核报告为 IPv4 映射地址（`::ffff:a.b.c.d`）。之前 IP 封禁、自动封禁、私有 IP 过滤和可信代理匹配都拿这个映射地址去比较 IPv4 列表项，导致全部失效。现在所有入口地址统一规范化（`canonical_ip`），并且 `IpBanList::is_banned` 同时匹配原始地址和规范化地址，封禁列表中写成任意一种形式都能命中
- **WebSocket 被封禁 IP 仍可建立连接**：之前只在 announce/scrape 时才检查封禁，被封禁（含自动封禁）的 IP 仍能完成 WebSocket 握手并占用连接。现在在握手回调中解析真实客户端 IP 并直接拒绝，消息级检查仍然保留（用于连接建立后才被自动封禁或热重载封禁的情况）
- **HTTP 可信代理判断未规范化地址**：双栈监听时 IPv4 代理的地址是 `::ffff:a.b.c.d`，与 `trusted-proxies.txt` 中的 IPv4 条目不匹配，导致 X-Forwarded-For 不被信任、封禁落到代理 IP 上。现在比较前先规范化
- **HTTP 转发头名称大小写敏感**：`reverse_proxy_ip_header_name` 之前按字节严格比较，代理发送小写 `x-forwarded-for` 时解析失败。现在按 HTTP 规范忽略大小写
- **IP 封禁列表解析**：支持 UTF-8 BOM、行尾 `#` 注释和 CRLF；文件按字节读取并做有损解码，单个非 UTF-8 字节（如用 GBK 写的中文注释）不会再让整个封禁列表加载失败；解析失败的行会带上行号告警
- **私有 IP 过滤**：同样对 IPv4 映射地址做规范化，双栈监听下不再漏判
- **UDP 反射放大与错误计数**：连接 ID 校验之前不再执行会记录违规的检查，伪造源地址的包无法把任意 IP 打进自动封禁；封禁检查和 Connect 的私有 IP 拒绝也不会再计数
- **HTTP X-Forwarded-For 伪造**：只有来自可信代理的连接才会采用该头部；`runs_behind_reverse_proxy = true` 但未启用 `trusted_proxies` 时拒绝启动
- **可信代理链路解析**：多级代理时取“从右往左第一个不受信任的地址”，而不是简单取最右项；`trusted_proxies.enabled = true` 但文件为空时拒绝启动
- **封禁/白名单列表解析统一**：`client_ban`、`client_whitelist`、`access_list`、`ip_ban`、`trusted_proxies` 共用同一个读取器，统一支持 BOM、CRLF、行尾注释和非 UTF-8 字节，单行错误附带行号且不影响其他条目
- **自动封禁文件写入**：追加前检查文件是否以换行结尾，避免新封禁与最后一行粘连；永久封禁改为显式标记，不再用“一年后过期”模拟；临时封禁过期后重置计数；新增 `client_ban.ban_vampire_clients` 开关
- **HTTP 响应截断**：改用 `write_all` 写响应，响应缓冲区大小按 `max_peers` / `max_scrape_torrents` 计算，配置较大的抓取请求不会再因固定 4096 字节缓冲区而断开；管道化请求剩余字节会被保留
- **HTTP 畸形请求**：返回 `400 Bad Request` 并关闭连接，而不是静默断开；客户端封禁检查提前到白名单之前
- **启动校验**：HTTP/WS 的 `swarm_workers = 0`、为 0 的清理/指标间隔、非法 keepalive 参数会在启动时报错；`socket_workers = 0` 统一为“按 CPU 数”
- **HTTP 监听健壮性**：设置 `SO_REUSEADDR`；接受连接失败后短暂退避；缓冲区设置失败只告警不阻止启动；连接数上限日志降为 debug
- **WebSocket 健壮性**：新增 `network.max_connections_per_worker`；消息转发失败、清理通知失败、任务创建失败不再 `unwrap`/`expect` 崩溃；TLS 热重载同时比较证书和私钥
- **请求过滤误判**：SQL 关键字按词边界匹配并移除单字符模式，通用 HTTP 库不再被当作爬虫，私有地址范围补全；匹配过程不再为每个请求分配小写副本
- **CLI 与 CPU 绑定**：未知参数以非零状态退出；配置文件的 BOM 和非 UTF-8 注释不再导致解析失败；hwloc 无法获取核心或绑定失败时只告警，不再 panic

### 变更

- 示例配置默认更保守：自动封禁默认关闭并注明风险，`filter_crawlers` / `filter_missing_user_agent` 默认关闭，Prometheus 端点默认只监听 `127.0.0.1`；补充 `[trusted_proxies]`、`[privileges]`、`ban_vampire_clients` 和 WS `max_connections_per_worker`
- `scripts/optimize.sh`：非交互运行时不再阻塞等待输入；不再删除管理员已有的 `nofile` 配置；去掉会干扰其他服务的 `tcp_tw_reuse`、`tcp_fin_timeout`、`ip_local_port_range`；systemd 单元改为调用独立脚本（不再生成非法的多行 `ExecStart`）；`rc.local` 只在标记块内追加并保留原内容
- Runtime Smoke：启动前检查端口占用，UDP 就绪检测改为确认端口已绑定，启动失败时关闭日志句柄；工作流在推送到 `master` 时也会运行
- 统一二进制 `aquatic`：UDP、HTTP、WebSocket 通过 Cargo feature 编译进同一个可执行文件，运行时以 `aquatic <udp|http|ws> [OPTIONS]` 选择协议；`--help` 只列出当前构建实际包含的协议
- Release 编译选项：工作流新增 `build_udp` / `build_http` / `build_ws` 开关，控制 Linux 二进制包含哪些协议；Windows 只编译 UDP（HTTP/WebSocket 依赖 glommio/io_uring，Windows 无法编译）
- Release 仅发布编译产物：不再附带 TOML 配置和 TXT 列表文件，Linux/Windows 各提供一个统一二进制

### 测试

- 新增双栈 / IPv6 / CIDR / 裸 IP / `mode = off` / 热重载解封等运行时冒烟场景
- Runtime Smoke 工作流改为直接构建当前提交的二进制，不再依赖已发布的 Release，便于在发布前验证修复

## v1.4.0

### 修复

- **请求过滤开关真正生效**：HTTP tracker 之前无条件执行 SQL 注入、路径遍历和爬虫检查，忽略 `[request_filter]` 中的三个布尔项。现在只执行显式启用的检查，并只扫描请求行中的 URI（不再扫描整个请求头）
- **过滤项默认关闭**：`RequestFilterConfig` 默认值改为全部 `false`，缺少配置段的旧配置文件不会再意外拦截合法客户端
- **客户端白名单协议语义统一**：白名单文件区分 User-Agent 子串（普通行）和 peer_id 前缀（`-` 开头行）。HTTP、UDP、WebSocket 都使用同一套 `allows(peer_id, user_agent)` 逻辑，修复 UDP 用 User-Agent 模式匹配 peer_id 导致全部客户端被拦截、以及 WebSocket 先检查 peer_id 导致 User-Agent 白名单失效的问题
- **白名单空文件/纯 UA 文件失败关闭**：启用白名单但文件为空时拒绝启动；UDP 启用白名单但文件中没有 peer_id 前缀时给出明确错误，而不是封死所有客户端
- **HTTP 缺失 User-Agent 绕过白名单**：白名单检查不再被 `if let Some(user_agent)` 包裹，是否允许无 UA 请求由白名单模式决定
- **自动封禁重复写文件**：`ip_ban_list` 热重载失败时，不再每个周期重复追加相同 IP；写入成功的 IP 会被标记，重载仍会重试，成功后才从内存移除
- **自动封禁配置校验**：永久封禁模式下 `auto_ban.ban_list_path` 与 `ip_ban.path` 不一致时拒绝启动，避免写入的封禁永远不会被加载
- **内置吸血客户端检测生效**：`is_vampire_client` 之前只被测试调用，现在接入 `ClientBanList::is_banned`
- **WebSocket X-Forwarded-For 防伪造**：改为取最右侧地址（由可信代理追加），不再取客户端可控制的左侧地址
- **修复自动封禁测试**：`test_flush_to_file_permanent_ban` 中第二个 IP 未达到阈值却断言被封禁

### 变更

- 新增 `aquatic-udp-config.toml`、`aquatic-ws-config.toml` 示例配置
- README 更新白名单/自动封禁/过滤项说明与配置文件名
- CI 增加 `cpu-pinning` 构建；Release 增加 Linux WebSocket 二进制和示例配置

## v1.3.9

### 修复

- **修复 HTTP socket worker borrow-after-move 错误**：`self.state` 在 `run_connection` 调用中被 move 后，又尝试访问 `self.state.auto_ban_tracker`。改为在 move 之前先 clone `auto_ban_tracker`

## v1.3.8

### 修复

- **修复 `run_security_checks` 不可变引用编译错误**：`arc_swap::Cache::load()` 需要 `&mut self`，但 UDP（mio/uring）和 WS 的 `run_security_checks` 方法签名使用 `&self`，导致编译失败。已改为 `&mut self`

## v1.3.7

### 修复

- **修复 workspace 依赖版本不匹配**：`Cargo.toml` 中 `[workspace.dependencies]` 的所有 crate 版本仍为 `0.9.0`，与实际版本 `1.3.6` 不匹配，导致 `cargo build` 失败。已全部更新为 `1.3.6`

## v1.3.6

### 修复

- **修复 WS 白名单对缺失 User-Agent 的逻辑漏洞**：客户端白名单启用时，缺失 User-Agent 的 WebSocket 连接能绕过白名单检查（`if let Some` 跳过 None 情况）。现改为白名单启用但无 UA 时直接拦截
- **修复 ip_ban.mode=Off 时文件无限增长**：当 `ip_ban.mode = Off` 但 `auto_ban.enabled = true` 时，flush 线程仍写文件但从不调用 `remove_ips()`，导致每个 flush 周期重复追加相同的 IP，文件无限增长。现改为 `ip_ban.mode` 为 Off 时完全跳过文件写入，IP 保留在 auto_ban 内存中
- **修复 auto_ban.rs 测试代码**：测试使用 `ban_duration_secs=3600`（临时封禁）但期望 `flush_to_file()` 返回非空结果，与实际逻辑矛盾。同时移除了 `tempfile` 外部依赖，改用 `std::env::temp_dir()`
- **清理未使用的导入**：移除 `auto_ban.rs` 中未使用的 `Arc`，`mio/mod.rs` 和 `uring/mod.rs` 中未使用的 `IpAddr`

## v1.3.5

### 修复

- **修复 ip_ban.mode=Off 时 IP 逃逸**：当 `ip_ban.mode = Off` 但 `auto_ban.enabled = true` 时，`update_ip_ban_list()` 返回 Ok 但不加载文件，flush 线程仍调用 `remove_ips()` 导致 IP 被解封。现改为只有 `ip_ban.mode.is_on()` 时才从内存移除，否则保留在 auto_ban 内存中（影响 HTTP/UDP/WS 三个 tracker）
- **修复 ClientWhitelist 对 peer_id 匹配错误**：`is_allowed()` 使用 `contains()` 子串匹配，对 User-Agent 正确但对 peer_id（如 `-UT1234-abc`）会误匹配。新增 `is_peer_id_allowed()` 方法使用 `starts_with()` 前缀匹配，UDP/WS tracker 的 peer_id 白名单检查已改用此方法

## v1.3.4

### 新增

- **UDP 安全功能集成**：将 IP 封禁、客户端封禁、客户端白名单、自动封禁、私有 IP 过滤集成到 UDP tracker
  - IP 封禁：检查源 IP 是否在封禁列表中
  - 客户端封禁：检查 announce 请求中的 peer_id 是否被封禁
  - 客户端白名单：检查 peer_id 是否在白名单中
  - 自动封禁：违规超过阈值自动封禁 IP，定期刷入 ip_ban_list 文件
  - 私有 IP 过滤：过滤私有 IP 地址的请求
  - SIGUSR2 信号热重载：发送 SIGUSR2 信号重新加载 ip_ban_list、client_ban_list、client_whitelist
  - 注意：UDP 是二进制协议，不支持 SQL 注入/路径遍历检测、爬虫检测、可信代理

- **WS 安全功能集成**：将全部 7 项安全功能集成到 WebSocket (WebTorrent) tracker
  - IP 封禁、客户端封禁、客户端白名单、自动封禁、私有 IP 过滤
  - 可信代理：通过 `accept_hdr_async_with_config` 提取 X-Forwarded-For 头，解析真实客户端 IP
  - 爬虫检测：从 WebSocket 握手阶段的 User-Agent 头检测爬虫，检测到则拒绝连接
  - 客户端白名单同时检查 peer_id 和 User-Agent
  - SIGUSR2 信号热重载

### 修复

- **修复 io_uring 后端安全功能缺失**：UDP tracker 的 io_uring 后端完全没有安全检查（IP 封禁、客户端封禁、白名单、自动封禁、私有 IP 过滤），所有安全功能可被绕过。现已补全
- **修复 auto-ban IP 静默解封**：`ban_list_path` 为空时 `flush_to_file()` 仍返回被封禁 IP 列表，导致 flush 线程调用 `remove_ips()` 后 IP 既不在 auto_ban 内存中也不在 ip_ban_list 中，被静默解封。现改为无文件路径时返回空列表
- **修复 WS `is_crawler` 类型不匹配**：传入 `&String` 给 `Option<&str>` 参数导致编译失败，已修正为 `Some(ua.as_str())`
- **修复 WS 缺少 auto-ban flush 线程**：自动封禁的 IP 永远不会被写入文件、不会被清理，现已添加
- **修复 WS 爬虫检测未检查配置开关**：即使 `filter_crawlers = false` 也会拦截爬虫，现已加上配置检查
- **修复 WS 缺少 `filter_missing_user_agent` 检查**：缺少 User-Agent 的 WebSocket 连接不会被拦截，现已实现
- **修复 UDP flush 线程返回类型不一致**：与 HTTP 实现不一致，缺少注释，已统一
- **修复 auto-ban 内存泄漏**：`cleanup()` 之前仅在有新封禁 IP 时执行，导致未达阈值的过期条目永远不会被清理，内存持续增长。现改为每次 flush 周期都执行 cleanup
- **修复 TrustedProxies 安全漏洞**：空信任代理列表时 `is_trusted()` 返回 `true`，导致启用 `trusted_proxies.enabled` 但列表为空时所有请求都被信任，攻击者可伪造 IP。现改为空列表返回 `false`
- **修复私有 IP 过滤不记录违规**：私有 IP 被过滤后未调用 `record_violation()`，与其他安全过滤器不一致，现已补上
- **修复反向代理缺头崩溃**：配置了反向代理但请求缺少 X-Forwarded-For 头时 `panic!` 导致整个 socket worker 崩溃（DoS 漏洞），现改为返回错误并记录警告日志
- **优化已封禁 IP 性能**：已在 ip_ban_list 中的 IP 不再调用 `record_violation()`，避免每次请求都获取写锁
- **修复非永久封禁持久化问题**：`ban_duration_secs > 0`（临时封禁）时不再写入文件，因为文件格式不支持过期时间，之前会导致临时封禁变成永久封禁

## v1.3.3

### 修复

- **修复 AutoBanTracker 竞态条件**：将 `ArcSwap` 替换为 `RwLock`，消除多线程并发写入时数据丢失的问题
- **修复 `filter_private_ips` 配置无效**：该配置项之前未被实际调用，现已接入安全检查流程
- **修复 `flush_interval_secs=0` 导致 CPU 空转**：添加最小值校验，最小值为 1 秒
- **修复 flush 与 reload 空窗期**：拆分为 `flush_to_file` + `remove_ips` 两步，确保 ip_ban_list 重载成功后才移除内存记录
- 移除 `is_auto_banned` 中不可达的 `flushed` 分支死代码

## v1.3.1

### 新增

- **自动封禁批量写入**：封禁的 IP 先保存在内存中，定时批量写入 `ip-ban-list.txt`，避免频繁 I/O 阻塞请求处理
- **自动热重载**：写入文件后自动触发 `ip_ban_list` 热重载，无需手动发信号
- **内存自动释放**：写入文件后内存中的记录被清除（由 ip_ban_list 接管），避免内存持续增长
- 新增配置项 `flush_interval_secs`（批量写入间隔，默认60秒）

## v1.3.0

### 新增

- **自动封禁功能** (`[auto_ban]` 配置段)
  - IP 在时间窗口内非法请求次数达到阈值时自动封禁
  - 非法请求类型：IP已封禁、SQL注入、路径遍历、爬虫/扫描器、缺少User-Agent、客户端封禁、白名单拦截
  - 可配置阈值（默认10次）、时间窗口（默认60秒）、封禁时长（默认0=永久）
  - **批量写入文件**：封禁的 IP 先保存在内存中，定时批量写入 `ip-ban-list.txt`，避免频繁 I/O 阻塞请求处理
  - **自动热重载**：写入文件后自动触发 `ip_ban_list` 热重载，无需手动发信号
  - **内存自动释放**：写入文件后内存中的记录被清除（由 ip_ban_list 接管），避免内存持续增长
  - 可配置批量写入间隔（`flush_interval_secs`，默认60秒）
  - 自动清理过期记录，防止内存泄漏

### 变更

- `RequestFilter` 新增 `is_sql_injection()`、`is_path_traversal()`、`is_crawler()` 方法，支持精确识别过滤原因

## v1.2.0

### 新增

- **服务器一键优化脚本** (`scripts/optimize.sh`)
  - 自动检测 Linux 发行版（Debian/Ubuntu/CentOS/RHEL/Rocky/Alma/Fedora/Arch/openSUSE）
  - 自动检测包管理器并安装依赖（ethtool、hwloc 等）
  - 自动识别物理网卡（跳过 docker/br/veth 等虚拟网卡）
  - 优化 sysctl 网络参数（逐条检测内核是否支持，不支持的自动跳过）
  - 优化文件描述符限制（limits.conf + systemd）
  - 优化网卡环形缓冲区（自动检测最大值，不支持则跳过）
  - 配置 RPS 多核网络中断分发（自动计算 CPU 掩码）
  - 自动选择 systemd service 或 rc.local 实现开机自启
  - 安装 hwloc 运行时库（多版本包名兼容）
  - 根据 CPU 线程数生成 Tracker 配置建议
  - 完整性检查报告（6 大类检查，PASS/FAIL/SKIP/WARN 标记，汇总统计）
  - 所有操作均先检测是否支持，不支持的自动跳过，任何步骤失败不影响后续执行
  - 修改配置文件前自动备份原文件

---

## v1.1.0

### 新增

- **性能优化** - 防止高负载下的网络丢包问题
  - UDP io_uring ring_size 从 128 增大到 1024，防止 BufRing 耗尽
  - HTTP Channel 大小从 1024 增大到 4096，防止 Socket Worker 阻塞
  - 新增 TCP Socket 缓冲区大小配置（SO_RCVBUF/SO_SNDBUF，默认 2MB）
  - 新增每个 Worker 的最大连接数限制（默认 100,000），防止连接风暴导致 OOM
  - 新增 TCP Keepalive 支持（空闲 60s，间隔 10s，探测 3 次），快速清理死连接
  - 新增 CPU 绑定支持（可选 cpu-pinning feature，需要 hwloc 运行时库）
- **可信代理** - 新增 TrustedProxies 模块，防止 X-Forwarded-For 伪造攻击
- **文档更新** - 合并 README.md 和 README-CN.md 为中文 README，更新 CHANGELOG 和 Release 页面

### 修复

- 修复 TrustedProxies 未正确初始化导致 CPU 99% 占用的问题
- 修复 IpNetworkTable::len() 返回元组类型而非 usize 的问题
- 修复 UDP 模块中 completed_count 类型不匹配（u64 vs i32/usize）的问题
- 修复统计通道发送使用 expect() 可能导致 panic 的问题
- 修复 Scrape 请求未实时过滤访问列表的问题
- 修复 HTTP 连接未声明为 mutable 的编译错误
- 修复 "Too many open files" 错误（需要配合系统 ulimit 配置）

### 变更

- cpu_pinning 模块拆分：配置类型始终可用，绑定函数通过 feature gate 控制
- Release 工作流安装 libhwloc-dev 并启用 cpu-pinning feature 构建
- 配置文件新增 socket 缓冲区、连接限制、TCP keepalive、CPU 绑定等选项

---

## v1.0.2

### 修复

- 修复 IpNetworkTable::len() 返回 (usize, usize) 元组而非 usize 的问题，改用 iter().count()
- 修复 TrustedProxies 未在启动时正确初始化导致 CPU 99% 空转的问题，添加 update_trusted_proxies 调用

---

## v1.0.1

### 修复

- 修复 HTTP 模块编译错误：AnnounceEvent 类型不匹配、未使用的 TrustedProxies 导入、conn 未声明为 mut
- 修复 UDP 模块编译错误：completed_count 类型不匹配、统计通道 expect() 改为 if let Err
- 修复 TrustedProxies 的 Clone 和 Debug 实现（IpNetworkTable 不实现这些 trait）
- 修复 Cargo.toml 中 crate 名称错误（ip-network → ip_network，ip-network-table → ip_network_table）
- 修复安全审查发现的代码质量问题

---

## v1.0.0

### 新增

- **IP 封禁** - 支持单个 IP 和 CIDR 网段封禁，热重载支持（SIGUSR2）
- **客户端封禁** - 根据 peer_id 前缀模式封禁吸血客户端（迅雷、QQ旋风、BitComet 等）
- **客户端白名单** - 仅允许指定 User-Agent 的客户端访问，热重载支持（SIGUSR2）
- **请求过滤** - 自动拦截恶意请求
  - SQL 注入攻击检测（union, select, insert, delete, update, drop 等关键字）
  - 路径遍历攻击检测（../ 及编码变体）
  - 爬虫和扫描器检测（bot, crawler, spider, curl, wget, python-requests 等）
  - 私有 IP 地址过滤（10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 等）
  - 缺少 User-Agent 的请求过滤
- **安全集成** - 将 IP 封禁、客户端封禁、客户端白名单、请求过滤集成到 HTTP 请求处理流水线
- **Prometheus 监控** - 内置指标导出端点，支持 Grafana 可视化
- **热重载** - 通过信号重载配置，无需重启服务
  - SIGUSR1：重载访问列表和 TLS 证书
  - SIGUSR2：重载 IP 封禁、客户端封禁、客户端白名单、可信代理列表
- **GitHub Actions CI/CD** - 跨平台自动构建（Linux x86_64 + Windows x86_64）
- **Docker Compose 监控** - Prometheus + Grafana + node-exporter 一键部署
- **Grafana 仪表盘** - 中文标签，直观单位（万），5s 刷新

### 修复

- 修复 Windows 构建失败：将 privdrop 和 signal-hook 设为 Unix-only 依赖
- 修复 GitHub Actions Node.js 24 兼容性问题
- 修复 metrics crate 版本兼容性（升级到 0.24.2）
- 修复 set_reuse_port 在非 Unix 系统上的编译错误
- 修复 Windows 构建中 mimalloc 和 prometheus feature 的启用问题
- 修复 Release 工作流权限问题，添加 contents write 权限
- 修复 Release 工作流在 Windows 构建失败时仍可发布 Linux 产物

### 变更

- 客户端封禁匹配方式从 contains 改为 starts_with，更精确匹配 peer_id 前缀
- 移除 macOS 构建（HTTP 模块仅支持 Linux）
- 统计模块中未使用变量警告的抑制

---

## 基于

本项目基于 Aquatic v0.9.0 (https://github.com/greatest-ape/aquatic) 开发，以下是上游项目的更新日志供参考：

---

## 上游 Aquatic 更新日志

## 0.9.0

### 通用

#### 新增

- 新增 aquatic_peer_id crate，提取 peer 客户端信息
- 新增 aquatic_bencher crate，自动化基准测试

### aquatic_udp

#### 新增

- 支持报告 peer 客户端信息

#### 变更

- 从 socket worker/swarm worker 分工改为单一 worker 类型，提升性能
- 按 packet 源 IP 和提供的端口索引 peer，而非 peer_id，防止用户冒充
- 对 2 个或更少 peer 的 torrent 避免堆分配，节省内存
- 改进 announce 性能，避免过滤响应 peer
- 在 announce 响应统计中不包括正在 announce 的 peer
- 加固 ConnectionValidator，使 IP 伪造更困难
- 移除配置键 network.poll_event_capacity（始终使用 1）
- 使用 zerocopy 加速请求和响应的解析与序列化
- 按 worker 报告 socket worker 相关的 prometheus 统计
- 移除 CPU 绑定支持

#### 修复

- 任何 worker 线程退出时退出整个应用
- 禁止端口值为 0 的 announce 请求
- 修复 io_uring UB 问题

### aquatic_http

#### 新增

- 在 SIGUSR1 时重载 TLS 证书和密钥
- 支持无 TLS 运行
- 支持反向代理

#### 变更

- 按 packet 源 IP 和提供的端口索引 peer
- 对 4 个或更少 peer 的 torrent 避免堆分配
- 改进 announce 性能
- 移除 CPU 绑定支持

#### 修复

- 修复关闭连接后清理不总是完成的问题
- 任何 worker 线程退出时退出整个应用
- 修复在反向代理后运行 metrics 时发送失败响应的 panic
- 不再总是在发送失败响应后关闭连接

### aquatic_ws

#### 新增

- 支持报告 peer 客户端信息
- 在 SIGUSR1 时重载 TLS 证书和密钥
- 跟踪 peer 发送的 offer，只允许匹配的 answer

#### 变更

- peer 使用 AnnounceEvent::Stopped announce 时不再生成响应
- 不再需要编译时启用 SIMD 扩展
- 只将 announce 和 scrape 响应视为连接仍然存活的标志
- 降低默认 max_peer_age 和 max_connection_idle 配置值
- 移除 CPU 绑定支持

#### 修复

- 修复内存泄漏
- 修复关闭连接后清理不总是完成的问题
- 修复错误响应的双重计数
- 实际关闭发送响应过慢的连接
- 允许使用 AnnounceEvent::Stopped announce 的 peer 稍后在同一 torrent 上使用不同 peer_id

## 0.8.0

### 通用

#### 新增

- 支持 Prometheus 指标端点
- 添加打印解析配置的 CLI 标志
- 添加 aquatic_http_private 实验性私有 tracker 集成

#### 变更

- 将 request workers 重命名为 swarm workers
- 切换到 thin LTO 以加快编译时间
- 使用 Rust 1.64 workspace 继承
- 将 ValidUntil 结构体从 128 位减少到 32 位
- 使用常规 indexmap 替代 amortized-indexmap
- 改进权限降级
- 任何线程 panic 时退出整个程序

### aquatic_udp

#### 新增

- 实验性 io_uring 后端，吞吐量更高
- 可选响应重发缓冲区
- 可选扩展统计（每 torrent peer 直方图）
- 添加 Dockerfile

#### 变更

- 用 BLAKE3 连接验证器替换 ConnectionMap，大幅减少内存消耗
- announce event 为 stopped 时不返回响应 peer
- 忽略源端口值为零的请求

#### 修复

- 计算带宽统计时包括协议头大小

### aquatic_http

#### 变更

- announce event 为 stopped 时不返回响应 peer

### aquatic_http_protocol

#### 修复

- 显式检查 /scrape 路径
- 在头部完全解析前返回 NeedMoreData
- 修复 ScrapeRequest::write 和 AnnounceRequest::write 问题

### aquatic_ws

#### 新增

- 无 TLS 运行时添加 HTTP 健康检查路由

#### 变更

- 使 TLS 可选
- 支持反向代理
- 减少各种结构体大小

#### 修复

- 连接关闭时立即从 swarm 中移除 peer
- 允许 peer 使用多个 peer ID（每个 info hash 只用一个）
