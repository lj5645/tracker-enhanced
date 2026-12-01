#!/usr/bin/env bash
# ============================================================
# tracker-tune.sh v2 — BT Tracker 服务器内核/系统一键调优（多发行版）
#
# 适配: Debian/Ubuntu、RHEL/CentOS/Rocky/Alma/Fedora、openSUSE、
#       Arch/Manjaro、Alpine 等——按 /etc/os-release 探测家族，
#       包管理器（apt/dnf/yum/zypper/pacman/apk）与 init
#       （systemd/OpenRC/sysvinit）自适应。
#
# 用法:
#   tracker-tune.sh check                   环境自检（不改任何配置）
#   tracker-tune.sh apply [--force]         应用优化（sysctl + ulimit + NOTRACK）
#   tracker-tune.sh apply --with-ring       额外把网卡 ring buffer 调到硬件上限
#   tracker-tune.sh apply --with-rps        额外启用 RPS/RFS 多核软中断分流
#   tracker-tune.sh status                  状态总览
#   tracker-tune.sh set <参数> <值>          微调单个 sysctl 并持久化
#   tracker-tune.sh notrack-add <端口>       新增免 conntrack 跟踪端口
#   tracker-tune.sh notrack-remove <端口>    移除免跟踪端口
#   tracker-tune.sh rollback                回滚全部改动（自动备份）
#
# 注意:
#   - 需要 root
#   - NOTRACK 仅适用于 tracker 直接监听宿主机端口（无 DNAT / Docker 端口映射）
#   - conntrack hashsize 只能在线调大，无法降回（重启恢复）
#   - 详细说明见 docs/performance-tuning.md
# ============================================================
set -uo pipefail

SYSCTL_FILE="/etc/sysctl.d/99-conntrack.conf"
CONF_DIR="/etc/tracker-tune"
PARAMS_FILE="$CONF_DIR/params.conf"
PORTS_FILE="$CONF_DIR/ports.conf"
LIMITS_FILE="/etc/security/limits.conf"
SYSTEMD_CONF_DIR="/etc/systemd/system.conf.d"
UNIT_DIR="/etc/systemd/system"
NOTRACK_SCRIPT="/usr/local/sbin/tracker-notrack.sh"
MODPROBE_FILE="/etc/modprobe.d/nf_conntrack.conf"

# 调优项（顺序即写入 sysctl.d 的顺序）
ORDER=(
  "net.netfilter.nf_conntrack_max"
  "net.netfilter.nf_conntrack_tcp_timeout_established"
  "net.core.rmem_max"
  "net.core.wmem_max"
  "net.core.netdev_max_backlog"
  "net.core.somaxconn"
  "net.ipv4.tcp_max_syn_backlog"
  "net.ipv4.tcp_max_tw_buckets"
  "net.ipv4.tcp_fin_timeout"
  "net.ipv4.tcp_tw_reuse"
  "net.ipv4.ip_local_port_range"
)

# 首次生成 params.conf 用的推荐值
default_param() {
  case "$1" in
    net.netfilter.nf_conntrack_max)                      echo "4194304" ;;
    net.netfilter.nf_conntrack_tcp_timeout_established)  echo "86400" ;;
    net.core.rmem_max)                                   echo "16777216" ;;
    net.core.wmem_max)                                   echo "16777216" ;;
    net.core.netdev_max_backlog)                         echo "65535" ;;
    net.core.somaxconn)                                  echo "65535" ;;
    net.ipv4.tcp_max_syn_backlog)                        echo "65535" ;;
    net.ipv4.tcp_max_tw_buckets)                         echo "262144" ;;
    net.ipv4.tcp_fin_timeout)                            echo "15" ;;
    net.ipv4.tcp_tw_reuse)                               echo "1" ;;
    net.ipv4.ip_local_port_range)                        echo "10240 65535" ;;
    *)                                                   echo "" ;;
  esac
}

# 回滚基线（发行版默认值）
baseline_param() {
  case "$1" in
    net.netfilter.nf_conntrack_max)                      echo "262144" ;;
    net.netfilter.nf_conntrack_tcp_timeout_established)  echo "432000" ;;
    net.core.rmem_max)                                   echo "212992" ;;
    net.core.wmem_max)                                   echo "212992" ;;
    net.core.netdev_max_backlog)                         echo "1000" ;;
    net.core.somaxconn)                                  echo "4096" ;;
    net.ipv4.tcp_max_syn_backlog)                        echo "1024" ;;
    net.ipv4.tcp_max_tw_buckets)                         echo "65536" ;;
    net.ipv4.tcp_fin_timeout)                            echo "60" ;;
    net.ipv4.tcp_tw_reuse)                               echo "2" ;;
    net.ipv4.ip_local_port_range)                        echo "32768 60999" ;;
    *)                                                   echo "" ;;
  esac
}

info()  { echo "  [INFO] $*"; }
ok()    { echo "  [ OK ] $*"; }
warn()  { echo "  [WARN] $*"; }
fail()  { echo "  [FAIL] $*"; }
skip()  { echo "  [SKIP] $*"; }

need_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "错误：请使用 root 运行" >&2
    exit 1
  fi
}

norm() { printf '%s' "$1" | tr '\t' ' ' | sed 's/  */ /g'; }

# ---------- 环境探测 ----------
OS_ID="unknown"; OS_LIKE=""; OS_NAME="Unknown"; OS_FAMILY="unknown"
PKG_MANAGER="none"; INIT_SYSTEM="unknown"; FW_BACKEND="none"

detect_os() {
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID="${ID:-unknown}"
    OS_LIKE="${ID_LIKE:-}"
    OS_NAME="${PRETTY_NAME:-$OS_ID}"
  elif [ -r /etc/redhat-release ]; then
    OS_ID="rhel"; OS_NAME=$(cat /etc/redhat-release)
  fi

  case "$OS_ID $OS_LIKE" in
    *debian*|*ubuntu*)                                   OS_FAMILY="debian" ;;
    *rhel*|*centos*|*fedora*|*rocky*|*alma*|*amzn*)      OS_FAMILY="rhel" ;;
    *suse*|*opensuse*|*sles*)                            OS_FAMILY="suse" ;;
    *arch*|*manjaro*)                                    OS_FAMILY="arch" ;;
    *alpine*)                                            OS_FAMILY="alpine" ;;
    *)                                                   OS_FAMILY="unknown" ;;
  esac

  if command -v apt-get >/dev/null 2>&1; then        PKG_MANAGER="apt"
  elif command -v dnf >/dev/null 2>&1; then          PKG_MANAGER="dnf"
  elif command -v yum >/dev/null 2>&1; then          PKG_MANAGER="yum"
  elif command -v zypper >/dev/null 2>&1; then       PKG_MANAGER="zypper"
  elif command -v pacman >/dev/null 2>&1; then       PKG_MANAGER="pacman"
  elif command -v apk >/dev/null 2>&1; then          PKG_MANAGER="apk"
  fi

  if [ "$(ps -p 1 -o comm= 2>/dev/null)" = "systemd" ]; then
    INIT_SYSTEM="systemd"
  elif command -v rc-update >/dev/null 2>&1; then
    INIT_SYSTEM="openrc"
  elif [ -d /etc/rc.d ]; then
    INIT_SYSTEM="sysvinit"
  fi
}

pkg_install() {
  case "$PKG_MANAGER" in
    apt)    apt-get update -qq >/dev/null 2>&1; apt-get install -y --no-install-recommends "$@" >/dev/null 2>&1 ;;
    dnf)    dnf install -y "$@" >/dev/null 2>&1 ;;
    yum)    yum install -y "$@" >/dev/null 2>&1 ;;
    zypper) zypper -n install "$@" >/dev/null 2>&1 ;;
    pacman) pacman -S --noconfirm --needed "$@" >/dev/null 2>&1 ;;
    apk)    apk add --no-cache "$@" >/dev/null 2>&1 ;;
    *)      return 1 ;;
  esac
}

detect_firewall() {
  if command -v iptables >/dev/null 2>&1; then
    local v
    v=$(iptables -V 2>/dev/null || true)
    case "$v" in
      *nf_tables*) FW_BACKEND="iptables-nft" ;;
      *legacy*)    FW_BACKEND="iptables-legacy" ;;
      *)           FW_BACKEND="iptables" ;;
    esac
  elif command -v nft >/dev/null 2>&1; then
    FW_BACKEND="nft"
  fi
}

detect_nic() {
  local n
  n=$(ip route show default 2>/dev/null | awk '/default/ {for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')
  [ -z "$n" ] && n=$(ls /sys/class/net 2>/dev/null | grep -v '^lo$' | head -1)
  echo "$n"
}

# ---------- 配置 ----------
init_conf() {
  mkdir -p "$CONF_DIR"
  if [ ! -f "$PARAMS_FILE" ]; then
    : > "$PARAMS_FILE"
    local k
    for k in "${ORDER[@]}"; do
      echo "$k=$(default_param "$k")" >> "$PARAMS_FILE"
    done
  fi
  if [ ! -f "$PORTS_FILE" ]; then
    echo "6969" > "$PORTS_FILE"
  fi
}

param_get() { grep -m1 "^$1=" "$PARAMS_FILE" 2>/dev/null | cut -d= -f2-; }

write_sysctl() {
  {
    echo "# === BT Tracker / network tuning (managed by tracker-tune.sh) ==="
    echo "# 修改请用: tracker-tune.sh set <参数> <值>"
    echo "# 说明文档: docs/performance-tuning.md"
    local k v
    for k in "${ORDER[@]}"; do
      v=$(param_get "$k")
      [ -z "$v" ] && v=$(default_param "$k")
      echo "$k = $v"
    done
  } > "$SYSCTL_FILE"
}

apply_sysctl() {
  command -v modprobe >/dev/null 2>&1 && modprobe nf_conntrack 2>/dev/null || true
  local k v
  for k in "${ORDER[@]}"; do
    v=$(param_get "$k")
    [ -z "$v" ] && v=$(default_param "$k")
    sysctl -w "$k=$v" >/dev/null 2>&1 || skip "无法应用 $k=$v（内核未编译该项）"
  done

  if [ -d /sys/module/nf_conntrack ]; then
    echo "options nf_conntrack hashsize=1048576" > "$MODPROBE_FILE" 2>/dev/null || true
    echo 1048576 > /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || true
  fi
}

apply_ulimit() {
  local v="1048576"
  if [ -f "$LIMITS_FILE" ]; then
    cp -a "$LIMITS_FILE" "${LIMITS_FILE}.bak.$(date +%Y%m%d-%H%M%S)" 2>/dev/null || true
    sed -i '/# >>> tracker-tune limits/,/# <<< tracker-tune limits/d' "$LIMITS_FILE" 2>/dev/null || true
    {
      echo "# >>> tracker-tune limits"
      echo "*    soft nofile ${v}"
      echo "*    hard nofile ${v}"
      echo "root soft nofile ${v}"
      echo "root hard nofile ${v}"
      echo "# <<< tracker-tune limits"
    } >> "$LIMITS_FILE"
    ok "limits.conf: nofile → ${v}（新登录会话生效）"
  else
    skip "$LIMITS_FILE 不存在，跳过 ulimit"
  fi

  if [ "$INIT_SYSTEM" = "systemd" ] && [ -d /etc/systemd ]; then
    mkdir -p "$SYSTEMD_CONF_DIR"
    cat > "$SYSTEMD_CONF_DIR/90-tracker-tune.conf" <<EOF
# Managed by tracker-tune.sh
[Manager]
DefaultLimitNOFILE=${v}:${v}
EOF
    ok "systemd DefaultLimitNOFILE → ${v}（daemon-reexec 后生效）"
  fi
}

# ---------- NOTRACK ----------
generate_notrack_script() {
  detect_firewall
  {
    echo '#!/bin/bash'
    echo '# Generated by tracker-tune.sh - do not edit by hand'
    echo 'set -u'
    local p proto
    if [ "$FW_BACKEND" = "nft" ]; then
      echo 'nft list table inet tracker_raw >/dev/null 2>&1 || nft add table inet tracker_raw'
      echo 'nft list chain inet tracker_raw prerouting >/dev/null 2>&1 || nft add chain inet tracker_raw prerouting "{ type filter hook prerouting priority raw; policy accept; }"'
      echo 'nft list chain inet tracker_raw output >/dev/null 2>&1 || nft add chain inet tracker_raw output "{ type filter hook output priority raw; policy accept; }"'
      while IFS= read -r p; do
        [ -z "$p" ] && continue
        echo "nft add rule inet tracker_raw prerouting tcp dport $p notrack 2>/dev/null || true"
        echo "nft add rule inet tracker_raw prerouting udp dport $p notrack 2>/dev/null || true"
        echo "nft add rule inet tracker_raw output     tcp sport $p notrack 2>/dev/null || true"
        echo "nft add rule inet tracker_raw output     udp sport $p notrack 2>/dev/null || true"
      done < "$PORTS_FILE"
    else
      while IFS= read -r p; do
        [ -z "$p" ] && continue
        for proto in tcp udp; do
          echo "iptables -t raw -C PREROUTING -p $proto --dport $p -j NOTRACK 2>/dev/null || iptables -t raw -I PREROUTING -p $proto --dport $p -j NOTRACK"
          echo "iptables -t raw -C OUTPUT -p $proto --sport $p -j NOTRACK 2>/dev/null || iptables -t raw -I OUTPUT -p $proto --sport $p -j NOTRACK"
        done
      done < "$PORTS_FILE"
    fi
    echo 'exit 0'
  } > "$NOTRACK_SCRIPT"
  chmod +x "$NOTRACK_SCRIPT"
}

install_persistence() {
  # 旧的分离单元（v1）清理掉，避免与新单元重复
  if [ "$INIT_SYSTEM" = "systemd" ]; then
    systemctl disable --now tracker-notrack.service conntrack-tune.service >/dev/null 2>&1 || true
    rm -f "$UNIT_DIR/tracker-notrack.service" "$UNIT_DIR/conntrack-tune.service"
  fi

  case "$INIT_SYSTEM" in
    systemd)
      cat > "$UNIT_DIR/tracker-tune.service" <<EOF
[Unit]
Description=Apply BT tracker sysctl + NOTRACK rules
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/sysctl -p $SYSCTL_FILE
ExecStart=$NOTRACK_SCRIPT

[Install]
WantedBy=multi-user.target
EOF
      systemctl daemon-reload
      systemctl enable tracker-tune.service >/dev/null 2>&1
      systemctl restart tracker-tune.service
      ok "systemd: tracker-tune.service 已启用（开机应用 sysctl + NOTRACK）"
      ;;
    openrc)
      cat > /etc/local.d/tracker-tune.start <<EOF
#!/bin/sh
sysctl -p $SYSCTL_FILE 2>/dev/null
$NOTRACK_SCRIPT
EOF
      chmod +x /etc/local.d/tracker-tune.start
      rc-update add local default >/dev/null 2>&1 || true
      ok "OpenRC: /etc/local.d/tracker-tune.start 已写入"
      ;;
    sysvinit)
      if [ -f /etc/rc.local ]; then
        sed -i '/# >>> tracker-tune/,/# <<< tracker-tune/d' /etc/rc.local 2>/dev/null || true
        sed -i "/^exit 0/i\\
# >>> tracker-tune\\
sysctl -p $SYSCTL_FILE 2>/dev/null || true\\
$NOTRACK_SCRIPT\\
# <<< tracker-tune" /etc/rc.local 2>/dev/null || true
        chmod +x /etc/rc.local
        ok "sysvinit: /etc/rc.local 已追加"
      else
        skip "/etc/rc.local 不存在，需手工持久化"
      fi
      ;;
    *)
      skip "未识别 init 系统：请手工持久化 'sysctl -p $SYSCTL_FILE' 与 '$NOTRACK_SCRIPT'"
      ;;
  esac
}

# ---------- 可选：ring / RPS ----------
apply_ring() {
  local nic
  nic=$(detect_nic)
  [ -z "$nic" ] && { skip "未找到网卡"; return; }
  if ! command -v ethtool >/dev/null 2>&1; then
    info "安装 ethtool ..."
    pkg_install ethtool || { skip "ethtool 安装失败（可手动安装后重试）"; return; }
  fi
  local g rx tx
  g=$(ethtool -g "$nic" 2>/dev/null) || { skip "ethtool -g $nic 失败（虚拟网卡常见）"; return; }
  rx=$(echo "$g" | awk '/Pre-set maximums/,/Current hardware settings/' | grep -i "RX:" | head -1 | awk '{print $2}')
  tx=$(echo "$g" | awk '/Pre-set maximums/,/Current hardware settings/' | grep -i "TX:" | head -1 | awk '{print $2}')
  if [ -z "$rx" ] || [ -z "$tx" ]; then
    skip "无法解析 $nic 的 ring 上限"
    return
  fi
  if ethtool -G "$nic" rx "$rx" tx "$tx" 2>/dev/null; then
    ok "网卡 $nic ring: rx=$rx tx=$tx"
  else
    skip "设置 $nic ring 失败（不支持或权限不足）"
  fi
}

apply_rps() {
  local nic n mask q set=0
  nic=$(detect_nic)
  [ -z "$nic" ] && { skip "未找到网卡"; return; }
  n=$(nproc 2>/dev/null || echo 1)
  [ "$n" -lt 2 ] && { skip "单核系统无需 RPS"; return; }
  if [ "$n" -ge 32 ]; then mask="ffffffff"; else mask=$(printf '%x' $(( (1 << n) - 1 ))); fi
  for q in /sys/class/net/"$nic"/queues/rx-*/rps_cpus; do
    [ -e "$q" ] || continue
    echo "$mask" > "$q" 2>/dev/null && set=$((set + 1))
  done
  if [ "$set" -gt 0 ]; then
    ok "RPS: $nic 的 $set 个队列掩码 → 0x$mask"
  else
    skip "RPS 不可用（虚拟网卡/容器/内核未启用）"
  fi
  if [ -e /proc/sys/net/core/rps_sock_flow_entries ]; then
    echo 32768 > /proc/sys/net/core/rps_sock_flow_entries 2>/dev/null \
      && ok "rps_sock_flow_entries = 32768" || skip "rps_sock_flow_entries 写入失败"
  fi
}

# ---------- 命令 ----------
check_compat() {
  local bad=0
  echo "=== 环境自检 ==="

  detect_os; detect_firewall
  ok "发行版: $OS_NAME（家族: $OS_FAMILY，包管理: $PKG_MANAGER）"

  case "$INIT_SYSTEM" in
    systemd)  ok "init: systemd" ;;
    openrc)   warn "init: OpenRC —— 持久化走 /etc/local.d（可用，但不支持 systemctl 查看）" ;;
    sysvinit) warn "init: sysvinit —— 持久化走 /etc/rc.local（可用）" ;;
    *)        fail "init: 未识别（需手工持久化）"; bad=$((bad+1)) ;;
  esac

  if [ "${BASH_VERSINFO[0]:-0}" -ge 3 ] 2>/dev/null; then
    ok "bash: ${BASH_VERSION%%(*}"
  else
    fail "bash 版本过低（需 3.0+）"; bad=$((bad+1))
  fi

  case "$FW_BACKEND" in
    iptables*) ok "防火墙后端: $FW_BACKEND（NOTRACK 可用）" ;;
    nft)       ok "防火墙后端: nftables（NOTRACK 走 nft）" ;;
    *)         fail "未找到 iptables/nft —— NOTRACK 不可用"; bad=$((bad+1)) ;;
  esac

  if [ -d /sys/module/nf_conntrack ] || modprobe -n nf_conntrack >/dev/null 2>&1; then
    ok "nf_conntrack: 可用"
  else
    fail "nf_conntrack: 不可用（conntrack 参数无法调整）"; bad=$((bad+1))
  fi

  if mkdir -p /etc/sysctl.d 2>/dev/null && [ -w /etc/sysctl.d ]; then
    ok "sysctl 目录: /etc/sysctl.d 可写"
  else
    fail "/etc/sysctl.d 不可写"; bad=$((bad+1))
  fi

  echo ""
  if [ "$bad" -gt 0 ]; then
    echo "自检结果：$bad 项不满足，可用 'apply --force' 强制继续（部分功能会不可用）。"
    return 1
  fi
  echo "自检结果：通过。"
  return 0
}

cmd_apply() {
  need_root
  local force=0 with_ring=0 with_rps=0 a
  for a in "$@"; do
    case "$a" in
      --force) force=1 ;;
      --with-ring) with_ring=1 ;;
      --with-rps) with_rps=1 ;;
    esac
  done

  if ! check_compat; then
    if [ "$force" -ne 1 ]; then
      echo "中止：请先解决上述问题，或使用 'apply --force'。" >&2
      exit 1
    fi
    warn "自检未通过，按 --force 继续。"
  fi

  init_conf
  echo ""
  echo "=== 1/5 内核参数（sysctl）==="
  write_sysctl
  apply_sysctl
  ok "已写入 $SYSCTL_FILE"

  echo "=== 2/5 文件描述符上限（ulimit）==="
  apply_ulimit

  echo "=== 3/5 NOTRACK 豁免（conntrack 减负）==="
  generate_notrack_script
  bash "$NOTRACK_SCRIPT" >/dev/null 2>&1 || true
  ok "免跟踪端口: $(tr '\n' ' ' < "$PORTS_FILE")"

  echo "=== 4/5 开机持久化（$INIT_SYSTEM）==="
  install_persistence

  echo "=== 5/5 可选优化 ==="
  if [ "$with_ring" -eq 1 ]; then apply_ring; else skip "网卡 ring（--with-ring 启用）"; fi
  if [ "$with_rps" -eq 1 ]; then apply_rps; else skip "RPS/RFS（--with-rps 启用）"; fi

  echo ""
  cmd_status
}

cmd_status() {
  detect_os; detect_firewall
  init_conf

  echo "=== 系统 ==="
  printf "%-14s %s\n" "发行版" "$OS_NAME"
  printf "%-14s %s\n" "家族/包管理" "$OS_FAMILY / $PKG_MANAGER"
  printf "%-14s %s\n" "init" "$INIT_SYSTEM"
  printf "%-14s %s\n" "防火墙后端" "$FW_BACKEND"
  printf "%-14s %s\n" "内核" "$(uname -r)"

  echo ""
  echo "=== 内核参数 ==="
  printf "%-52s %14s %14s %s\n" "参数" "期望" "当前" "结果"
  local bad=0 k want cur res
  for k in "${ORDER[@]}"; do
    want=$(param_get "$k"); [ -z "$want" ] && want=$(default_param "$k")
    cur=$(sysctl -n "$k" 2>/dev/null || echo "-")
    cur=$(norm "$cur"); want=$(norm "$want")
    if [ "$cur" = "$want" ]; then res="OK"; else res="不一致"; bad=$((bad+1)); fi
    printf "%-52s %14s %14s %s\n" "$k" "$want" "$cur" "$res"
  done

  echo ""
  echo "=== conntrack ==="
  local c m
  c=$(sysctl -n net.netfilter.nf_conntrack_count 2>/dev/null || echo 0)
  m=$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo 1)
  printf "条目: %s / %s (%s%%)\n" "$c" "$m" "$(awk -v a="$c" -v b="$m" 'BEGIN { if (b > 0) printf "%.1f", a * 100 / b; else print "0.0" }')"
  printf "hashsize: %s\n" "$(cat /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || echo '-')"
  printf "table full 累计: %s\n" "$(dmesg 2>/dev/null | grep -c 'table full')"

  echo ""
  echo "=== NOTRACK ==="
  printf "免跟踪端口: %s\n" "$(tr '\n' ' ' < "$PORTS_FILE")"
  if [ "$FW_BACKEND" = "nft" ]; then
    printf "nft NOTRACK 规则数: %s\n" "$(nft list table inet tracker_raw 2>/dev/null | grep -c notrack)"
  else
    printf "iptables NOTRACK 规则数: %s\n" "$(iptables -t raw -L PREROUTING -n -v 2>/dev/null | grep -c 'NOTRACK')"
  fi

  echo ""
  echo "=== Tracker ==="
  local tport
  tport=$(head -1 "$PORTS_FILE" 2>/dev/null || echo 6969)
  printf "6969 监听 socket: %s\n" "$(ss -lntup 2>/dev/null | grep -c ":$tport " || echo 0)"
  if pgrep -f 'aquatic-linux' >/dev/null 2>&1; then
    ps -o pid,%cpu,%mem,rss,cmd -p "$(pgrep -d, -f 'aquatic-linux')" 2>/dev/null | head -4
  else
    echo "  aquatic 进程未运行"
  fi

  if [ "$bad" -gt 0 ]; then
    echo ""
    echo "提示：$bad 项与期望值不一致，执行 'tracker-tune.sh apply' 重新应用。"
  fi
}

cmd_set() {
  need_root
  init_conf
  if [ $# -lt 2 ]; then echo "用法: tracker-tune.sh set <参数> <值>" >&2; exit 1; fi
  local k="$1" v="$2"
  case "$k" in
    net.*) ;;
    *) echo "错误：只允许修改 net.* 开头的内核参数" >&2; exit 1 ;;
  esac

  if grep -q "^$k=" "$PARAMS_FILE" 2>/dev/null; then
    awk -v k="$k" -v v="$v" '{ if (index($0, k"=") == 1) print k"="v; else print }' \
      "$PARAMS_FILE" > "$PARAMS_FILE.tmp" && mv "$PARAMS_FILE.tmp" "$PARAMS_FILE"
  else
    echo "$k=$v" >> "$PARAMS_FILE"
    ORDER+=("$k")
  fi

  write_sysctl
  if sysctl -w "$k=$v" >/dev/null 2>&1; then
    ok "已设置 $k = $v（已持久化）"
  else
    warn "运行时设置失败: $k=$v（已写入配置，重启后生效）"
    exit 1
  fi
}

cmd_notrack_add() {
  need_root
  init_conf
  local port="${1:-}"
  case "$port" in ''|*[!0-9]*) echo "错误：端口必须是数字" >&2; exit 1 ;; esac
  grep -qx "$port" "$PORTS_FILE" || echo "$port" >> "$PORTS_FILE"
  generate_notrack_script
  bash "$NOTRACK_SCRIPT" >/dev/null 2>&1 || true
  ok "已加入免跟踪端口: $port"
}

cmd_notrack_remove() {
  need_root
  init_conf
  local port="${1:-}" proto
  detect_firewall
  if [ "$FW_BACKEND" = "nft" ]; then
    nft -a list chain inet tracker_raw prerouting 2>/dev/null \
      | awk -v p="$port" '$0 ~ ("dport " p " ") && /notrack/ {print $NF}' \
      | while read -r h; do nft delete rule inet tracker_raw prerouting handle "$h" 2>/dev/null || true; done
  else
    for proto in tcp udp; do
      iptables -t raw -D PREROUTING -p "$proto" --dport "$port" -j NOTRACK 2>/dev/null || true
      iptables -t raw -D OUTPUT -p "$proto" --sport "$port" -j NOTRACK 2>/dev/null || true
    done
  fi
  grep -vx "$port" "$PORTS_FILE" > "$PORTS_FILE.tmp" 2>/dev/null || true
  mv "$PORTS_FILE.tmp" "$PORTS_FILE"
  ok "已移除免跟踪端口: $port"
}

cmd_rollback() {
  need_root
  detect_os; detect_firewall
  init_conf
  local ts bk p proto k
  ts=$(date +%Y%m%d-%H%M%S)
  bk="/root/network-backup/tracker-tune-$ts"
  mkdir -p "$bk"
  [ -f "$SYSCTL_FILE" ] && cp -a "$SYSCTL_FILE" "$bk/" 2>/dev/null || true
  [ -f "$PARAMS_FILE" ] && cp -a "$PARAMS_FILE" "$bk/" 2>/dev/null || true
  [ -f "$PORTS_FILE" ] && cp -a "$PORTS_FILE" "$bk/" 2>/dev/null || true
  command -v iptables-save >/dev/null 2>&1 && iptables-save > "$bk/iptables.rules" 2>/dev/null || true
  command -v nft >/dev/null 2>&1 && nft list ruleset > "$bk/nft.rules" 2>/dev/null || true

  if [ "$FW_BACKEND" = "nft" ]; then
    nft delete table inet tracker_raw 2>/dev/null || true
  else
    for p in $(cat "$PORTS_FILE" 2>/dev/null); do
      for proto in tcp udp; do
        iptables -t raw -D PREROUTING -p "$proto" --dport "$p" -j NOTRACK 2>/dev/null || true
        iptables -t raw -D OUTPUT -p "$proto" --sport "$p" -j NOTRACK 2>/dev/null || true
      done
    done
  fi

  for k in "${ORDER[@]}"; do
    sysctl -w "$k=$(baseline_param "$k")" >/dev/null 2>&1 || true
  done

  case "$INIT_SYSTEM" in
    systemd)
      systemctl disable --now tracker-tune.service >/dev/null 2>&1 || true
      rm -f "$UNIT_DIR/tracker-tune.service"
      systemctl daemon-reload
      ;;
    openrc)   rm -f /etc/local.d/tracker-tune.start ;;
    sysvinit) sed -i '/# >>> tracker-tune/,/# <<< tracker-tune/d' /etc/rc.local 2>/dev/null || true ;;
  esac

  rm -f "$SYSCTL_FILE" "$MODPROBE_FILE" "$NOTRACK_SCRIPT" "$SYSTEMD_CONF_DIR/90-tracker-tune.conf"
  sed -i '/# >>> tracker-tune limits/,/# <<< tracker-tune limits/d' "$LIMITS_FILE" 2>/dev/null || true
  rm -rf "$CONF_DIR"

  echo "已回滚，备份目录: $bk"
  echo "注意：conntrack hashsize 无法在线降回，重启后恢复默认。"
}

usage() {
  cat <<'EOF'
tracker-tune.sh v2 — BT Tracker 内核/系统调优（多发行版）

用法:
  tracker-tune.sh check                    环境自检（不改配置）
  tracker-tune.sh apply [--force]          应用优化（sysctl + ulimit + NOTRACK）
  tracker-tune.sh apply --with-ring        额外调整网卡 ring buffer
  tracker-tune.sh apply --with-rps         额外启用 RPS/RFS
  tracker-tune.sh status                   状态总览
  tracker-tune.sh set <参数> <值>            微调 sysctl 并持久化
  tracker-tune.sh notrack-add <端口>         新增免 conntrack 端口
  tracker-tune.sh notrack-remove <端口>      移除免跟踪端口
  tracker-tune.sh rollback                 回滚全部改动（自动备份）

适配发行版: Debian/Ubuntu、RHEL/CentOS/Rocky/Alma/Fedora、openSUSE、
            Arch/Manjaro、Alpine（按 os-release 自动探测，包管理与 init 自适应）

示例:
  ./tracker-tune.sh check
  ./tracker-tune.sh apply --with-ring
  ./tracker-tune.sh set net.core.somaxconn 32768
  ./tracker-tune.sh notrack-add 6970

详细说明见 docs/performance-tuning.md
EOF
}

case "${1:-}" in
  check)          shift; check_compat ;;
  apply)          shift; cmd_apply "$@" ;;
  status)         shift; cmd_status ;;
  set)            shift; cmd_set "$@" ;;
  notrack-add)    shift; cmd_notrack_add "$@" ;;
  notrack-remove) shift; cmd_notrack_remove "$@" ;;
  rollback)       shift; cmd_rollback "$@" ;;
  *)              usage ;;
esac
