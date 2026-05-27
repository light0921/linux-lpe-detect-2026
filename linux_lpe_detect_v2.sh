#!/usr/bin/env bash
# =============================================================================
# linux_lpe_detect.sh — 2026 Linux 内核页缓存提权漏洞检测脚本
# =============================================================================
# 覆盖漏洞:
#   Copy Fail   CVE-2026-31431 (CNVD-2026-19044) — AF_ALG authencesn 页缓存写入
#   Dirty Frag  CVE-2026-43284 (CNVD-2026-21358) — xfrm ESP 原地解密
#   Dirty Frag  CVE-2026-43500 (CNVD-2026-21360) — RxRPC 共享分片
#   Fragnesia   CVE-2026-46300 (CNVD-2026-21361) — ESP-in-TCP 变种
#
# 用法:
#   ./linux_lpe_detect.sh              # 完整检测（默认 --quick 模式）
#   ./linux_lpe_detect.sh --quick      # 快速检测（仅模块/配置，无运行时测试）
#   ./linux_lpe_detect.sh --active-test # 启用运行时 AF_ALG 绑定测试（危险）
#   ./linux_lpe_detect.sh --json       # JSON 格式输出
#   ./linux_lpe_detect.sh --help       # 帮助
#
# 作者: zwh_light
# =============================================================================

set -Eeuo pipefail

# ── 颜色定义 ─────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m' # No Color

# ── 全局状态 ─────────────────────────────────────────────────────────────
SCRIPT_NAME="$(basename "$0")"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TIMESTAMP="$(date '+%Y-%m-%d %H:%M:%S')"
OUTPUT_MODE="text"
QUICK_MODE=true       # 默认快速模式（不执行运行时测试）
ACTIVE_TEST_MODE=false # 运行时测试需显式启用
BATCH_MODE=false
FIX_MODE=false
vulnerable_count=0
declare -A VULN_STATUS
declare -A VULN_SCORE

# ── 帮助信息 ─────────────────────────────────────────────────────────────
show_help() {
    cat <<EOF
${BOLD}linux_lpe_detect.sh${NC} — 2026 Linux 内核页缓存提权漏洞检测

${BOLD}用法:${NC}
  $SCRIPT_NAME [选项]

${BOLD}选项:${NC}
  -h, --help          显示此帮助信息
  -q, --quick         快速检测模式（默认，跳过 AF_ALG 运行时绑定测试）
  -a, --active-test   启用运行时 AF_ALG 绑定测试（需要 root，可能触发内核 bug）
  -j, --json          JSON 格式输出
  -b, --batch         批量模式（无颜色，适合自动化扫描）
  -f, --fix           生成缓解措施配置文件（需要 root）
  -o, --output FILE   输出到文件
  -v, --verbose       详细输出

${BOLD}检测的漏洞:${NC}
  [1] Copy Fail  — CVE-2026-31431 (CNVD-2026-19044)
  [2] Dirty Frag — CVE-2026-43284 (CNVD-2026-21358) ESP 路径
  [3] Dirty Frag — CVE-2026-43500 (CNVD-2026-21360) RxRPC 路径
  [4] Fragnesia  — CVE-2026-46300 (CNVD-2026-21361) ESP-in-TCP 变种

${BOLD}状态说明:${NC}
  exploitable_possible — 攻击面存在 + 运行时确认可利用
  attack_surface       — 配置/模块存在但未确认可利用
  no_surface_detected  — 未检测到攻击面
  mitigated            — 已通过缓解措施降低风险
  unknown              — 状态不确定

${BOLD}退出码:${NC}
  0 — 未发现漏洞利用条件
  1 — 发现至少一个漏洞可利用
  2 — 脚本执行错误

${BOLD}示例:${NC}
  sudo $SCRIPT_NAME                  # root 下完整检测（快速模式）
  $SCRIPT_NAME --quick               # 普通用户快速检测
  sudo $SCRIPT_NAME --active-test    # 启用运行时绑定测试
  $SCRIPT_NAME --json | jq .         # JSON 输出
  $SCRIPT_NAME --batch               # 批量模式（无颜色）
  sudo $SCRIPT_NAME --fix            # 自动应用缓解措施
  $SCRIPT_NAME -o report.txt         # 输出到文件
EOF
    exit 0
}

# ── 日志函数 ─────────────────────────────────────────────────────────────
log_info()    { if [[ "$OUTPUT_MODE" == "text" ]]; then echo -e "${BLUE}[*]${NC} $*"; fi; }
log_ok()      { if [[ "$OUTPUT_MODE" == "text" ]]; then echo -e "${GREEN}[✓]${NC} $*"; fi; }
log_warn()    { if [[ "$OUTPUT_MODE" == "text" ]]; then echo -e "${YELLOW}[!]${NC} $*"; fi; }
log_bad()     { if [[ "$OUTPUT_MODE" == "text" ]]; then echo -e "${RED}[✗]${NC} $*"; fi; }
log_header()  { if [[ "$OUTPUT_MODE" == "text" ]]; then echo -e "\n${BOLD}━━━ $* ━━━${NC}"; fi; }
log_detail()  { if [[ "$OUTPUT_MODE" == "text" ]]; then echo -e "    $*"; fi; }

# ── JSON reasons 数组构建（兼容无 jq 环境） ──
build_reasons_json() {
    local -n _arr=$1
    local result="["
    local first=true
    for item in "${_arr[@]}"; do
        # 转义双引号和反斜杠
        local escaped="${item//\\/\\\\}"
        escaped="${escaped//\"/\\\"}"
        if $first; then
            result+="\"$escaped\""
            first=false
        else
            result+=",\"$escaped\""
        fi
    done
    result+="]"
    echo "$result"
}

# ── JSON 输出管理 ──
json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\t'/\\t}"
    echo "$s"
}

json_result=""
json_append() {
    local key="$1" value="$2"
    # JSON 对象/数组（以 { 或 [ 开头）直接输出，不做转义
    if [[ "$value" == "{"* ]] || [[ "$value" == "["* ]]; then
        if [[ -z "$json_result" ]]; then
            json_result="{\"$key\":$value"
        else
            json_result+=",\"$key\":$value"
        fi
        return
    fi
    # 标量值（数字、布尔）直接输出
    if [[ "$value" =~ ^[0-9]+$ ]] || [[ "$value" == "true" ]] || [[ "$value" == "false" ]] || [[ "$value" == "null" ]]; then
        if [[ -z "$json_result" ]]; then
            json_result="{\"$key\":$value"
        else
            json_result+=",\"$key\":$value"
        fi
        return
    fi
    # 字符串值：做转义后加引号
    local escaped
    escaped="$(json_escape "$value")"
    if [[ -z "$json_result" ]]; then
        json_result="{\"$key\":\"$escaped\""
    else
        json_result+=",\"$key\":\"$escaped\""
    fi
}
json_finalize() {
    json_result+="}"
    echo "$json_result"
}

# ── 工具函数 ─────────────────────────────────────────────────────────────
command_exists() { command -v "$1" &>/dev/null; }

check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_warn "非 root 用户运行，部分检测可能不完整"
        log_detail "建议: sudo $SCRIPT_NAME"
        return 1
    fi
    return 0
}

# 统一模块状态检测函数
# 返回: loaded / builtin / available / missing
get_module_state() {
    local mod="$1"

    # 1. 检查是否已加载
    if grep -qE "^${mod} " /proc/modules 2>/dev/null; then
        echo "loaded"
        return 0
    fi

    # 2. 检查是否内置（modinfo 返回 "(kernel)" 表示 builtin）
    local modinfo_path
    modinfo_path="$(modinfo -F filename "$mod" 2>/dev/null || true)"
    if [[ "$modinfo_path" == "(kernel)" ]]; then
        echo "builtin"
        return 0
    fi

    # 3. 检查 modules.builtin 文件
    local builtin_file="/lib/modules/$(uname -r)/modules.builtin"
    if [[ -f "$builtin_file" ]] && grep -qF "${mod}.ko" "$builtin_file" 2>/dev/null; then
        echo "builtin"
        return 0
    fi

    # 4. 检查模块是否可加载
    if [[ -n "$modinfo_path" ]] && [[ "$modinfo_path" != "(kernel)" ]]; then
        echo "available"
        return 0
    fi

    echo "missing"
    return 0
}

# 兼容旧接口
is_module_loaded() {
    [[ "$(get_module_state "$1")" == "loaded" ]]
}

is_module_builtin() {
    local state
    state="$(get_module_state "$1")"
    [[ "$state" == "builtin" ]]
}

is_module_available() {
    local state
    state="$(get_module_state "$1")"
    [[ "$state" != "missing" ]]
}

# 检查内核配置
# 返回: match:y / match:m / mismatch:<val> / disabled / not_found
check_kernel_config() {
    local config_key="$1"
    local value="${2:-ym}"  # 默认检查 y 或 m

    # 尝试多个配置来源
    local config_paths=(
        "/proc/config.gz"
        "/boot/config-$(uname -r)"
        "/boot/config"
        "/lib/modules/$(uname -r)/config"
        "/lib/modules/$(uname -r)/build/.config"
    )

    for cfg in "${config_paths[@]}"; do
        local val=""
        case "$cfg" in
            *.gz)
                if [[ -f "$cfg" ]] && command_exists zcat; then
                    val="$(zcat "$cfg" 2>/dev/null | grep -E "^${config_key}=" | head -1 | cut -d= -f2 || true)"
                fi
                ;;
            *)
                if [[ -f "$cfg" ]]; then
                    val="$(grep -E "^${config_key}=" "$cfg" 2>/dev/null | head -1 | cut -d= -f2 || true)"
                fi
                ;;
        esac

        if [[ -n "$val" ]]; then
            # 检查值是否匹配（支持 ym 表示 y 或 m 都算匹配）
            if [[ "$value" == "ym" ]]; then
                [[ "$val" == "y" || "$val" == "m" ]] && { echo "match:$val"; return 0; }
                [[ "$val" == "n" || "$val" == "not set" ]] && { echo "disabled"; return 0; }
            else
                [[ "$val" == "$value" ]] && { echo "match:$val"; return 0; }
            fi
            echo "mismatch:$val"
            return 0
        fi
    done

    echo "not_found"
    return 0
}

check_sysctl() {
    local key="$1"
    local val
    val="$(sysctl -n "$key" 2>/dev/null || true)"
    echo "$val"
}

# ── 可利用性评分系统 ─────────────────────────────────────────────────────
calculate_score() {
    local reasons=("$@")
    local score=0

    for r in "${reasons[@]}"; do
        case "$r" in
            runtime_exploitable) score=$((score + 5)) ;;
            *_not_loaded)        score=$((score - 1)) ;;   # 必须在 *_loaded 之前！
            *_loaded)            score=$((score + 3)) ;;
            *_builtin)           score=$((score + 2)) ;;
            active_*)            score=$((score + 2)) ;;
            modprobe_*)          score=$((score - 2)) ;;
            initcall_*)          score=$((score - 3)) ;;
            runtime_blocked)     score=$((score - 1)) ;;
            config_unreadable)   score=$((score + 0)) ;;
        esac
    done

    # 确保分数非负
    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

# ── 系统信息 ─────────────────────────────────────────────────────────────
collect_system_info() {
    local kernel_ver arch distro

    kernel_ver="$(uname -r)"
    arch="$(uname -m)"
    distro="$(cat /etc/os-release 2>/dev/null | grep '^PRETTY_NAME=' | cut -d= -f2 | tr -d '"' || echo "Unknown")"

    json_append "timestamp" "$TIMESTAMP"
    json_append "hostname" "$(hostname)"
    json_append "kernel" "$kernel_ver"
    json_append "arch" "$arch"
    json_append "distro" "$distro"

    log_header "系统信息"
    log_detail "主机名:     $(hostname)"
    log_detail "内核版本:   $kernel_ver"
    log_detail "架构:       $arch"
    log_detail "发行版:     $distro"
    log_detail "检测时间:   $TIMESTAMP"
    log_detail "运行用户:   $(whoami) (UID=$EUID)"
    [[ "$ACTIVE_TEST_MODE" == true ]] && log_warn "运行时测试模式: 已启用（--active-test）"

    # 内核大版本
    local major minor
    major="$(echo "$kernel_ver" | cut -d. -f1)"
    minor="$(echo "$kernel_ver" | cut -d. -f2)"
    json_append "kernel_major" "$major"
    json_append "kernel_minor" "$minor"
}

# ╔════════════════════════════════════════════════════════════════════════╗
# ║  检测 [1] Copy Fail — CVE-2026-31431 (CNVD-2026-19044)                ║
# ╚════════════════════════════════════════════════════════════════════════╝
check_copy_fail() {
    local cve="CVE-2026-31431"
    local cnvd="CNVD-2026-19044"
    local status="no_surface_detected"
    local reasons=()

    log_header "检测 [1/4] Copy Fail — $cve ($cnvd)"

    # ── 1.0 内核版本下限判断 ──
    # AF_ALG AEAD 接口在 4.9 引入，低版本内核直接跳过
    local kver major minor
    kver="$(uname -r)"
    major="$(echo "$kver" | cut -d. -f1)"
    minor="$(echo "$kver" | cut -d. -f2)"

    if [[ "$major" -lt 4 ]] || { [[ "$major" -eq 4 ]] && [[ "$minor" -lt 9 ]]; }; then
        log_ok "内核版本 < 4.9，AF_ALG AEAD 接口不存在，漏洞未引入"
        reasons+=("kernel_too_old")
        VULN_STATUS["copy_fail"]="no_surface_detected"
        VULN_SCORE["copy_fail"]=0
        json_append "copy_fail" "{\"cve\":\"$cve\",\"cnvd\":\"$cnvd\",\"status\":\"no_surface_detected\",\"score\":0,\"reasons\":$(build_reasons_json reasons)}"
        return 0
    fi

    # ── 1.1 内核配置检查 ──
    local cfg_result
    cfg_result="$(check_kernel_config "CONFIG_CRYPTO_USER_API_AEAD" "ym")"

    case "$cfg_result" in
        match:*) local cfg_val="${cfg_result#*:}"
                 log_detail "CONFIG_CRYPTO_USER_API_AEAD = $cfg_val (AF_ALG 可用)"
                 reasons+=("CONFIG_CRYPTO_USER_API_AEAD=$cfg_val") ;;
        mismatch) log_ok "CONFIG_CRYPTO_USER_API_AEAD 已设为非 y/m"
                  reasons+=("CONFIG_CRYPTO_USER_API_AEAD!=y") ;;
        not_found) log_warn "无法读取内核配置，继续运行时检测"
                   reasons+=("config_unreadable") ;;
    esac

    # ── 1.2 algif_aead 模块状态 ──
    local mod_state
    mod_state="$(get_module_state "algif_aead")"
    case "$mod_state" in
        loaded)  log_detail "algif_aead 模块: 已加载"
                 reasons+=("algif_aead_loaded") ;;
        builtin) log_detail "algif_aead 模块: 内核内置"
                 reasons+=("algif_aead_builtin") ;;
        *)       log_ok "algif_aead 模块: 未加载"
                 reasons+=("algif_aead_not_loaded") ;;
    esac

    # ── 1.3 内核修复版本判断（APPROXIMATE） ──
    # 已知修复 commit: a664bf3d603d（主线 7.0-rc1 合入，backport 至各稳定分支）
    # 以下版本号为 APPROXIMATE（近似值），各发行版通过 backport 修复，版本号不完全匹配：
    #   主线 7.0+ / 稳定 6.18.22+ / 稳定 6.19.12+
    # 务必以发行版安全公告为准，切勿仅依赖此版本号判断！
    # 参考: https://copy.fail/（漏洞影响范围: since 2017）
    local patch
    patch="$(echo "$kver" | cut -d. -f3 | sed "s/[^0-9].*//")"
    if { [[ "$major" -ge 7 ]]; } || \
       { [[ "$major" -eq 6 ]] && [[ "$minor" -ge 20 ]]; } || \
       { [[ "$major" -eq 6 ]] && [[ "$minor" -eq 19 ]] && [[ "${patch:-0}" -ge 12 ]]; } || \
       { [[ "$major" -eq 6 ]] && [[ "$minor" -eq 18 ]] && [[ "${patch:-0}" -ge 22 ]]; }; then
        log_ok "内核版本 APPROXIMATE 匹配修复范围（$(uname -r)）"
        log_detail "请以发行版安全公告确认为准，版本号仅作参考"
        if [[ "$status" == "attack_surface" ]]; then
            status="no_surface_detected"
        fi
    fi

    # ── 1.4 运行时 AF_ALG AEAD 绑定测试（需显式启用） ──
    if [[ "$ACTIVE_TEST_MODE" == true ]]; then
        log_warn "执行 AF_ALG authencesn 运行时绑定测试（危险操作）..."
        local test_result
        test_result="$(python3 -c '
import socket, sys, ctypes, os
try:
    # Step 1: 创建 AF_ALG 套接字
    sock = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
    
    # Step 2: 用 ctypes 构造带 null 字节的算法名
    # struct sockaddr_alg { sa_family, type[14], name[64] }
    # type = "aead", name = "authencesn(hmac(sha256),cbc(aes))"
    alg_type = b"aead" + b"\x00" * 10  # 14 bytes total
    alg_name = b"authencesn(hmac(sha256),cbc(aes))"
    alg_name = (alg_name[:63]).ljust(64, b"\x00")  # 64 bytes, null-padded

    # 打包 sockaddr_alg: family(2B) + type(14B) + name(64B) = 80B
    # AF_ALG = 38
    addr = alg_type + alg_name  # alg_name 已在上行完成了 ljust
    
    # 用 os.bind 直接系统调用 (绕过 Python 字符串检查)
    # libc bind 需要通过 ctypes
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    sock_fd = sock.fileno()
    
    # 构造 sockaddr: sa_family (unsigned short = 2 bytes, AF_ALG=38) + addr
    import struct
    sa_family = struct.pack("H", 38)  # AF_ALG
    full_addr = sa_family + addr
    
    ret = libc.bind(sock_fd, full_addr, len(full_addr))
    if ret == 0:
        sock.close()
        print("VULNERABLE")
    else:
        err = ctypes.get_errno()
        sock.close()
        if err == 97:  # EAFNOSUPPORT
            print("NOT_VULNERABLE")
        elif err == 2:  # ENOENT
            print("NOT_VULNERABLE")
        elif err == 13:  # EACCES
            print("PERMISSION_DENIED")
        else:
            print(f"BIND_ERROR:{err}")
except PermissionError:
    print("PERMISSION_DENIED")
except OSError as e:
    if e.errno == 97:
        print("NOT_VULNERABLE")
    elif e.errno == 2:
        print("NOT_VULNERABLE")
    elif e.errno == 13:
        print("PERMISSION_DENIED")
    else:
        print(f"ERROR:{e.errno}:{e}")
except Exception as e:
    print(f"ERROR:{e}")
' 2>/dev/null || echo "SCRIPT_ERROR")"

        case "$test_result" in
            VULNERABLE)
                log_warn "运行时绑定测试: AF_ALG AEAD 可达，攻击面存在"
                log_detail "注意：bind 成功 ≠ 可利用，需确认 authencesn 原地写入路径未被回退"
                reasons+=("runtime_aead_reachable")
                status="attack_surface"
                ;;
            NOT_VULNERABLE)
                log_ok "运行时绑定测试: 无法绑定 AF_ALG AEAD（安全）"
                reasons+=("runtime_blocked")
                ;;
            PERMISSION_DENIED)
                log_warn "运行时绑定测试: 权限不足或被 seccomp 拦截（无法确认）"
                reasons+=("runtime_undetermined")
                status="unknown"
                ;;
            SCRIPT_ERROR)
                log_warn "运行时绑定测试: Python3/ctypes 不可用，回退到模块检查"
                if [[ "$mod_state" == "loaded" || "$mod_state" == "builtin" ]]; then
                    log_warn "algif_aead 存在于内核，存在攻击面"
                    status="attack_surface"
                fi
                ;;
            BIND_ERROR:*)
                local err_detail="${test_result#BIND_ERROR:}"
                log_warn "运行时绑定测试: bind 失败 (errno=$err_detail)，可能已修复"
                reasons+=("runtime_bind_failed")
                ;;
            ERROR:*)
                local err_detail="${test_result#ERROR:}"
                log_warn "运行时绑定测试: 错误 ($err_detail)"
                reasons+=("runtime_error")
                status="unknown"
                ;;              
            *)
                log_warn "运行时绑定测试: 未知结果 ($test_result)"
                status="unknown"
                ;;
        esac
    else
        log_detail "快速模式: 跳过运行时绑定测试（使用 --active-test 启用）"
        # 快速模式下根据模块状态判断
        if [[ "$mod_state" == "loaded" || "$mod_state" == "builtin" ]]; then
            status="attack_surface"
        fi
    fi

    # ── 1.5 modprobe 黑名单检查 ──
    local blacklist_files=(
        "/etc/modprobe.d/disable-algif-aead.conf"
        "/etc/modprobe.d/blacklist.conf"
    )
    local blacklisted=false
    for bf in "${blacklist_files[@]}"; do
        if [[ -f "$bf" ]] && grep -qE 'install algif_aead /bin/false|blacklist algif_aead' "$bf" 2>/dev/null; then
            blacklisted=true
            log_detail "modprobe 黑名单: $bf 中已禁用 algif_aead"
            break
        fi
    done

    if [[ "$blacklisted" == true ]]; then
        # 检查模块是否为 builtin - 如果是，黑名单无效
        if [[ "$mod_state" == "builtin" ]]; then
            log_warn "模块 algif_aead 为内核内置，modprobe 黑名单无效"
        elif [[ "$status" == "attack_surface" || "$status" == "exploitable_possible" ]]; then
            log_warn "modprobe 黑名单存在，但仅阻止手动加载，运行时可能仍可利用"
            reasons+=("modprobe_blacklisted")
        fi
    fi

    # ── 1.6 initcall 启动参数检查 ──
    if [[ -f /proc/cmdline ]]; then
        if grep -q 'initcall_blacklist=algif_aead_init' /proc/cmdline 2>/dev/null; then
            log_ok "initcall 黑名单: algif_aead_init 已在内核启动参数中禁用"
            reasons+=("initcall_blacklisted")
            [[ "$status" == "exploitable_possible" ]] && status="mitigated"
        fi
    fi

    # ── 计算评分 ──
    local score
    score="$(calculate_score "${reasons[@]}")"
    VULN_SCORE["copy_fail"]="$score"
    log_detail "可利用性评分: $score"

    # ── 汇总 ──
    VULN_STATUS["copy_fail"]="$status"
    json_append "copy_fail" "{\"cve\":\"$cve\",\"cnvd\":\"$cnvd\",\"status\":\"$status\",\"score\":$score,\"reasons\":$(build_reasons_json reasons)}"

    case "$status" in
        exploitable_possible) log_bad "结论: ★ Copy Fail 可利用！"; vulnerable_count=$((vulnerable_count + 1)) ;;
        attack_surface)       log_warn "结论: 存在攻击面，建议深入排查" ;;
        no_surface_detected)  log_ok "结论: 未发现 Copy Fail 利用条件" ;;
        mitigated)            log_ok "结论: 已缓解（initcall 黑名单）" ;;
        *)                    log_warn "结论: 状态不确定" ;;
    esac
}

# ╔════════════════════════════════════════════════════════════════════════╗
# ║  检测 [2] Dirty Frag — CVE-2026-43284 (CNVD-2026-21358) ESP 路径      ║
# ╚════════════════════════════════════════════════════════════════════════╝
check_dirty_frag_esp() {
    local cve="CVE-2026-43284"
    local cnvd="CNVD-2026-21358"
    local status="no_surface_detected"
    local reasons=()

    log_header "检测 [2/4] Dirty Frag (ESP) — $cve ($cnvd)"

    # ── 2.1 内核配置 ──
    local xfrm_cfg esp4_cfg esp6_cfg
    xfrm_cfg="$(check_kernel_config "CONFIG_XFRM" "ym")"
    esp4_cfg="$(check_kernel_config "CONFIG_INET_ESP" "ym")"
    esp6_cfg="$(check_kernel_config "CONFIG_INET6_ESP" "ym")"

    [[ "$xfrm_cfg" == match:* ]] && reasons+=("CONFIG_XFRM=${xfrm_cfg#*:}")
    [[ "$esp4_cfg" == match:* ]] && reasons+=("CONFIG_INET_ESP=${esp4_cfg#*:}")
    [[ "$esp6_cfg" == match:* ]] && reasons+=("CONFIG_INET6_ESP=${esp6_cfg#*:}")

    log_detail "CONFIG_XFRM:     $( [[ $xfrm_cfg == match:* ]] && echo "${xfrm_cfg#*:}" || echo "n/?" )"
    log_detail "CONFIG_INET_ESP: $( [[ $esp4_cfg == match:* ]] && echo "${esp4_cfg#*:}" || echo "n/?" )"
    log_detail "CONFIG_INET6_ESP: $( [[ $esp6_cfg == match:* ]] && echo "${esp6_cfg#*:}" || echo "n/?" )"

    # ── 2.2 模块状态 ──
    local esp_available=false
    local esp_loaded=false

    for mod in esp4 esp4_offload xfrm4_mode_tunnel; do
        local mod_state
        mod_state="$(get_module_state "$mod")"
        case "$mod_state" in
            loaded)  log_detail "模块 $mod: 已加载"
                     esp_loaded=true
                     reasons+=("${mod}_loaded") ;;
            builtin) log_detail "模块 $mod: 内核内置"
                     esp_available=true
                     reasons+=("${mod}_builtin") ;;
        esac
    done

    for mod in esp6 esp6_offload xfrm6_mode_tunnel; do
        local mod_state
        mod_state="$(get_module_state "$mod")"
        case "$mod_state" in
            loaded)  log_detail "模块 $mod: 已加载"
                     esp_loaded=true
                     reasons+=("${mod}_loaded") ;;
            builtin) log_detail "模块 $mod: 内核内置"
                     esp_available=true
                     reasons+=("${mod}_builtin") ;;
        esac
    done

    if [[ "$esp_loaded" == true ]]; then
        log_warn "ESP 模块已加载，但需确认 IPsec 是否实际使用"
        status="attack_surface"
    elif [[ "$esp_available" == true ]]; then
        log_warn "ESP 模块内置于内核，虽未主动使用但可被利用"
        status="attack_surface"
    elif [[ "$esp4_cfg" == match:y || "$esp6_cfg" == match:y ]]; then
        log_warn "ESP 内置于内核（CONFIG=y），攻击面存在"
        status="attack_surface"
    elif [[ "$esp4_cfg" == match:m || "$esp6_cfg" == match:m ]]; then
        log_detail "ESP 编译为模块（=m）但当前未加载，实际无法利用"
        log_detail "非特权用户无法加载内核模块，此路径不可达"
        status="no_surface_detected"
    else
        log_ok "ESP 模块未加载且未内置"
        status="no_surface_detected"
    fi

    # ── 2.3 内核版本判断 ──
    local kver
    kver="$(uname -r)"
    local major minor patch
    major="$(echo "$kver" | cut -d. -f1)"
    minor="$(echo "$kver" | cut -d. -f2)"
    patch="$(echo "$kver" | cut -d. -f3 | sed "s/[^0-9].*//")"
    # ESP splice 路径在 3.x 引入（网络子系统层面）
    # 注意：Dirty Frag 利用的 ESP 原地解密特定优化路径可能引入更晚
    # 此处版本下限基于 ESP splice 机制的引入时间推断，未经官方确认
    # 保守策略：对 ≥3.0 的内核全面检查
    # 受影响范围：3.0+ ~ 未打补丁版本（Red Hat 确认受影响: RHEL 8/9/10）
    if [[ "$major" -lt 3 ]]; then
        log_ok "内核版本过旧 (<3.0)，ESP splice 路径不存在"
        status="no_surface_detected"
    fi

    # ── 2.4 modprobe 黑名单 ──
    local conf_file="/etc/modprobe.d/dirtyfrag.conf"
    local bl_esp4=false bl_esp6=false bl_esp4_off=false bl_esp6_off=false

    if [[ -f "$conf_file" ]]; then
        grep -qE '^[[:space:]]*install[[:space:]]+esp4[[:space:]]+/bin/false' "$conf_file" && bl_esp4=true
        grep -qE '^[[:space:]]*install[[:space:]]+esp6[[:space:]]+/bin/false' "$conf_file" && bl_esp6=true
        grep -qE '^[[:space:]]*install[[:space:]]+esp4_offload[[:space:]]+/bin/false' "$conf_file" && bl_esp4_off=true
        grep -qE '^[[:space:]]*install[[:space:]]+esp6_offload[[:space:]]+/bin/false' "$conf_file" && bl_esp6_off=true
    fi

    if [[ "$bl_esp4" == true && "$bl_esp6" == true && "$bl_esp4_off" == true && "$bl_esp6_off" == true ]]; then
        # 检查模块是否为 builtin - 如果是，黑名单无效
        local esp4_state esp6_state
        esp4_state="$(get_module_state "esp4")"
        esp6_state="$(get_module_state "esp6")"
        if [[ "$esp4_state" == "builtin" || "$esp6_state" == "builtin" ]]; then
            log_warn "ESP 模块为内核内置，modprobe 黑名单无效"
        else
            log_ok "dirtyfrag.conf: esp4/esp6/esp4_offload/esp6_offload 已通过 modprobe 禁用"
            reasons+=("modprobe_esp_blocked")
            [[ "$status" == "exploitable_possible" || "$status" == "attack_surface" ]] && status="mitigated"
        fi
    elif [[ -f "$conf_file" ]]; then
        log_warn "dirtyfrag.conf 存在但不完整"
    fi

    # ── 2.5 IPsec 状态检查 ──
    # ESP 模块已加载不等同于 IPsec 正在使用；有活跃 SA 才确认可利用
    if command_exists ip; then
        local xfrm_state_count
        xfrm_state_count="$(ip xfrm state list 2>/dev/null | grep -c '^src ' || true)"
        if [[ "${xfrm_state_count:-0}" -gt 0 ]]; then
            log_bad "IPsec XFRM 状态: $xfrm_state_count 条活跃 SA — 确认 IPsec 正在使用"
            reasons+=("active_ipsec_sa")
            [[ "$status" == "attack_surface" ]] && status="exploitable_possible"
        else
            if [[ "$esp_loaded" == true ]]; then
                log_detail "IPsec XFRM 状态: 无活跃 SA — ESP 模块已加载但 IPsec 未实际使用"
            else
                log_detail "IPsec XFRM 状态: 无活跃 SA，ESP 模块也未加载"
            fi
        fi
    fi

    # ── 计算评分 ──
    local score
    score="$(calculate_score "${reasons[@]}")"
    VULN_SCORE["dirty_frag_esp"]="$score"
    log_detail "可利用性评分: $score"

    # ── 汇总 ──
    VULN_STATUS["dirty_frag_esp"]="$status"
    json_append "dirty_frag_esp" "{\"cve\":\"$cve\",\"cnvd\":\"$cnvd\",\"status\":\"$status\",\"score\":$score,\"reasons\":$(build_reasons_json reasons)}"

    case "$status" in
        exploitable_possible) log_bad "结论: ★ Dirty Frag (ESP) 可利用！"; vulnerable_count=$((vulnerable_count + 1)) ;;
        attack_surface)       log_warn "结论: ESP 相关功能存在，攻击面存在" ;;
        no_surface_detected)  log_ok "结论: 未发现 ESP 利用条件" ;;
        mitigated)            log_ok "结论: 已缓解（modprobe 黑名单）" ;;
    esac
}

# ╔════════════════════════════════════════════════════════════════════════╗
# ║  检测 [3] Dirty Frag — CVE-2026-43500 (CNVD-2026-21360) RxRPC 路径    ║
# ╚════════════════════════════════════════════════════════════════════════╝
check_dirty_frag_rxrpc() {
    local cve="CVE-2026-43500"
    local cnvd="CNVD-2026-21360"
    local status="no_surface_detected"
    local reasons=()

    log_header "检测 [3/4] Dirty Frag (RxRPC) — $cve ($cnvd)"

    # ── 3.0 内核版本范围判断 ──
    # RxRPC 共享分片漏洞代码于 2023年6月随内核 6.5 引入
    # 老版本（<6.5）虽有 rxrpc 模块但不存在此漏洞路径
    local kver major minor
    kver="$(uname -r)"
    major="$(echo "$kver" | cut -d. -f1)"
    minor="$(echo "$kver" | cut -d. -f2)"
    if [[ "$major" -lt 6 ]] || { [[ "$major" -eq 6 ]] && [[ "$minor" -lt 5 ]]; }; then
        log_ok "内核版本 < 6.5，RxRPC 共享分片路径的漏洞代码不存在"
        reasons+=("kernel_too_old")
        VULN_STATUS["dirty_frag_rxrpc"]="no_surface_detected"
        VULN_SCORE["dirty_frag_rxrpc"]=0
        json_append "dirty_frag_rxrpc" "{\"cve\":\"$cve\",\"cnvd\":\"$cnvd\",\"status\":\"no_surface_detected\",\"score\":0,\"reasons\":$(build_reasons_json reasons)}"
        return 0
    fi

    # ── 3.1 内核配置 ──
    local rxrpc_cfg
    rxrpc_cfg="$(check_kernel_config "CONFIG_AF_RXRPC" "ym")"
    log_detail "CONFIG_AF_RXRPC: $( [[ $rxrpc_cfg == match:* ]] && echo "${rxrpc_cfg#*:}" || echo "n/?" )"

    [[ "$rxrpc_cfg" == match:* ]] && reasons+=("CONFIG_AF_RXRPC=${rxrpc_cfg#*:}")

    # ── 3.2 模块状态 ──
    local rxrpc_available=false
    local mod_state
    mod_state="$(get_module_state "rxrpc")"

    case "$mod_state" in
        loaded)  log_bad "rxrpc 模块: 已加载"
                 rxrpc_available=true
                 reasons+=("rxrpc_loaded")
                 status="exploitable_possible" ;;
        builtin) log_warn "rxrpc 模块: 内核内置"
                 rxrpc_available=true
                 reasons+=("rxrpc_builtin")
                 status="attack_surface" ;;
        *)       log_ok "rxrpc 模块: 未加载"
                 reasons+=("rxrpc_not_loaded") ;;
    esac

    # ── 3.3 检查是否有 rxrpc 套接字在使用 ──
    if command_exists ss; then
        local rxrpc_socks
        # 先检查 ss 是否支持 rxrpc 协议族
        rxrpc_socks="$(ss -f rxrpc -a 2>/dev/null || true)"
        if [[ -n "$rxrpc_socks" ]] && echo "$rxrpc_socks" | grep -q '^u_'; then
            local sock_count
            sock_count="$(echo "$rxrpc_socks" | grep -c '^u_' || true)"
            if [[ "$sock_count" -gt 0 ]]; then
                log_detail "活跃 RxRPC 套接字: $sock_count 个"
                reasons+=("active_rxrpc_sockets")
                status="exploitable_possible"
            fi
        fi
    fi

    # ── 3.4 modprobe 黑名单 ──
    local conf_file="/etc/modprobe.d/dirtyfrag.conf"
    local bl_rxrpc=false

    if [[ -f "$conf_file" ]]; then
        grep -qE '^[[:space:]]*install[[:space:]]+rxrpc[[:space:]]+/bin/false' "$conf_file" && bl_rxrpc=true
    fi

    if [[ "$bl_rxrpc" == true ]]; then
        # 检查模块是否为 builtin - 如果是，黑名单无效
        if [[ "$mod_state" == "builtin" ]]; then
            log_warn "模块 rxrpc 为内核内置，modprobe 黑名单无效"
        else
            log_ok "dirtyfrag.conf: rxrpc 已通过 modprobe 禁用"
            reasons+=("modprobe_rxrpc_blocked")
            [[ "$status" == "exploitable_possible" || "$status" == "attack_surface" ]] && status="mitigated"
        fi
    fi

    # ── 计算评分 ──
    local score
    score="$(calculate_score "${reasons[@]}")"
    VULN_SCORE["dirty_frag_rxrpc"]="$score"
    log_detail "可利用性评分: $score"

    # ── 汇总 ──
    VULN_STATUS["dirty_frag_rxrpc"]="$status"
    json_append "dirty_frag_rxrpc" "{\"cve\":\"$cve\",\"cnvd\":\"$cnvd\",\"status\":\"$status\",\"score\":$score,\"reasons\":$(build_reasons_json reasons)}"

    case "$status" in
        exploitable_possible) log_bad "结论: ★ Dirty Frag (RxRPC) 可利用！"; vulnerable_count=$((vulnerable_count + 1)) ;;
        attack_surface)       log_warn "结论: RxRPC 功能存在，攻击面存在" ;;
        no_surface_detected)  log_ok "结论: 未发现 RxRPC 利用条件" ;;
        mitigated)            log_ok "结论: 已缓解（modprobe 黑名单）" ;;
    esac
}

# ╔════════════════════════════════════════════════════════════════════════╗
# ║  检测 [4] Fragnesia — CVE-2026-46300 (CNVD-2026-21361)                 ║
# ╚════════════════════════════════════════════════════════════════════════╝
check_fragnesia() {
    local cve="CVE-2026-46300"
    local cnvd="CNVD-2026-21361"
    local status="no_surface_detected"
    local reasons=()

    log_header "检测 [4/4] Fragnesia — $cve ($cnvd)"

    log_detail "Fragnesia 是 Dirty Frag (ESP) 的变种，利用 ESP-in-TCP 路径"
    log_detail "检测方法：与 Dirty Frag (ESP) 共享相同的攻击面"

    # ── 4.1 检查 ESP 状态（同 Dirty Frag ESP） ──
    local esp_loaded=false
    for mod in esp4 esp6; do
        local mod_state
        mod_state="$(get_module_state "$mod")"
        [[ "$mod_state" == "loaded" || "$mod_state" == "builtin" ]] && esp_loaded=true
    done

    if [[ "$esp_loaded" == true ]]; then
        log_warn "ESP 模块可用，Fragnesia 攻击面存在"
        reasons+=("esp_available")
        status="attack_surface"
    else
        log_ok "ESP 模块不可用，Fragnesia 利用面受控"
        status="no_surface_detected"
    fi

    # ── 4.2 检查 ESP-in-TCP 支持 ──
    local espintcp_enabled
    espintcp_enabled="$(check_sysctl "net.ipv4.espintcp_enabled")"
    [[ -z "$espintcp_enabled" ]] && espintcp_enabled="0"
    log_detail "net.ipv4.espintcp_enabled = $espintcp_enabled"
    if [[ "$espintcp_enabled" == "1" ]]; then
        log_bad "ESP-in-TCP 已启用 — Fragnesia 的直接利用路径确认存在"
        reasons+=("espintcp_enabled")
        status="exploitable_possible"
    fi

    # ── 4.3 modprobe 黑名单 ──
    local conf_file="/etc/modprobe.d/dirtyfrag.conf"
    if [[ -f "$conf_file" ]] && grep -qE 'install esp[46] /bin/false' "$conf_file" 2>/dev/null; then
        # 检查模块是否为 builtin - 如果是，黑名单无效
        local esp4_state esp6_state
        esp4_state="$(get_module_state "esp4")"
        esp6_state="$(get_module_state "esp6")"
        if [[ "$esp4_state" == "builtin" || "$esp6_state" == "builtin" ]]; then
            log_warn "ESP 模块为内核内置，modprobe 黑名单无效"
        else
            log_ok "dirtyfrag.conf: ESP 模块已通过 modprobe 禁用（同样覆盖 Fragnesia）"
            reasons+=("modprobe_esp_blocked")
            [[ "$status" == "exploitable_possible" ]] && status="mitigated"
        fi
    fi

    # ── 计算评分 ──
    local score
    score="$(calculate_score "${reasons[@]}")"
    VULN_SCORE["fragnesia"]="$score"
    log_detail "可利用性评分: $score"

    # ── 汇总 ──
    VULN_STATUS["fragnesia"]="$status"
    json_append "fragnesia" "{\"cve\":\"$cve\",\"cnvd\":\"$cnvd\",\"status\":\"$status\",\"score\":$score,\"reasons\":$(build_reasons_json reasons)}"

    case "$status" in
        exploitable_possible) log_bad "结论: ★ Fragnesia 可利用！"; vulnerable_count=$((vulnerable_count + 1)) ;;
        attack_surface)       log_warn "结论: ESP-in-TCP 已启用，攻击面存在" ;;
        no_surface_detected)  log_ok "结论: 未发现 Fragnesia 利用条件" ;;
        mitigated)            log_ok "结论: 已缓解（modprobe 黑名单）" ;;
    esac
}

# ╔════════════════════════════════════════════════════════════════════════╗
# ║  缓解建议                                                              ║
# ╚════════════════════════════════════════════════════════════════════════╝
show_recommendations() {
    log_header "缓解建议"

    echo ""
    echo -e "${BOLD}短期缓解（无需重启）:${NC}"
    echo "  ─────────────────────────────────────────────────────"
    echo "  1. 创建 /etc/modprobe.d/dirtyfrag.conf:"
    echo ""
    echo "     cat > /etc/modprobe.d/dirtyfrag.conf <<'EOF'"
    echo "     # 禁用 Dirty Frag / Fragnesia 利用模块"
    echo "     install esp4 /bin/false"
    echo "     install esp6 /bin/false"
    echo "     install esp4_offload /bin/false"
    echo "     install esp6_offload /bin/false"
    echo "     install rxrpc /bin/false"
    echo "     EOF"
    echo ""
    echo "  2. 卸载已加载的模块:"
    echo "     sudo modprobe -r esp4 esp6 esp4_offload esp6_offload rxrpc 2>/dev/null"
    echo ""
    echo "  3. 针对 Copy Fail:"
    echo "     sudo modprobe -r algif_aead 2>/dev/null"
    echo "     echo 'install algif_aead /bin/false' >> /etc/modprobe.d/disable-algif-aead.conf"
    echo ""
    echo "  4. 刷新页缓存（清除可能已存在的篡改）:"
    echo "     sync && echo 3 > /proc/sys/vm/drop_caches"
    echo ""
    echo "  5. （Red Hat 系建议）禁用非特权用户命名空间:"
    echo "     echo \"user.max_user_namespaces=0\" > /etc/sysctl.d/disable-userns.conf"
    echo "     sysctl --system"
    echo "     此方案可在保留 IPsec 功能的同时缓解 Dirty Frag/Fragnesia"
    echo "     （适用于必须使用 IPsec VPN 的环境）"
    echo ""
    echo "  注意: modprobe 黑名单仅对可加载模块有效，对内核内置模块无效"
    echo ""

    echo -e "${BOLD}长期修复:${NC}"
    echo "  ─────────────────────────────────────────────────────"
    echo "  1. 更新内核至已修复版本（联系发行版厂商获取补丁）"
    echo "  2. 重启系统使新内核生效"
    echo "  3. 移除临时缓解措施: rm /etc/modprobe.d/dirtyfrag.conf"
    echo ""

    echo -e "${BOLD}检测是否已被利用:${NC}"
    echo "  ─────────────────────────────────────────────────────"
    echo "  1. 检查 auditd 日志中的 AF_ALG / ESP 异常调用"
    echo "  2. 检查 /etc/passwd、SUID 二进制文件的完整性"
    echo "  3. 检查是否有异常的用户或进程以 root 身份运行"
    echo "  4. 页缓存攻击无磁盘痕迹，重启后痕迹消失"
    echo "     → 重点关注 auth.log/syslog 中的可疑 sudo/su 操作"
    echo ""

    echo -e "${BOLD}参考链接:${NC}"
    echo "  ─────────────────────────────────────────────────────"
    echo "  Copy Fail:  https://copy.fail/"
    echo "  Dirty Frag: https://access.redhat.com/security/vulnerabilities/RHSB-2026-003"
    echo "  NVD:        https://nvd.nist.gov/vuln/detail/CVE-2026-31431"
    echo "  NVD:        https://nvd.nist.gov/vuln/detail/CVE-2026-43284"
    echo "  NVD:        https://nvd.nist.gov/vuln/detail/CVE-2026-43500"
    echo "  NVD:        https://nvd.nist.gov/vuln/detail/CVE-2026-46300"
    echo ""
}

# ── 缓解措施自动修复 ─────────────────────────────────────────────────────
apply_fix() {
    log_header "应用缓解措施"

    if [[ $EUID -ne 0 ]]; then
        log_bad "修复模式需要 root 权限"
        log_detail "请使用: sudo $SCRIPT_NAME --fix"
        return 1
    fi

    local conf_file="/etc/modprobe.d/dirtyfrag.conf"
    local changed=false

    # 创建/更新 dirtyfrag.conf
    log_detail "创建 $conf_file ..."

    cat > "$conf_file" <<'EOF'
# 2026 Linux 内核页缓存提权漏洞缓解措施
# 生成时间: GENERATED_TIMESTAMP
# 覆盖: Copy Fail / Dirty Frag / Fragnesia
#
# 此配置禁用以下内核模块:
#   - esp4/esp6: ESP 加密模块（Dirty Frag / Fragnesia 利用面）
#   - rxrpc: RxRPC 协议模块（Dirty Frag RxRPC 路径）
#   - algif_aead: AF_ALG AEAD 接口（Copy Fail 利用面）
#
# 注意: 此缓解仅对可加载模块有效，对内核内置模块无效

# Dirty Frag / Fragnesia 缓解
install esp4 /bin/false
install esp6 /bin/false
install esp4_offload /bin/false
install esp6_offload /bin/false

# Dirty Frag (RxRPC) 缓解
install rxrpc /bin/false

# Copy Fail 缓解
install algif_aead /bin/false
EOF

    # 替换时间戳
    sed -i "s/GENERATED_TIMESTAMP/$TIMESTAMP/" "$conf_file"

    log_ok "已创建 $conf_file"

    # 尝试卸载已加载的模块
    log_detail "尝试卸载已加载的模块..."
    local modules_to_remove=("esp4_offload" "esp6_offload" "esp4" "esp6" "rxrpc" "algif_aead")
    for mod in "${modules_to_remove[@]}"; do
        if is_module_loaded "$mod"; then
            if modprobe -r "$mod" 2>/dev/null; then
                log_ok "已卸载模块: $mod"
                changed=true
            else
                log_warn "无法卸载模块 $mod（可能正在使用中）"
            fi
        fi
    done

    # 刷新页缓存（清除可能存在的篡改）
    log_detail "刷新页缓存..."
    sync 2>/dev/null || true
    echo 3 > /proc/sys/vm/drop_caches 2>/dev/null && \
        log_ok "页缓存已刷新" || \
        log_warn "无法刷新页缓存（某些容器环境可能受限）"

    # 禁用非特权用户命名空间（Red Hat 系替代缓解，不影响 IPsec 功能）
    log_detail "禁用非特权用户命名空间..."
    local userns_conf="/etc/sysctl.d/disable-userns.conf"
    if [[ ! -f "$userns_conf" ]]; then
        echo "user.max_user_namespaces=0" > "$userns_conf" 2>/dev/null && \
            log_ok "已创建 $userns_conf" || \
            log_warn "无法创建 $userns_conf"
        sysctl --system 2>/dev/null || true
    else
        log_detail "用户命名空间已禁用（$userns_conf 已存在）"
    fi

    echo ""
    if [[ "$changed" == true ]]; then
        log_ok "缓解措施已应用（部分模块已卸载）"
    else
        log_ok "缓解措施配置已写入（无需卸载模块）"
    fi
    log_warn "注意: 此为临时缓解，建议尽快更新内核补丁"
    log_detail "长期方案: 更新内核至已修复版本，然后删除 $conf_file"

    return 0
}

# ── 输出总结 ─────────────────────────────────────────────────────────────
show_summary() {
    echo ""
    echo -e "${BOLD}════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}  检测总结${NC}"
    echo -e "${BOLD}════════════════════════════════════════════════════════════${NC}"
    echo ""

    # 表格头
    printf "  %-4s %-20s %-18s %-14s %-8s %s\n" "序号" "漏洞名称" "CVE" "CNVD" "评分" "状态"
    printf "  %-4s %-20s %-18s %-14s %-8s %s\n" "────" "────────────────────" "──────────────────" "──────────────" "──────" "────────"

    local idx=1
    for vuln in "copy_fail:CVE-2026-31431:CNVD-2026-19044" \
                 "dirty_frag_esp:CVE-2026-43284:CNVD-2026-21358" \
                 "dirty_frag_rxrpc:CVE-2026-43500:CNVD-2026-21360" \
                 "fragnesia:CVE-2026-46300:CNVD-2026-21361"; do
        local key="${vuln%%:*}"
        local rest="${vuln#*:}"
        local cve="${rest%%:*}"
        local cnvd="${rest##*:}"
        local name

        case "$key" in
            copy_fail)        name="Copy Fail" ;;
            dirty_frag_esp)   name="Dirty Frag (ESP)" ;;
            dirty_frag_rxrpc) name="Dirty Frag (RxRPC)" ;;
            fragnesia)        name="Fragnesia" ;;
        esac

        local st="${VULN_STATUS[$key]:-unknown}"
        local score="${VULN_SCORE[$key]:-0}"
        local st_icon

        case "$st" in
            exploitable_possible) st_icon="${RED}★ 可利用${NC}" ;;
            attack_surface)       st_icon="${YELLOW}⚠ 攻击面存在${NC}" ;;
            no_surface_detected)  st_icon="${GREEN}✓ 安全${NC}" ;;
            mitigated)            st_icon="${GREEN}✓ 已缓解${NC}" ;;
            unknown)              st_icon="${YELLOW}? 未知${NC}" ;;
            *)                    st_icon="$st" ;;
        esac

        printf "  %-4s %-20s %-18s %-14s %-8s " "$idx" "$name" "$cve" "$cnvd" "$score"
        echo -e "$st_icon"
        idx=$((idx + 1))
    done

    echo ""
    if [[ $vulnerable_count -gt 0 ]]; then
        echo -e "  ${RED}${BOLD}⚠ 发现可利用漏洞！建议立即采取缓解措施。${NC}"
    else
        echo -e "  ${GREEN}${BOLD}✓ 未发现可直接利用的条件。${NC}"
    fi

    echo ""
}

# ── 主流程 ───────────────────────────────────────────────────────────────
main() {
    # 解析参数
    local output_file=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)        show_help ;;
            -q|--quick)       QUICK_MODE=true; ACTIVE_TEST_MODE=false; shift ;;
            -a|--active-test) ACTIVE_TEST_MODE=true; QUICK_MODE=false; shift ;;
            -j|--json)        OUTPUT_MODE="json"; shift ;;
            -b|--batch)       BATCH_MODE=true; OUTPUT_MODE="text"; shift ;;
            -f|--fix)         FIX_MODE=true; shift ;;
            -o|--output)      output_file="$2"; shift 2 ;;
            -v|--verbose)     set -x; shift ;;
            *)                echo "未知选项: $1 (使用 --help 查看帮助)"; exit 2 ;;
        esac
    done

    # 批量模式：禁用颜色
    if [[ "$BATCH_MODE" == true ]]; then
        RED='' GREEN='' YELLOW='' BLUE='' BOLD='' NC=''
    fi

    # 输出重定向
    if [[ -n "$output_file" ]]; then
        exec > >(tee "$output_file") 2>&1
    fi

    # Banner
    if [[ "$OUTPUT_MODE" == "text" ]]; then
        echo ""
        echo -e "${BOLD}╔══════════════════════════════════════════════════════════════╗${NC}"
        echo -e "${BOLD}║  2026 Linux 内核页缓存提权漏洞检测脚本 v2.0                   ║${NC}"
        echo -e "${BOLD}║  Copy Fail · Dirty Frag · Fragnesia                         ║${NC}"
        echo -e "${BOLD}╚══════════════════════════════════════════════════════════════╝${NC}"
        [[ "$QUICK_MODE" == true ]] && echo -e "${YELLOW}  [快速模式] 跳过 AF_ALG 运行时绑定测试（使用 --active-test 启用）${NC}"
        [[ "$ACTIVE_TEST_MODE" == true ]] && echo -e "${RED}  [运行时测试模式] 将执行 AF_ALG 绑定测试（危险操作）${NC}"
        echo ""
    fi

    # 检查运行时测试权限
    if [[ "$ACTIVE_TEST_MODE" == true ]] && [[ $EUID -ne 0 ]]; then
        log_warn "运行时测试需要 root 权限，可能无法获得准确结果"
        log_detail "建议: sudo $SCRIPT_NAME --active-test"
    fi

    # 执行检测
    collect_system_info
    check_copy_fail
    check_dirty_frag_esp
    check_dirty_frag_rxrpc
    check_fragnesia

    # 添加总结字段到 JSON
    local risk_label
    if [[ $vulnerable_count -gt 0 ]]; then risk_label="HIGH"; else risk_label="LOW"; fi
    json_append "overall_risk" "$risk_label"
    json_append "vulnerable_count" "$vulnerable_count"

    # 输出结果
    if [[ "$OUTPUT_MODE" == "json" ]]; then
        json_finalize
        echo ""  # JSON 后的换行
    else
        show_summary
        show_recommendations
    fi

    # 修复模式
    if [[ "$FIX_MODE" == true ]]; then
        apply_fix
    fi

    # 返回码
    if [[ $vulnerable_count -gt 0 ]]; then
        exit 1
    fi
    exit 0
}

# ── 错误处理 ─────────────────────────────────────────────────────────────
error_handler() {
    local line="$1" cmd="$2" rc="$3"
    echo -e "${RED}[ERROR]${NC} 脚本在第 $line 行出错 (命令: $cmd, 退出码: $rc)" >&2
    exit 2
}
trap 'error_handler ${LINENO} "${BASH_COMMAND}" $?' ERR

# ── 启动 ─────────────────────────────────────────────────────────────────
main "$@"
