# linux_lpe_detect — 2026 Linux 内核页缓存提权漏洞检测脚本

## 概述

针对 2026 年爆发的 Linux 内核页缓存提权漏洞家族（Copy Fail / Dirty Frag / Fragnesia）的一键检测工具。

**设计理念：** 不依赖单一版本号判断，而是通过 **内核配置 → 模块状态 → 运行时攻击面 → 缓解措施** 多层交叉验证，降低误报漏报。

## 覆盖漏洞

| 漏洞代号 | CVE 编号 | CNVD 编号 | 核心特点 |
|----------|----------|-----------|----------|
| **Copy Fail** | CVE-2026-31431 | CNVD-2026-19044 | AF_ALG authencesn 页缓存写入，700 字节脚本即可提权，潜伏 9 年 |
| **Dirty Frag (ESP)** | CVE-2026-43284 | CNVD-2026-21358 | xfrm ESP 原地解密，链式利用，无需竞争条件 |
| **Dirty Frag (RxRPC)** | CVE-2026-43500 | CNVD-2026-21360 | RxRPC 共享分片，6.5+ 内核受影响 |
| **Fragnesia** | CVE-2026-46300 | CNVD-2026-21361 | Dirty Frag 修复补丁衍生，ESP-in-TCP 路径 |

## 快速开始

```bash
# 下载并赋予执行权限
chmod +x linux_lpe_detect_v2.sh

# 普通用户快速检测（默认模式，无运行时测试）
./linux_lpe_detect_v2.sh

# root 下完整检测
sudo ./linux_lpe_detect_v2.sh

# 启用运行时 AF_ALG 绑定测试（危险，可能触发内核 bug）
sudo ./linux_lpe_detect_v2.sh --active-test

# JSON 输出
./linux_lpe_detect_v2.sh --json | jq .

# 自动应用缓解措施
sudo ./linux_lpe_detect_v2.sh --fix
```

## 命令行参数

| 参数 | 短参数 | 说明 |
|------|--------|------|
| `--help` | `-h` | 显示帮助信息 |
| `--quick` | `-q` | 快速检测模式（默认，跳过运行时测试） |
| `--active-test` | `-a` | 启用运行时 AF_ALG 绑定测试（需要 root，危险） |
| `--json` | `-j` | JSON 格式输出 |
| `--batch` | `-b` | 批量模式（无颜色，适合自动化扫描） |
| `--fix` | `-f` | 自动生成缓解措施配置文件（需要 root） |
| `--output FILE` | `-o` | 输出到文件 |
| `--verbose` | `-v` | 详细输出（set -x） |

## 检测方法

### 多层交叉验证

脚本不依赖单一检测手段，而是组合以下维度：

| 检测维度 | 说明 |
|----------|------|
| **内核配置** | 检查 `/proc/config.gz`、`/boot/config-*` 等，同时检查 `=y` 和 `=m` |
| **模块状态** | 区分 `loaded`（已加载）/ `builtin`（内核内置）/ `available`（可加载）/ `missing` |
| **运行时测试** | AF_ALG AEAD 绑定测试（仅 `--active-test` 模式） |
| **IPsec 状态** | 检查活跃 SA 数量，确认 IPsec 是否实际使用 |
| **套接字检测** | 检查 RxRPC 活跃套接字 |
| **sysctl 检查** | 检查 `espintcp_enabled` 等内核参数 |
| **缓解措施** | 检查 modprobe 黑名单、initcall 黑名单 |

### 状态语义

| 状态 | 含义 | 颜色 |
|------|------|------|
| `exploitable_possible` | 攻击面存在 + 运行时确认可利用 | 🔴 红色 |
| `attack_surface` | 配置/模块存在但未确认可利用 | 🟡 黄色 |
| `no_surface_detected` | 未检测到攻击面 | 🟢 绿色 |
| `mitigated` | 已通过缓解措施降低风险 | 🟢 绿色 |
| `unknown` | 状态不确定 | 🟡 黄色 |

### 可利用性评分

每个漏洞检测完成后会输出 0-10 分的可利用性评分：

| 条件 | 分数 |
|------|------|
| 模块已加载 (`*_loaded`) | +3 |
| 模块内置于内核 (`*_builtin`) | +2 |
| 运行时测试确认可达 (`runtime_exploitable`) | +5 |
| 存在活跃连接/SA (`active_*`) | +2 |
| modprobe 黑名单已配置 (`modprobe_*`) | -2 |
| initcall 黑名单已配置 (`initcall_*`) | -3 |
| 模块未加载 (`*_not_loaded`) | -1 |
| 运行时测试被阻止 (`runtime_blocked`) | -1 |

## 输出示例

### 文本模式

```
━━━ 检测 [1/4] Copy Fail — CVE-2026-31431 (CNVD-2026-19044) ━━━
    CONFIG_CRYPTO_USER_API_AEAD = y (AF_ALG 可用)
    algif_aead 模块: 内核内置
    快速模式: 跳过运行时绑定测试（使用 --active-test 启用）
    可利用性评分: 2
结论: 存在攻击面，建议深入排查
```

### JSON 模式

```json
{
  "timestamp": "2026-05-26 16:00:00",
  "hostname": "web-server-01",
  "kernel": "5.15.0-91-generic",
  "copy_fail": {
    "cve": "CVE-2026-31431",
    "cnvd": "CNVD-2026-19044",
    "status": "attack_surface",
    "score": 2,
    "reasons": ["CONFIG_CRYPTO_USER_API_AEAD=y", "algif_aead_builtin"]
  },
  "overall_risk": "LOW",
  "vulnerable_count": 0
}
```

## 缓解措施

### 短期缓解（无需重启）

```bash
# 1. 创建 modprobe 黑名单
cat > /etc/modprobe.d/dirtyfrag.conf <<'EOF'
install esp4 /bin/false
install esp6 /bin/false
install esp4_offload /bin/false
install esp6_offload /bin/false
install rxrpc /bin/false
install algif_aead /bin/false
EOF

# 2. 卸载已加载的模块
sudo modprobe -r esp4_offload esp6_offload esp4 esp6 rxrpc algif_aead 2>/dev/null

# 3. 刷新页缓存（清除可能已存在的篡改）
sync && echo 3 > /proc/sys/vm/drop_caches

# 4. （Red Hat 系）禁用非特权用户命名空间
echo "user.max_user_namespaces=0" > /etc/sysctl.d/disable-userns.conf
sysctl --system
```

### 长期修复

1. 更新内核至已修复版本（联系发行版厂商获取补丁）
2. 重启系统使新内核生效
3. 移除临时缓解措施：`rm /etc/modprobe.d/dirtyfrag.conf`

### ⚠️ 注意事项

- **modprobe 黑名单仅对可加载模块有效**，对内核内置模块（`CONFIG=y`）无效
- 禁用非特权用户命名空间会影响容器运行环境
- 缓解措施不等于修复，建议尽快更新内核

## 版本判断说明

脚本对内核版本做 **近似判断**（APPROXIMATE），明确标注"仅供参考"：

| 漏洞 | 受影响范围 | 修复参考版本 |
|------|-----------|-------------|
| Copy Fail | 4.9+ | 主线 7.0-rc1 / 稳定 6.18.22+ / 6.19.12+ |
| Dirty Frag (ESP) | 3.0+ | 2026年5月上旬主线补丁 |
| Dirty Frag (RxRPC) | 6.5+ | 2026年5月上旬主线补丁 |
| Fragnesia | 3.0+ (espintcp) | 同 Dirty Frag |

**务必以发行版安全公告为准，切勿仅依赖版本号判断。**

## 检测是否已被利用

页缓存攻击 **无磁盘痕迹**，重启后痕迹消失。建议检查：

1. `auditd` 日志中的 AF_ALG / ESP 异常调用
2. `/etc/passwd`、SUID 二进制文件的完整性
3. 异常的 root 用户或进程
4. `auth.log` / `syslog` 中的可疑 `sudo` / `su` 操作

## 参考链接

| 资源 | 链接 |
|------|------|
| Copy Fail 官网 | https://copy.fail/ |
| Red Hat 安全公告 | https://access.redhat.com/security/vulnerabilities/RHSB-2026-003 |
| CVE-2026-31431 | https://nvd.nist.gov/vuln/detail/CVE-2026-31431 |
| CVE-2026-43284 | https://nvd.nist.gov/vuln/detail/CVE-2026-43284 |
| CVE-2026-43500 | https://nvd.nist.gov/vuln/detail/CVE-2026-43500 |
| CVE-2026-46300 | https://nvd.nist.gov/vuln/detail/CVE-2026-46300 |

## 运行要求

| 项目 | 说明 |
|------|------|
| **操作系统** | Linux（任何发行版） |
| **Bash** | 3.2+（使用 `local -n` 需 4.3+） |
| **权限** | 普通用户可运行快速模式；root 需用于运行时测试和修复模式 |
| **依赖** | 基础工具（grep、cut、sed）；Python3 + ctypes（仅运行时测试）；jq（可选，JSON 输出） |

## 作者

zwh_light
