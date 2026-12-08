# vps-harden

一个面向 **Debian / Ubuntu VPS** 的一键安全加固脚本：SSH 加固、防火墙、fail2ban、内核参数、审计、自动更新，带有**防锁死保险**（自动回滚、预览模式、只读自检）；v1.6 起还提供**安全事件研判**、**配置漂移检测**、**登录成功告警**和 **JSON 输出**。

> **English summary:** A single-file Bash script that hardens a fresh Debian/Ubuntu VPS (SSH, ufw, fail2ban, sysctl, auditd, unattended upgrades) with anti-lockout safeguards: `--dry-run` preview, an auto-rollback timer, and a read-only `--check`. Since v1.6 it also includes a read-only incident triage (`--triage`), configuration drift detection (`--snapshot` + `--check`), SSH login webhook alerts (`--alert-webhook`), and machine-readable JSON output (`--json`). Documentation below is in Chinese.

---

## 目录

- [特点](#特点)
- [重要声明](#重要声明)
- [环境要求](#环境要求)
- [快速开始（照着做就行）](#快速开始照着做就行)
- [运行模式](#运行模式)
- [参数说明](#参数说明)
- [使用示例](#使用示例)
- [交互式向导](#交互式向导)
- [安全事件研判（--triage）](#安全事件研判--triage)
- [配置漂移检测](#配置漂移检测)
- [登录成功告警](#登录成功告警)
- [配置文件](#配置文件)
- [JSON 输出](#json-输出)
- [脚本会改动什么](#脚本会改动什么)
- [防锁死设计与回滚](#防锁死设计与回滚)
- [常见问题](#常见问题)
- [关于 Lynis 评分](#关于-lynis-评分)
- [已知限制](#已知限制)
- [重点更新内容](#重点更新内容)
- [贡献与反馈](#贡献与反馈)
- [许可证](#许可证)

---

## 特点

- **防锁死**：先写防火墙放行规则再启用并逐条核对；SSH 配置先用 `sshd -t` 校验再重载；**没有检测到有效公钥时，绝不会关闭密码登录**；**禁止 root 登录前，要求目标用户确实已有或将有可用公钥，否则直接拒绝执行**。
- **自动回滚**：加固后如果 N 分钟内没有执行 `--confirm`，SSH 与防火墙会自动恢复到加固前的状态。
- **预览与自检**：`--dry-run` 只看不改；`--check` 只读核对当前状态，能发现"服务在监听但防火墙没放行""密码登录已关闭却没有可用密钥"这类问题；v1.6 起还会和基线比对**配置漂移**。
- **不误伤已有服务**：默认自动放行"当前正在对外监听"的端口（例如代理、网站服务），系统自带的 LLMNR、mDNS、随机临时端口会被排除；疑似管理面板的高位 TCP 端口会单独询问，默认不对公网开放。**`--allow-from` 指定的端口不再被自动放行覆盖**（以前会导致"以为收紧了其实全网开放"）。
- **可重复运行（幂等）**：所有被改动的文件先备份到 `/root/harden-backup-时间戳/`。
- **真实评分**：加固前后各跑一次 [Lynis](https://cisofy.com/lynis/)，输出真实的 Hardening index，并列出剩余建议。
- **v1.6 新增**：交互式加固向导、只读事件研判、配置漂移检测、登录成功告警、单一配置文件、JSON 输出。

## 重要声明

1. **使用风险自负。** 脚本会修改 SSH、防火墙和内核参数，使用不当可能导致无法登录或服务中断。
2. **先在测试机上试，或先做快照。** 并确认服务商提供 VNC / 网页控制台（SSH 不通时的最后退路）。
3. 首次运行请务必先执行 `--dry-run`，并保持当前 SSH 会话不要关闭。
4. **测试情况**：`v1.6` 在 **Debian 13 (trixie) / 内核 6.12 / OpenSSH 10.0p2 / KVM** 上完整实机运行过多次，覆盖「换端口 + `strict` 配置档 + 禁止 root 登录 + 双端口保留」的组合，并验证了 `--check`（30 PASS / 0 FAIL）、回滚定时器真实触发、`--triage`、漂移基线、`strict` 档下客户端可正常握手。Lynis：干净机 **64 → 83**，二次加固 **77 → 84**。
   **其他系统版本（Debian 11/12、Ubuntu 20.04/22.04/24.04）与 OpenSSH 8.x/9.x 按逻辑设计应当可用，但未逐一实机验证**（Ubuntu 22.10+ 的 `ssh.socket` 激活形态尤其未验证）。欢迎通过 Issue 反馈。
5. 脚本**不能替代**云厂商安全组、应用自身的安全配置和定期更新。

## 环境要求

| 项目 | 要求 |
|---|---|
| 系统 | Debian 11 / 12 / 13、Ubuntu 20.04 / 22.04 / 24.04（其他系统会直接提示并退出） |
| 权限 | root（或 sudo） |
| Shell | Bash **4.4+**（脚本用了 `mapfile`、关联数组、`<<<`） |
| 初始化系统 | systemd |
| 网络 | 能访问系统软件源（apt） |
| 虚拟化 | KVM、Xen、VMware 等完整虚拟化最稳；OpenVZ / LXC 容器部分项无法生效 |

## 快速开始（照着做就行）

### 0. 准备

- 服务商后台能打开 **VNC / 网页控制台**。
- 记下你的服务正在使用的端口（例如 TCP 443、8443，UDP 443）。
- 查一下自己电脑的公网 IP（用于 fail2ban 白名单，可选但推荐）。

### 1. 在**自己的电脑**上生成 SSH 密钥

> 密钥必须在自己电脑上生成，**私钥不能放到服务器上**。

```bash
ssh-keygen -t ed25519
```

得到两个文件：`id_ed25519`（**私钥，严格保密**）和 `id_ed25519.pub`（公钥，要上传到服务器）。

确认公钥内容合法（能打印指纹就说明格式对）：

```bash
ssh-keygen -lf ~/.ssh/id_ed25519.pub
# 256 SHA256:xxxx comment (ED25519)   ← 合法
# xxx is not a public key file        ← 内容不对，别继续
```

### 2. 把脚本和公钥传到服务器

```bash
# 在服务器上下载脚本（把 <your-username>/<repo> 换成实际仓库地址）
wget https://raw.githubusercontent.com/<your-username>/<repo>/main/vps-harden.sh
# 建议先阅读脚本内容再运行
less vps-harden.sh
# 有发布校验文件时顺手核对
sha256sum -c SHA256SUMS
```

把公钥文件 `id_ed25519.pub` 上传到服务器（面板文件管理、`scp` 均可），例如放到 `/root/id_ed25519.pub`：

```bash
scp ~/.ssh/id_ed25519.pub root@服务器IP:/root/
```

### 3. 预览（不修改任何东西）

```bash
sudo bash vps-harden.sh --dry-run \
  --user admin --pubkey-file /root/id_ed25519.pub \
  --allow-tcp 443,8443 --allow-udp 443 \
  --ignore-ip 你的公网IP
```

重点看输出：

- `可用公钥 : 有`（如果是"无"，先不要继续）
- `关闭密码登录 : 是`
- `[防火墙]` 下的端口是否包含你的服务端口

### 4. 正式运行

把上一步命令里的 `--dry-run` 去掉：

```bash
sudo bash vps-harden.sh \
  --user admin --pubkey-file /root/id_ed25519.pub \
  --allow-tcp 443,8443 --allow-udp 443 \
  --ignore-ip 你的公网IP
```

运行结束后，脚本会提示**自动回滚倒计时已开始**（默认 10 分钟，可用 `--rollback-minutes` 调整——建议第一次设成 15）。

### 5. 另开一个终端测试（关键）

**不要关闭原来的窗口。** 在自己电脑上新开终端，**用新建的用户**登录（不是原来的账户！）：

```bash
ssh -p 22 admin@服务器IP
sudo whoami        # 应输出 root
```

如果改过端口，就用新端口：

```bash
ssh -p 2323 admin@服务器IP
```

同时测试你的服务（例如代理客户端能否连接）。

### 6. 自检并确认

```bash
sudo bash vps-harden.sh --check     # 没有 FAIL 即可，WARN 请看原因
sudo bash vps-harden.sh --confirm   # 取消自动回滚，加固永久生效
```

> **如果忘记执行 `--confirm`**，倒计时结束后 SSH 配置会被恢复、防火墙会被关闭。这是设计如此，不是故障。
> **确认之前不要重启机器**：回滚定时器是 systemd 临时单元，重启就丢了。

### 7. 重启（可选）

系统更新后可能需要重启。重启前请确认你的服务已设置开机自启。

## 运行模式

| 命令 | 作用 |
|---|---|
| （默认） | 正式加固 |
| `--dry-run` | 只预览，不修改系统 |
| `--check` | 只读自检 + 配置漂移检测；有 FAIL 时退出码为 1 |
| `--confirm` | 确认新配置可用，取消自动回滚 |
| `--rollback-now` | 立即回滚（SSH / 防火墙 / pam / fail2ban / 审计规则 / 基线） |
| `--triage [小时数]` | **只读**研判 SSH 安全事件（默认 24 小时），不改任何配置 |
| `--snapshot` | 重建配置漂移基线（需确认） |
| `--alert-test` | 用已配置（或本次指定）的 webhook 发一条测试消息 |
| `--report` / `--report-file FILE` | 只读自检并生成单文件 HTML 审计报告 |
| `--tui` | 交互式菜单 / 加固向导（无参数且有终端时也会自动进入） |

## 参数说明

### 账户与 SSH

| 参数 | 说明 |
|---|---|
| `--user NAME` | 创建（或复用）带 sudo 权限的账户，并把公钥写给它（仅密钥登录） |
| `--pubkey 'KEY'` | 把公钥内容写入该用户（未指定 `--user` 则写入 root） |
| `--pubkey-file FILE` | 同上，从文件读取公钥 |
| `--copy-root-keys` | 把 root 现有公钥复制给 `--user` 指定的账户 |
| `--sudo-password` | 该用户执行 sudo 需要密码。**本次新建的账户默认免密 sudo；既有账户无论是否加此参数都不会被脚本改成免密** |
| `--ssh-port N` | 更换 SSH 端口（**旧端口会保留**，确认新端口可用后再手动移除） |
| `--no-root-login` | 禁止 root 登录。**要求目标账户已有或将有有效公钥，否则直接报错退出**（防止 root 与新用户都进不去） |
| `--ssh-profile P` | `compat`（默认，兼容常见客户端）或 `strict`（更严格的 Kex/Ciphers/MACs + `MaxSessions 2`） |
| `--allow-ssh-forwarding` | 允许 SSH 端口转发（默认禁用） |

### 防火墙与 fail2ban

| 参数 | 说明 |
|---|---|
| `--allow-tcp 443,8443` | 额外放行的 TCP 端口（逗号分隔） |
| `--allow-udp 443` | 额外放行的 UDP 端口（逗号分隔） |
| `--allow-from IP,端口/协议` | **仅对该来源**放行，可重复，例如 `--allow-from 1.2.3.4,8080/tcp`。**同一端口出现在这里时，不会再额外加一条对全网开放的规则** |
| `--no-auto-allow` | 不自动放行"当前正在监听"的端口 |
| `--ufw-limit` | 对 SSH 启用 ufw 连接限速（默认关闭，依赖 fail2ban） |
| `--ignore-ip IP[,IP]` | fail2ban 白名单（面板或网页终端运行时无法自动识别你的 IP，请手动指定） |

### 其他

| 参数 | 说明 |
|---|---|
| `--skip-ssh` / `--skip-firewall` / `--skip-sysctl` / `--skip-fail2ban` / `--skip-audit` / `--skip-lynis` | 跳过对应模块 |
| `--rollback-minutes N` | 自动回滚等待分钟数（默认 10；0 表示不设置） |
| `--no-rollback-timer` | 关闭自动回滚（**最危险的开关之一**，不推荐） |
| `--enable-bbr` | 启用 BBR + fq（性能优化，非安全项） |
| `--with-aide` | 安装并初始化 AIDE 文件完整性数据库（**耗时较长，默认关闭**，见[已知限制](#已知限制)） |
| `--alert-webhook URL` / `--alert-type T` | 登录告警；`T` = `dingtalk` \| `wecom` \| `feishu` \| `generic` |
| `--json` | 仅配 `--check` / `--triage`：向 stdout 输出纯 JSON |
| `--config FILE` | 指定配置文件（默认读 `/etc/vps-harden.conf`，存在才读；命令行参数优先） |
| `-y`, `--yes` | 非交互模式，所有确认默认同意（新手不建议；**高位 TCP 端口在 `-y` 下不会自动放行**） |
| `-h`, `--help` | 显示帮助（末尾附审计键名 `ausearch` 速查表） |

## 使用示例

```bash
# 最常用：新建用户 + 公钥 + 放行服务端口
sudo bash vps-harden.sh --user admin --pubkey-file /root/id_ed25519.pub \
  --allow-tcp 443 --allow-udp 443 --ignore-ip 1.2.3.4

# 服务商已把公钥注入 root：直接复制给新用户，并禁止 root 登录
sudo bash vps-harden.sh --user admin --copy-root-keys --no-root-login \
  --allow-tcp 443

# 管理面板端口只允许自己的 IP 访问
sudo bash vps-harden.sh --user admin --copy-root-keys \
  --allow-tcp 443 --allow-from 1.2.3.4,8080/tcp

# 只做 SSH 加固，不动防火墙和内核参数
sudo bash vps-harden.sh --user admin --pubkey-file /root/id_ed25519.pub \
  --skip-firewall --skip-sysctl

# 更换 SSH 端口 + strict 配置档（旧端口会保留，两个端口同时监听）
sudo bash vps-harden.sh --user admin --pubkey-file /root/id_ed25519.pub \
  --ssh-port 2323 --ssh-profile strict --no-root-login \
  --allow-tcp 80,443 --ignore-ip 1.2.3.4 --rollback-minutes 15

# 无人值守（CI / 面板里跑）：必须 -y，且必须把端口写全
sudo bash vps-harden.sh -y --user admin --pubkey-file /root/id_ed25519.pub \
  --allow-tcp 80,443,8443 --allow-udp 443 --ignore-ip 1.2.3.4

# 加固后日常巡检
sudo bash vps-harden.sh --check
sudo bash vps-harden.sh --triage 24
```

## 交互式向导

```bash
sudo bash vps-harden.sh --tui
```

六屏向导：**① 模块复选**（ssh / firewall / fail2ban / sysctl / audit / bbr / aide）→ **② 账户与公钥**（可直接粘贴公钥，或用服务器上的公钥文件路径，实时校验）→ **③ SSH 端口与配置档 + 是否禁止 root 登录** → **④ 放行端口复选**（把当前监听端口列出来让你勾，高位端口默认不勾）→ **⑤ 回滚分钟数与 fail2ban 白名单** → **⑥ 汇总确认**。

- 向导只负责给变量赋值，执行逻辑与命令行完全一致
- **任何一屏按 Esc / 取消都会干净退出，不修改系统**
- 没装 `whiptail` 会自动降级成纯文本菜单，**不会自动安装软件**

## 安全事件研判（--triage）

**只读**：不改配置、不装软件、不创建备份目录或日志。

```bash
sudo bash vps-harden.sh --triage        # 最近 24 小时
sudo bash vps-harden.sh --triage 6      # 最近 6 小时
sudo bash vps-harden.sh --triage --json # 给 SIEM / 脚本消费
```

输出 7 块（每块最多 10 行），最后一行给结论 `正常 / 需关注 / 高危` 并说明依据：

1. 登录失败次数最多的来源 IP（IP / 次数 / 尝试的用户名数 / 首末时间）
2. 登录成功记录（时间 / 用户 / IP / 认证方式）
3. **高危关联：先多次失败、后又成功登录** —— 为避免把"管理员打错口令"误报成入侵，需要满足「尝试过多个用户名（撞库）」**或**「失败 ≥ 20 次（爆破）」才算高危
4. sudo 使用记录（用户 / 命令）
5. fail2ban 当前封禁与近期封禁
6. 时间窗内新增 / 变更的账户与组（journald + auditd `identity` 键，可用时才查）
7. auditd 键名统计（`identity scope sshd cron logins priv_exec modules pam preload ssh_keys`）

数据源优先 `journalctl`（同时匹配 `sshd` / `sshd-session` / `sshd-auth`，兼容 OpenSSH 9.8 起的进程拆分），`/var/log/auth.log` 作后备。日志保留期覆盖不到窗口时会明确告警，**不会把"没日志"当成"没事"**。

## 配置漂移检测

```bash
sudo bash vps-harden.sh --snapshot   # 手动重建基线（把当前状态视为正常）
sudo bash vps-harden.sh --check      # 与基线对比（加固流程结束时会自动生成基线）
```

基线在 `/var/lib/vps-harden/baseline/`（目录 700、文件 600），共 7 类：监听端口、UID=0 的账户、可登录 shell 的用户、`/etc/sudoers` 与 `sudoers.d` 哈希、所有 `authorized_keys` 的**公钥指纹**（不存正文）、root 与系统 crontab、SUID/SGID 文件列表。

- **新增项判 FAIL、消失项判 WARN**，逐条列出差异
- SUID 新增若来自软件包（`apt upgrade` 装进来的）降级为 WARN 并标注包名
- 无基线时只 WARN 并给出创建方法，不中断检查
- SUID 扫描默认 180 秒超时（`VPS_HARDEN_SUID_TIMEOUT` 可调），**只扫根文件系统**并排除 `/proc /sys /dev /run /var/lib/docker`

## 登录成功告警

```bash
sudo bash vps-harden.sh --user admin --pubkey-file /root/id_ed25519.pub \
  --alert-webhook 'https://oapi.dingtalk.com/robot/send?access_token=xxx' \
  --alert-type dingtalk

sudo bash vps-harden.sh --alert-test      # 发一条测试消息
```

- 机制：`/etc/pam.d/sshd` 追加 `session optional pam_exec.so quiet /usr/local/sbin/vps-harden-notify`，脚本内按 `PAM_TYPE` 只处理 `open_session`
- **不阻塞登录**：`optional` + 发送丢进 `setsid` 独立会话后立即返回 + `curl --connect-timeout 3 --max-time 5`
- 内容：主机名、用户、来源 IP、时间、认证方式（从最近 120 秒的 sshd 日志尽力推断）
- webhook 存在 `/etc/vps-harden/alert.conf`（600 root:root），**日志与终端都不回显**
- 报文格式：`dingtalk` / `wecom` = `{"msgtype":"text","text":{"content":"…"}}`；`feishu` = `{"msg_type":"text","content":{"text":"…"}}`；`generic` = 含 `host/user/ip/time/auth/text` 的 JSON（HTTP 2xx 即成功）
- 发送失败记录在 `/var/lib/vps-harden/alert.log`，**不影响登录**

## 配置文件

不想每次写一长串参数，可以放进配置文件（默认 `/etc/vps-harden.conf`，存在才读）：

```bash
sudo tee /etc/vps-harden.conf >/dev/null <<'EOF'
SSH_PORT=22
USER=admin
PUBKEY_FILE=/root/id_ed25519.pub
SUDO_PASSWORD=yes
ALLOW_TCP=80,443
IGNORE_IP=1.2.3.4
SKIP_LYNIS=no
EOF
sudo chmod 600 /etc/vps-harden.conf

sudo bash vps-harden.sh                          # 自动读取
sudo bash vps-harden.sh --config /root/other.conf -y
```

- `KEY=VALUE`，`#` 注释，支持引号与行内注释、CRLF
- 布尔值接受 `1/0/yes/no/true/false/on/off`；`ALLOW_FROM` 可写多行
- **命令行参数优先于配置文件**
- 只接受白名单键（清单见 `--help`），未知键按行号报错
- 组/其他人**可写**的配置文件直接拒绝加载；属主既非 root 也非当前用户时拒绝加载

## JSON 输出

```bash
sudo bash vps-harden.sh --check --json   > check.json
sudo bash vps-harden.sh --triage --json  > triage.json
```

- **stdout 只有 JSON**，人类可读文本会被丢弃（诊断信息走 stderr），不会混流
- `schema: "vps-harden/1"`，字段统一 snake_case
- `check`：`host` / `summary{pass,warn,fail,verdict,items_truncated}` / `checks[{status,message}]` / `drift[{category,change,item}]`
- `triage`：`window_hours` / `window_truncated` / `verdict{level:normal|attention|high,reason}` / `failed_logins` / `probe_sources` / `accepted_logins` / `high_risk` / `sudo_commands` / `fail2ban` / `account_changes` / `audit_keys` / `totals`
- 数组按 `VPS_HARDEN_JSON_MAX`（默认 1000）截断
- `--json` 只能配 `--check` / `--triage`，配别的会直接报错

## 脚本会改动什么

**SSH**：新增 `/etc/ssh/sshd_config.d/00-hardening.conf`（老系统必要时在 `sshd_config` 顶部补 `Include`）；写入登录横幅 `/etc/issue`、`/etc/issue.net`。有有效公钥时关闭密码登录，限制认证次数，禁用 X11 / 代理转发 / 端口转发（可选放开）。**重复运行不会丢失已换过的端口**。

**防火墙**：启用 `ufw`，默认拒绝入站、允许出站，放行 SSH 与你指定 / 检测到的服务端口（启用前逐条核对规则）。

**fail2ban**：`/etc/fail2ban/jail.d/99-hardening.local`，SSH 暴力破解递增封禁（`backend = systemd`，不依赖 auth.log），支持白名单。

**内核与系统**：`/etc/sysctl.d/99-hardening.conf`、`/etc/modprobe.d/99-hardening.conf`（禁用冷门内核模块）、关闭 core dump、`/etc/login.defs` 与口令复杂度策略、关键文件权限、日志持久化、关闭 LLMNR/mDNS、`/etc/hosts` 补主机名。

**审计与更新**：**20 条审计规则 / 10 个键名**（身份文件、sudo 授权、sshd 配置、cron、登录记录，以及 v1.6 新增的**提权后执行的命令、内核模块装卸、`~/.ssh` 写入、`/etc/pam.d`、`/etc/ld.so.preload`**，只监控不阻断）、`rkhunter`、自动安全更新（不自动重启）。

**会安装的软件包**：`ufw fail2ban python3-systemd unattended-upgrades apt-listchanges needrestart libpam-pwquality libpam-tmpdir debsums apt-show-versions auditd rsyslog logrotate chrony rkhunter acct sysstat lynis`（`--with-aide` 时额外安装 `aide`）。

**会停用的服务（若存在）**：`avahi-daemon cups cups-browsed rpcbind bluetooth ModemManager`。

**备份与日志**：

- 改动前的文件备份：`/root/harden-backup-时间戳/`
- 运行日志：`/var/log/vps-harden-时间戳.log`
- 回滚脚本：`/root/harden-rollback-时间戳.sh`
- 漂移基线：`/var/lib/vps-harden/baseline/`（700/600）
- 告警配置与日志：`/etc/vps-harden/alert.conf`、`/var/lib/vps-harden/alert.log`

## 防锁死设计与回滚

1. 没有有效公钥 → **不关闭密码登录**。
2. 想禁止 root 登录 → 必须先证明"有另一条可用通道"（`--pubkey` / 已有公钥 / `--copy-root-keys`），否则直接拒绝执行。
3. `sshd -t` 校验失败 → 自动撤销本次 SSH 改动。
4. 防火墙规则逐条写入并核对，有一条失败就**不启用**防火墙。
5. 自动回滚定时器：改动 SSH / 防火墙（或配置登录告警）之前就已设置，加固结束后重置为 `--rollback-minutes`。
6. 换端口时旧端口保留；重复运行不会丢失已换过的端口。

**回滚会恢复**：SSH 配置与 `sshd_config.d` drop-in、SSH 的 systemd 单元形态（`ssh.socket` / `ssh.service`）、`/etc/pam.d/sshd`、告警脚本与配置、fail2ban jail 配置、ufw（恢复加固前状态）、vps-harden 的审计规则、本次新建的 `/etc/ld.so.preload`、本次写入的漂移基线。

**回滚不会撤销**：用户创建、软件包安装、sysctl、内核模块黑名单、`login.defs`/口令策略等。需要时按原路径从 `/root/harden-backup-*/` 拷回。

**手动回滚**：

```bash
sudo bash vps-harden.sh --rollback-now
```

如果 SSH 已经连不上，请通过服务商的 **VNC / 网页控制台**登录，再执行上面的命令，或把 `/root/harden-backup-*/` 下的文件按原路径拷回。最紧急时也可以只删掉 drop-in：

```bash
rm -f /etc/ssh/sshd_config.d/00-hardening.conf && sshd -t && systemctl reload ssh
```

## 常见问题

**Q：运行后代理 / 网站连不上了？**
先执行 `sudo bash vps-harden.sh --check`。如果看到"正在监听，但防火墙未放行"，补放行即可：`sudo ufw allow 443/tcp`（端口按实际修改）。同时检查云厂商的**安全组**是否放行。注意 `-y` 模式下**高位端口（32768–60999）不会自动放行**，要用 `--allow-tcp` 显式指定。

**Q：脚本提示"未检测到有效 SSH 公钥"？**
这是防锁死保护：此时不会关闭密码登录。请确认公钥文件路径正确、内容是以 `ssh-ed25519` 或 `ssh-rsa` 开头的**公钥**（`.pub`），不是私钥，也不是 `ssh-keygen -l` 打印出来的**指纹行**。本地用 `ssh-keygen -lf 你的公钥` 能打印出指纹，才说明内容合法。

**Q：用原来的账户连不上了 —— `All configured authentication methods failed`？**
最常见的原因是**用错了账户**：加固后密码登录已关闭，而公钥只装在你 `--user` 指定的那个账户上。请用**新账户 + 私钥**登录：

```bash
ssh -i ~/.ssh/id_ed25519 -p 22 admin@服务器IP
```
如果是换过端口的，端口也要换：`ssh -p 2323 -i ~/.ssh/id_ed25519 admin@服务器IP`。
旧端口（22）默认保留，两个端口都能连，确认新端口可用后再手动移除旧端口。

**Q：为什么 10 分钟后 SSH / 防火墙被恢复了？**
因为没有执行 `--confirm`。自动回滚保险生效。请重新运行脚本，测试通过后及时 `--confirm`。另外**确认前不要重启机器**，回滚定时器是 systemd 临时单元，重启就丢了。

**Q：输错密钥几次就连不上了？**
fail2ban 会封禁失败次数过多的 IP（默认 1 小时，递增）。通过 VNC 控制台执行 `fail2ban-client unban 你的IP`，并在运行脚本时用 `--ignore-ip` 加入白名单。**新机器第一次跑之前，先把自己的 IP 加白名单**，否则调试期反复试错容易把自己封掉。

**Q：面板 / 网页终端上传文件卡住？**
面板通常用面板服务器的 IP 连接你的 VPS，可能被 fail2ban 封禁。可用 `fail2ban-client status sshd` 查看，并用 `--ignore-ip` 加入白名单；也可以改用 `scp` 上传。

**Q：用了 Docker，端口为什么仍可从外部访问？**
容器发布端口时如果 Docker 用了 `userland-proxy=false`，会走 DNAT 绕过 ufw。默认（`userland-proxy=true`）下 `docker-proxy` 以普通 socket 占端口，ufw 规则是有效的。要彻底可控：把容器端口只绑定 `127.0.0.1`，或用 `DOCKER-USER` 链做限制。

**Q：怎么只给自己的 IP 开放管理面板端口？**
使用 `--allow-from 你的IP,端口/tcp`，并且**不要**再用 `--allow-tcp` 放行同一个端口。（v1.6 起即便两者都写，也不会再加一条对全网开放的规则，但保持只写一个更清晰。）

**Q：`--check` 很慢？**
它在扫 SUID/SGID 文件，默认最多 180 秒。可临时调小：`VPS_HARDEN_SUID_TIMEOUT=30 sudo bash vps-harden.sh --check`。

**Q：每次 `apt upgrade` 后 `--check` 都报漂移？**
升级会引入新的 SUID 二进制或改变监听端口。确认变更合理后执行 `sudo bash vps-harden.sh --snapshot` 刷新基线即可。（来自软件包的 SUID 新增只会算 WARN，不会 FAIL。）

**Q：配置文件改了不生效？**
检查三点：`chmod 600`、属主是 root、键名在白名单内（`--help` 末尾有清单）。另外**命令行参数优先于配置文件**，同时给会被命令行覆盖。

## 关于 Lynis 评分

实测：全新的 Debian 13 KVM VPS 上 **64 → 83**；二次加固（已有部分配置）**77 → 84**。再往上走，剩余项目多数是 VPS 上做不到的（`/home`、`/var` 独立分区，GRUB 口令等），或与实际安全关系不大。分数仅供参考，**不等同于安全**；达到 90 分在 VPS 上通常较难，也不建议为分数做有风险的改动。

## 已知限制

- 仅支持 Debian / Ubuntu（不支持 CentOS、Rocky、Alpine 等）。
- OpenVZ / LXC 等容器型 VPS：部分 sysctl、内核模块、auditd 项无法生效。
- 云厂商安全组不在脚本管理范围内，需要在控制台单独放行端口。
- 使用 Docker 时，容器发布的端口在 `userland-proxy=false` 场景会绕过 ufw。
- `rp_filter` 严格模式在多网卡 / 策略路由（如 WireGuard、Tailscale）场景下可能影响网络，这类机器请先阅读 `configure_sysctl` 部分再决定是否使用 `--skip-sysctl`。
- 默认会把 `UMASK` 改为 027，并禁用 SSH 端口转发（可用 `--allow-ssh-forwarding` 放开）。
- **回滚只覆盖 SSH / 防火墙 / pam / fail2ban / 审计规则 / 基线**，不撤销用户创建、软件包安装、sysctl、内核模块黑名单等。
- **`--with-aide` 默认关闭**：AIDE 会对全盘做密码学基线（首次建库数分钟、之后每天一次全盘读），并且**需要自己排除 `/var/lib/docker`**、每次 `apt upgrade` 后要 `aideinit -y -f` 重建，否则告警会刷屏。日常用 auditd + rkhunter + debsums + 漂移基线通常已足够；有合规要求时再开。
- `priv_exec` 审计只覆盖 `auid>=1000`（由登录用户发起）的 root 命令；console / `su -` 起的进程不在范围。
- 容器内的 execve 不在审计范围；`~/.ssh` 监控按生成规则时的家目录静态枚举，新增用户需重跑脚本。
- 登录告警不支持钉钉「加签」模式；企业微信只发文本。
- `--alert-test` 需要先部署过告警（脚本已安装）；`--json` 不支持 `--report`。

## 重点更新内容

**项目的重要更新、功能新增、问题修复及兼容性调整，请查看 GitHub Releases。**

📌 为确保获取最新信息，建议在使用脚本前先查看 Releases，了解最新版本的更新内容、变更说明及注意事项。

- **更新日志：** [GitHub Releases](https://github.com/Cyph3rLab/vps-harden/releases)
- **版本说明：** 以 Releases 页面发布的版本说明为准。
- **使用建议：** 建议使用最新稳定版本，升级前请阅读对应版本的更新说明。

**v1.6 摘要**：新增交互向导、只读研判 `--triage`、配置漂移检测、登录成功告警、配置文件、JSON 输出；审计规则 12 → 20 条 / 10 键名。同时修掉一批安全问题：登录告警 webhook 的命令注入、`--no-root-login` 在无公钥时的锁死路径、`--allow-from` 被自动放行覆盖、回滚遗漏审计规则与基线等。完整清单见脚本文件头的变更记录。

## 贡献与反馈

欢迎提交 Issue 和 Pull Request。反馈问题时请附上：系统版本（`cat /etc/os-release`）、虚拟化类型（`systemd-detect-virt`）、运行命令（**请去掉你的 IP、用户名和密钥等敏感信息**）以及日志 `/var/log/vps-harden-*.log` 中的相关片段。

提交代码前请确保：

```bash
bash -n vps-harden.sh
shellcheck -x -S warning vps-harden.sh      # 必须 0 告警
```

## 许可证

[MIT](LICENSE)
