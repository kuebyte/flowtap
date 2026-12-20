<div align="center">
  <img src="docs/images/app-icon.png" width="96" height="96" alt="FlowTap App Icon" />
  <h1>FlowTap</h1>
  <p><strong>macOS AI 账号防封管控工具 — 出口 IP 硬锁、泄露审计与 IP 质量体检</strong></p>
  <p>将 Claude、OpenAI、Gemini 锁死在已校验的目标国家或精确 IP，宁断勿漏；不拖慢内网与日常上网。</p>

  <p>
    <img src="https://img.shields.io/badge/macOS-14.0%2B-111113?style=flat-square&logo=apple&logoColor=white" alt="macOS 14.0+" />
    <img src="https://img.shields.io/badge/Arch-Apple%20Silicon%20(arm64)-30D158?style=flat-square&logo=apple&logoColor=white" alt="Apple Silicon (arm64)" />
    <img src="https://img.shields.io/badge/UI-SwiftUI%206-0A84FF?style=flat-square&logo=swift&logoColor=white" alt="SwiftUI 6" />
    <img src="https://img.shields.io/badge/Core-Go%201.27-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-6E6E73?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <a href="./README.md">English</a> · <strong>简体中文</strong> · <a href="https://github.com/kuebyte/flowtap/releases/download/latest/FlowTap.dmg"><strong>下载最新 DMG（Apple Silicon）</strong></a>
  </p>
</div>

<br />

<p align="center">
  <img src="docs/images/hero-preview.png" alt="FlowTap 主窗口、状态栏弹窗与出口 IP 体检弹层" width="100%" />
</p>

---

## 为什么需要 FlowTap？

**Clash 等代理软件负责让你“连得上”，FlowTap 负责让你的 AI 账号“不被封”。**

即使你已经在用 Clash（系统代理或 TUN），日常操作依然极易踩中 AI 封号雷区：

- **手滑切节点、出口飘去受限地区**：平时切香港/日本节点看视频或提速，后台的 Claude Code / Cursor / ChatGPT 瞬间跨国换 IP，轻则吃盾重则封号；
- **终端与子进程偷偷直连**：不认系统代理的 CLI、IDE 插件、MCP Server，或代理意外断开时静默回落直连，直接暴露真实本地 IP；
- **开全机 TUN 拖慢日常网速**：为了照顾少数不认代理的 AI 工具被迫开全机 TUN，下载、内网、国内网站全部绕进虚拟网卡；
- **分不清出口干不干净**：代理软件只显示延迟（ms），不会告诉你当前 IP 是住宅还是脏机房、是否广播 IP，以及对 Claude / OpenAI / Gemini 到底吃不吃盾。

FlowTap 作为套在所有 AI 流量外面的**硬熔断出口锁 + 旁路审计 + IP 质量体检仪**，只管你选中的 AI 服务，其余日常流量完全不碰、满速直出。

---

## 核心特性

| 能力 | 说明 |
|---|---|
| **国家 / 精确 IP 硬锁 + 严格首包防漏** | 支持按国家或按精确 IP 锁死出口；校验未完成前首包即拦截，断线或出口漂移立即 `503` 硬熔断，绝不静默回落直连 |
| **出口 IP 体检与三家 AI 风控实测** | 免 API Key 自动整合 `proxycheck`、`ip-api` 与 `Cloudflare`（识别住宅/机房/代理、0–100 风险分、原生 vs 广播一致性），并直测 **Claude / OpenAI / Gemini** 是否放行或吃盾（按 IP 本地缓存 6 小时） |
| **Clash Verge 一键联动 + 即时热重载** | 自动注入 `RULE-SET,flowtap-ai` 与专属 `:17890` 单节点监听口，并触发 Mihomo 即时热重载（保留当前 TUN/模式、失败自动回滚），切节点免去手动刷新 Clash |
| **AI 专属轻 TUN（`198.19.0.0/16`）** | 可选轻量 `utun` + `/etc/resolver`，仅吸纳 AI 域名并阻断 QUIC 回落 TCP，无痛接管不认代理的 CLI / IDE / MCP，**日常流量与内网 0% 经过 TUN**（检测到 Clash TUN 开启时自动退让避免冲突） |
| **拦截留痕审计与原生系统通知** | 只读 `pktap` 旁路镜像抓包，结合 DNS + TLS SNI + PID 实时归因；「流量」页新增 **已拦截** 视图记录每次熔断，拦截或直连泄露时触发 macOS 原生通知 |
| **极简原生体验与安全回滚** | 收敛为三标签原生 SwiftUI 6 界面（总览 / 流量 / 服务），切换接管方式自动 15 秒双探针自检超时回滚，退出默认自动恢复网络（亦可选「退出后保持阻断」） |

---

## 界面预览

### 实时流量审计、已拦截记录与直连泄露告警
聚合终端、IDE 与浏览器对 AI 服务的全部请求，支持按服务与路径（`全部` / `代理` / `直连` / `已拦截`）筛选、明细与汇总视图切换、重新计时以及右键忽略域名或进程。

<p align="center">
  <img src="docs/images/live-flows.png" alt="FlowTap 实时流量审计与拦截记录界面" width="100%" />
</p>

### 可折叠服务名单与噪音隔离
按服务统一管理监听与防护域名，内置并支持一键在线更新 [`rulesets/ai-domains.json`](rulesets/ai-domains.json)；护栏自动拦截 `*.googleapis.com` 等高危宽泛通配，独立维护「忽略域名」与「忽略进程」（支持 `*` 通配）。

<p align="center">
  <img src="docs/images/rules-config.png" alt="FlowTap 受保护服务与规则集管理界面" width="100%" />
</p>

---

## 架构原理与 Clash 配合方式

<p align="center">
  <img src="docs/images/architecture.svg" alt="FlowTap AI 防封号与分流监控架构图" width="100%" />
</p>

### 与 Clash 的三种搭配方式

| 你的 Clash 使用习惯 | FlowTap 扮演的角色 | 体验特点 |
|---|---|---|
| **Clash 只开「系统代理」**（不开 Clash TUN） | Clash 管日常上网 + FlowTap 开启 **Clash 联动** 与 **透明接管（AI 专属轻 TUN）** | 兼顾日常满速与全量 AI 工具接管，彻底解决“开 Clash TUN 拖慢日常、不开 TUN 部分 CLI 用不了”的两难 |
| **Clash 开「TUN 模式」** | FlowTap 自动退让 TUN（零双 TUN 冲突），退居 Clash 身后通过 `flowtap-ai` 规则充当 **AI 硬熔断安检门** | 照常使用 Clash TUN 与日常切节点，AI 流量由 FlowTap 在背后死死锁住 |
| **独立模式（无 Clash / 有全局 VPN）** | FlowTap 直接托管 macOS PAC + `~/.zshrc` + 可选 AI 轻 TUN，其余流量走 `直连` 或 `备用代理` | 开箱即用，关闭防护或退出自动还原系统网络 |

---

## 快速开始

### 方式一：直接下载安装包（推荐 · Apple Silicon）

每次推送到 `main` 分支都会由 GitHub Actions 自动测试、构建并替换最新的 Apple Silicon（`arm64`）安装包：

- **最新版直链**：[FlowTap.dmg（Latest · Apple Silicon）](https://github.com/kuebyte/flowtap/releases/download/latest/FlowTap.dmg)
- **全部版本与 SHA-256 校验**：[GitHub Releases](https://github.com/kuebyte/flowtap/releases)

打开 `FlowTap.dmg` 将 `FlowTap.app` 拖入 `/Applications`。由于采用本地自签名，首次打开若遇到 macOS Gatekeeper 提示「无法验证开发者」，在终端执行一次：

```bash
xattr -cr /Applications/FlowTap.app
```

### 方式二：从源码构建与运行

- **环境要求**：macOS 14.0 (Sonoma) 及以上、Go 1.27+、Swift 6（Xcode 16+ 或对应 Command Line Tools）

```bash
git clone https://github.com/kuebyte/flowtap.git
cd flowtap

# （可选）下载免费离线 DB-IP Country Lite 数据库，用于离线出口归属地识别
make geoip

# 编译单一自包含 FlowTap.app（内置 Go 守护进程、国旗与 Skill 模板）并启动
make run
```

常用构建命令：

```bash
make test   # 运行全部 Go 单元测试与竞态检测（go vet + go test -race）
make app    # 重新编译 build/FlowTap.app（若守护进程已安装将自动热重载）
make dmg    # 打包可分发的 build/FlowTap.dmg 并校验完整性
make clean  # 清理构建产物
```

> **首次启动说明**：FlowTap 会引导完成一次轻量 root `LaunchDaemon` 安装（`/Library/LaunchDaemons/com.flowtap.daemon.plist`），用于只读 `pktap` 抓包、AI 专属轻 TUN 与系统 PAC 托管；安装完成后日常启动与更新均免密。

---

## CLI 与 AI 自动化配置

所有子命令均支持 `--json` 输出。在 App 的 **「总览 → 高级」** 中点击安装，即可部署：

- `~/.local/bin/flowtap`（统一控制 CLI）
- `~/.local/bin/flowtap-lock`（内核沙盒硬锁启动器，`flowtap-lock claude` 阻断直连与本地 DNS）
- `~/.agents/skills/flowtap/SKILL.md`（面向 Claude Code / Codex / Antigravity 等编程 Agent 的标准 Skill）

```bash
# 1. 检测本机 Clash Verge 并一键联动指定节点（自动热重载，无需手动刷新 Clash）
flowtap clash inspect --json
flowtap clash link --node "US-West-01"

# 2. 体检当前出口 IP 类型、0-100 风险分、原生度与 Claude/OpenAI/Gemini 风控状态
flowtap ip-check
flowtap ip-check --force --json

# 3. 并发自检普通外网与 AI 防护出口连通性
flowtap self-check --json

# 4. 环境体检与一键配置（支持 --ip 锁精确 IP、--ai-tun 开关轻 TUN）
flowtap doctor --json
flowtap setup --preset auto --dry-run
flowtap setup --preset auto

# 5. 在线热更新 AI 域名名单 / 一键回滚到上一次配置备份（config.yaml.bak）
flowtap ruleset update
flowtap rollback
```

---

## 项目结构

```text
flowtap/
├── app/                     # SwiftUI 6 + AppKit 原生 macOS 客户端与状态栏弹窗
├── core/                    # Go 1.27 核心守护进程（flowtapd）
│   ├── cmd/flowtapd/        # 守护进程、flowtap 控制 CLI 与 flowtap-lock 入口
│   └── internal/            # pktap 抓包、Clash 联动、AI 轻 TUN、出口锁网关、IP 体检、规则集与控制面
├── rulesets/                # 独立维护的官方 AI 域名规则集与护栏（ai-domains.json）
├── skills/flowtap/          # 内置 AI Agent Skill 模板（SKILL.md）
├── configs/                 # 配置文件示例（config.example.yaml）
├── scripts/                 # 单 App 打包与 DMG 构建脚本
└── docs/images/             # README 脱敏配图与架构图
```

---

## 隐私与安全

- **本地优先运行**：抓包审计、离线 GeoIP 与代理转发均在本地完成，不上传任何访问日志或个人配置；仅在校验出口与按需 IP 体检时向外部接口发轻量请求（按 IP 缓存 6 小时）；
- **克制的 Clash 联动**：仅在 `Script.js` 中维护带 `// >>> FlowTap >>>` 标记的 AI 分流块并自动备份，支持一键撤销，绝不越界修改 Clash 的全局 TUN 栈或 DNS 配置；
- **安全护栏与无残留退出**：每次配置写入自动备份 `config.yaml.bak` 支持 `flowtap rollback`；退出 FlowTap 默认自动清理托管的 PAC 与 `/etc/resolver` 路由（亦可按需开启「退出后保持阻断」）。

---

## 开源协议

基于 [MIT License](./LICENSE) 开源。
