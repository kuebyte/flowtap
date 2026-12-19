<div align="center">
  <img src="docs/images/app-icon.png" width="96" height="96" alt="FlowTap App Icon" />
  <h1>FlowTap</h1>
  <p><strong>专为 macOS 打造的轻量级 AI 流量审计与出口锁定工具</strong></p>
  <p>只接管受保护的 AI 服务流量，锁死目标国家纯净出口；不拖慢内网与常规网页，退出即自动还原。</p>

  <p>
    <img src="https://img.shields.io/badge/macOS-14.0%2B-111113?style=flat-square&logo=apple&logoColor=white" alt="macOS 14.0+" />
    <img src="https://img.shields.io/badge/Arch-Apple%20Silicon%20(arm64)-30D158?style=flat-square&logo=apple&logoColor=white" alt="Apple Silicon (arm64)" />
    <img src="https://img.shields.io/badge/UI-SwiftUI%206-0A84FF?style=flat-square&logo=swift&logoColor=white" alt="SwiftUI 6" />
    <img src="https://img.shields.io/badge/Core-Go%201.24-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-6E6E73?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <a href="./README.md">English</a> · <strong>简体中文</strong> · <a href="https://github.com/kuebyte/flowtap/releases/download/latest/FlowTap.dmg"><strong>下载最新 DMG（Apple Silicon）</strong></a>
  </p>
</div>

<br />

<p align="center">
  <img src="docs/images/hero-preview.png" alt="FlowTap 主窗口与状态栏预览" width="100%" />
</p>

---

## 为什么需要 FlowTap？

在 macOS 上同时用浏览器、IDE 和终端（如 Claude Code、Codex、Gemini CLI 等）调用 AI 服务时，很容易遇到几个烦人的问题：

- **漏流量不自知**：某个终端子进程、脚本或后台服务没吃上代理，直接拿本地 IP 连了 AI 接口，平时根本看不出来；
- **节点一切，出口就飘**：代理客户端切回「规则模式」或临时换了别的地区节点，AI 请求跟着切地区，容易触发风控；
- **为了防漏开全局，全机都变慢**：把整台电脑扔进海外代理，内网、本地服务和常规网页全被拖慢，还白白消耗代理流量。

FlowTap 的做法很简单：**只管你选中的 AI 服务**——实时看清每个进程的真实出口，并把 AI 请求锁死在目标国家（断线或漂移立刻拦截，绝不回落直连）；**其余流量完全不碰**，该直连继续直连，该走原有分流继续分流。

---

## 核心特性

| 能力 | 说明 |
|---|---|
| **出口国家锁 + 断网防漏** | 持续校验上游代理的真实出口 IP 与归属国家；代理断线或地区漂移时立即返回 `503` 熔断拦截，绝不静默回落直连 |
| **零拖慢按需分流** | 浏览器 / 桌面端通过 macOS PAC 仅拦截受保护 AI 域名；终端通过 `~/.zshrc` 自动分流，支持按服务单独指定上游端口 |
| **只读 `pktap` 实时审计** | Go 后台进程基于 macOS `pktap` 旁路镜像抓包，结合 DNS + TLS SNI + PID 实时归因，红标高亮直连泄露与非目标出口 |
| **精选规则集热更新 + 护栏** | 内置并支持一键更新 [`rulesets/ai-domains.json`](rulesets/ai-domains.json)（覆盖 Claude / OpenAI / Gemini）；护栏自动拦截 `*.googleapis.com` 等高危宽泛通配，默认忽略模拟器/虚拟机进程 |
| **一键体检与 AI 控制面** | 内置 `flowtap doctor / setup / rollback` CLI 与标准 [`SKILL.md`](skills/flowtap/SKILL.md)，支持在界面或交由 AI 自动体检、预览 diff 并按推荐方案配置 |
| **原生轻量体验** | 状态栏常驻显示实时出口国家，支持「苹果原生 / 极客黑灰」双风格与深浅色跟随系统，退出或关闭防护自动还原系统代理 |

---

## 界面预览

### 实时流量审计与直连泄露告警
聚合终端、IDE 与浏览器等所有客户端对 AI 服务的请求，支持按服务/路径筛选、明细与汇总视图切换、从指定记录重新计时，以及右键一键忽略噪音域名或进程。

<p align="center">
  <img src="docs/images/live-flows.png" alt="FlowTap 实时流量审计界面" width="100%" />
</p>

### 可折叠服务名单与噪音隔离
按 AI 服务维度统一管理监听与防护目标，支持折叠展开、在线热更新官方名单，并独立维护「忽略域名」与「忽略进程」（支持 `*` 通配，默认屏蔽 Android 模拟器等常见后台进程）。

<p align="center">
  <img src="docs/images/rules-config.png" alt="FlowTap 监听目标与规则集管理界面" width="100%" />
</p>

---

## 工作原理与推荐用法

<p align="center">
  <img src="docs/images/architecture.svg" alt="FlowTap 架构与三路分流图" width="100%" />
</p>

### 常见网络环境推荐组合

| 当前网络环境 | 上方「AI 出口」 | 下方「其余流量」 | 本地代理客户端（如 Clash） |
|---|---|---|---|
| **已开启全局 VPN** | `127.0.0.1:17890`（独立专线） | **`直连`** | 后台运行即可（关闭系统代理与 TUN） |
| **无 VPN，纯本地代理上网** | `127.0.0.1:17890`（独立专线） | **`备用代理` → `127.0.0.1:7897`** | 切回 **规则模式**（关闭系统代理与 TUN） |
| **关闭 FlowTap / 停用防护** | 自动停用 | 自动恢复系统 PAC 与 `~/.zshrc` | 100% 恢复电脑原有网络状态 |

> **为什么推荐配置 `17890` 独立专线？**
> 在 Clash / Mihomo 配置文件的 `listeners` 中绑定一个专属本地监听口直连指定节点后，即使平时把主界面切回「规则模式」或切换其他地区节点，AI 流量也始终锁死在目标节点：
>
> ```yaml
> listeners:
>   - name: flowtap-proxy
>     type: mixed
>     port: 17890
>     listen: 127.0.0.1
>     proxy: 你的目标节点名
> ```

不确定当前该怎么配？直接点击 **「代理防护」** 顶部提示条的 **「一键按推荐配置」**，或交给下方 CLI 自动体检即可。

---

## 快速开始

### 方式一：直接下载安装包（推荐 · Apple Silicon）

每次推送到 `main` 分支都会由 GitHub Actions 自动测试、构建并替换最新的 Apple Silicon（M 芯片，`arm64`）安装包：

- **最新版直链**：[FlowTap.dmg（Latest · Apple Silicon）](https://github.com/kuebyte/flowtap/releases/download/latest/FlowTap.dmg)
- **全部版本与 SHA-256 校验**：[GitHub Releases](https://github.com/kuebyte/flowtap/releases)

打开 `FlowTap.dmg` 将 `FlowTap.app` 拖入「应用程序（`/Applications`）」。由于应用采用本地自签名，首次打开若遇到 macOS Gatekeeper 提示「无法验证开发者」或「已损坏」，在终端执行一次以下命令即可正常启动：

```bash
xattr -cr /Applications/FlowTap.app
```

### 方式二：从源码构建与运行

- **环境要求**：macOS 14.0 (Sonoma) 及以上、Go 1.24+、Swift 6（Xcode 16+ 或对应 Command Line Tools）

```bash
git clone https://github.com/kuebyte/flowtap.git
cd flowtap

# （可选）下载免费离线 DB-IP Country Lite 数据库，用于离线出口归属地识别
make geoip

# 编译单一自包含 FlowTap.app（内置 Go 守护进程、国旗与 Skill 模板）并直接启动
make run
```

常用构建命令：

```bash
make test   # 运行全部 Go 单元测试与竞态检测（go vet + go test -race）
make app    # 仅重新编译 build/FlowTap.app（若守护进程已安装将自动热重载）
make dmg    # 打包可分发的压缩镜像 build/FlowTap.dmg 并校验完整性
make clean  # 清理构建产物
```

> **首次启动说明**：FlowTap 会引导完成一次轻量 root `LaunchDaemon` 安装（`/Library/LaunchDaemons/com.flowtap.daemon.plist`），用于只读 `pktap` 抓包与 macOS 系统 PAC 托管；安装完成后日常运行与热更新均无需重复输入密码。

---

## CLI 与 AI 自动化配置

FlowTap 复用了内置的单个 Go 二进制提供完整控制面（所有子命令均支持 `--json` 输出）。你可以在 App 的 **「代理防护 → 高级设置」** 点击 **「一键安装」**，自动安装：

- `~/.local/bin/flowtap`（统一控制命令）
- `~/.local/bin/flowtap-lock`（高敏命令内核沙盒硬锁，使用 `flowtap-lock claude` 阻断直连与本地 DNS）
- `~/.agents/skills/flowtap/SKILL.md`（面向 Claude Code / Codex / Antigravity 等编程 Agent 的标准 Skill）

```bash
# 1. 体检代理端口、VPN/TUN、PAC、~/.zshrc 与泄露风险，并给出推荐命令
flowtap doctor --json

# 2. 预览按推荐方案执行的变更差异（不写入配置）
flowtap setup --preset auto --dry-run

# 3. 幂等应用推荐配置并实时校验出口 IP
flowtap setup --preset auto

# 4. 在线热更新 AI 域名名单 / 添加忽略进程
flowtap ruleset update
flowtap ignore-process add "qemu-system-*"

# 5. 任意配置改偏时一键回滚到自动备份（config.yaml.bak）
flowtap rollback
```

---

## 项目结构

```text
flowtap/
├── app/                     # SwiftUI 6 + AppKit 原生 macOS 客户端与状态栏菜单
├── core/                    # Go 1.24 核心守护进程（flowtapd）
│   ├── cmd/flowtapd/        # 守护进程、flowtap 控制 CLI 与 flowtap-lock 入口
│   └── internal/            # pktap 抓包、DNS/SNI 解析、代理网关、PAC、规则集与控制面
├── rulesets/                # 独立维护的官方 AI 域名规则集与护栏（ai-domains.json）
├── skills/flowtap/          # 内置 AI Agent Skill 模板（SKILL.md）
├── configs/                 # 配置文件示例（config.example.yaml）
├── scripts/                 # 单 App 打包与 DMG 构建脚本
└── docs/images/             # README 配图与架构图
```

---

## 隐私与安全

- **完全本地运行**：所有抓包审计、GeoIP 查询与代理转发均在本机完成，不收集也不上传任何访问日志或个人配置；
- **配置护栏与可回滚**：所有写入均通过本地 Unix Socket IPC 校验并自动保留 `config.yaml.bak`，支持 `flowtap rollback` 一键恢复；
- **无残留退出**：关闭代理防护总开关或退出 FlowTap 时，自动清理托管的系统 PAC 配置，恢复电脑原有网络设置。

---

## 开源协议

基于 [MIT License](./LICENSE) 开源。
