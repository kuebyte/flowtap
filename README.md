<div align="center">
  <img src="docs/images/app-icon.png" width="96" height="96" alt="FlowTap App Icon" />
  <h1>FlowTap</h1>
  <p><strong>Lightweight macOS AI Traffic Auditor &amp; Egress Country Lock</strong></p>
  <p>Isolate protected AI services onto a verified country exit—without slowing down intranet or daily browsing. Restores automatically on quit.</p>

  <p>
    <img src="https://img.shields.io/badge/macOS-14.0%2B-111113?style=flat-square&logo=apple&logoColor=white" alt="macOS 14.0+" />
    <img src="https://img.shields.io/badge/Arch-Apple%20Silicon%20(arm64)-30D158?style=flat-square&logo=apple&logoColor=white" alt="Apple Silicon (arm64)" />
    <img src="https://img.shields.io/badge/UI-SwiftUI%206-0A84FF?style=flat-square&logo=swift&logoColor=white" alt="SwiftUI 6" />
    <img src="https://img.shields.io/badge/Core-Go%201.24-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-6E6E73?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a> · <a href="https://github.com/kuebyte/flowtap/releases/download/latest/FlowTap.dmg"><strong>Download Latest DMG (Apple Silicon)</strong></a>
  </p>
</div>

<br />

<p align="center">
  <img src="docs/images/hero-preview.png" alt="FlowTap Main Dashboard and Menu Bar Popover" width="100%" />
</p>

---

## Why FlowTap?

When you use browsers, IDEs, and terminal CLIs (such as Claude Code, Codex, and Gemini CLI) on macOS, three annoying issues happen all the time:

- **Silent traffic leaks**: A terminal child process, script, or background helper ignores your proxy and calls an AI endpoint directly from your local IP without warning;
- **Region drift on proxy switches**: Switching your proxy app back to Rule mode or picking a different node quietly moves AI traffic to an unintended country, risking account flags;
- **Global proxy slowdown**: Routing your entire machine through an overseas node just to protect AI services slows down intranet, local tools, and everyday browsing—and burns proxy bandwidth.

FlowTap keeps it simple: **it only manages the AI services you select**—showing every process's real egress IP in real time and locking AI traffic to your target country (blocking with `503` instead of falling back to direct if the proxy drops or drifts). **Everything else stays untouched**, going direct or continuing through your normal rule-based proxy.

---

## Key Features

| Feature | Details |
|---|---|
| **Country Lock + Fail-Closed** | Continuously verifies the upstream proxy's real exit IP and country; blocks immediately (`503`) if the proxy goes down or drifts to another region—never silently falls back to direct |
| **Zero-Slowdown Split Routing** | Browsers & desktop apps use macOS PAC to route only matched AI domains; terminal CLIs route through `~/.zshrc` automatically, with optional per-service upstream port overrides |
| **Read-Only `pktap` Traffic Audit** | Passive Go daemon taps macOS `pktap` with DNS + TLS SNI + PID attribution, highlighting direct leaks and off-region exits in real time with zero inline slowdown |
| **Curated Rulesets + Guardrails** | Ships with hot-updatable [`rulesets/ai-domains.json`](rulesets/ai-domains.json) (Claude / OpenAI / Gemini); built-in guardrails block risky wildcards like `*.googleapis.com`, and noisy processes (e.g. Android emulators) are ignored by default |
| **One-Click Diagnostics & AI Control Plane** | Built-in `flowtap doctor / setup / rollback` CLI and [`SKILL.md`](skills/flowtap/SKILL.md) let you—or any AI coding agent—inspect issues, preview diffs (`--dry-run`), and apply the recommended setup safely |
| **Native & Lightweight** | SwiftUI + AppKit menu bar status indicator, Apple Native & Geek Monochrome themes with Light/Dark mode, single self-contained `.app` bundle, and automatic system proxy cleanup on exit |

---

## Screenshots

### Real-Time Traffic Audit & Direct-Leak Alerts
Aggregates requests to AI services across terminals, IDEs, and browsers with service/path filters, detail & summary views, custom timer resets, and right-click domain/process ignore controls.

<p align="center">
  <img src="docs/images/live-flows.png" alt="FlowTap Real-Time Flow Audit View" width="100%" />
</p>

### Collapsible Service Rulesets & Noise Suppression
Manage monitored services with collapsible domain lists, one-click remote ruleset updates, and separate Ignored Domains and Ignored Processes (`*` wildcard support).

<p align="center">
  <img src="docs/images/rules-config.png" alt="FlowTap Monitored Services and Ruleset View" width="100%" />
</p>

---

## Architecture & Recommended Setups

<p align="center">
  <img src="docs/images/architecture-en.svg" alt="FlowTap Routing and Audit Architecture" width="100%" />
</p>

### Recommended Configurations by Network Environment

| Your Network Setup | AI Exit (Top Card) | Other Traffic | Local Proxy Client (e.g. Clash) |
|---|---|---|---|
| **Active Global VPN** | `127.0.0.1:17890` (Dedicated Line) | **`Direct`** | Keep running in background (System Proxy & TUN off) |
| **No VPN, Local Proxy Only** | `127.0.0.1:17890` (Dedicated Line) | **`Fallback Proxy` → `127.0.0.1:7897`** | Switch to **Rule Mode** (System Proxy & TUN off) |
| **Quit FlowTap / Guard Off** | Disabled | Restores macOS PAC & `~/.zshrc` | 100% back to your original network setup |

> **Why pin a dedicated `:17890` listener?**
> Adding a dedicated single-node listener under Clash / Mihomo `listeners:` ensures AI requests stay pinned to your target node even when you toggle Clash between Rule/Global modes or switch your main node to another region:
>
> ```yaml
> listeners:
>   - name: flowtap-proxy
>     type: mixed
>     port: 17890
>     listen: 127.0.0.1
>     proxy: YOUR_TARGET_NODE_NAME
> ```

Not sure which mode fits your current network? Click **One-Click Recommended Setup** in the Proxy Guard banner—or let `flowtap doctor` figure it out automatically.

---

## Quick Start

### Option 1: Download Prebuilt DMG (Recommended · Apple Silicon)

Every push to `main` automatically builds and updates the latest Apple Silicon (`arm64`) installer via GitHub Actions:

- **Direct download**: [FlowTap.dmg (Latest · Apple Silicon)](https://github.com/kuebyte/flowtap/releases/download/latest/FlowTap.dmg)
- **All releases & SHA-256 checksums**: [GitHub Releases](https://github.com/kuebyte/flowtap/releases)

Open `FlowTap.dmg` and drag `FlowTap.app` into `/Applications`. Because the bundle is ad-hoc signed (no paid Apple Developer certificate), if macOS Gatekeeper warns that the app cannot be verified on first launch, run this once:

```bash
xattr -cr /Applications/FlowTap.app
```

### Option 2: Build & Run from Source

- **Requirements**: macOS 14.0 (Sonoma) or later, Go 1.24+, Swift 6 (Xcode 16+ or Command Line Tools)

```bash
git clone https://github.com/kuebyte/flowtap.git
cd flowtap

# (Optional) Download free offline DB-IP Country Lite database for offline GeoIP lookup
make geoip

# Build a single self-contained FlowTap.app (with embedded Go daemon, flags, and Skill) and launch
make run
```

Useful `make` targets:

```bash
make test   # Run all Go unit tests with race detector (go vet + go test -race)
make app    # Rebuild build/FlowTap.app (auto hot-reloads flowtapd if already installed)
make dmg    # Package and verify distributable build/FlowTap.dmg
make clean  # Remove build artifacts
```

> **First Launch**: FlowTap guides you through a one-time installation of its lightweight root `LaunchDaemon` (`/Library/LaunchDaemons/com.flowtap.daemon.plist`) for read-only `pktap` capture and macOS PAC management. After setup, daily launches and updates require zero password prompts.

---

## CLI & AI Agent Control Plane

FlowTap reuses its embedded Go binary to expose a full control CLI (`--json` supported on every subcommand). In **Proxy Guard → Advanced Settings**, click **Install** to set up:

- `~/.local/bin/flowtap` — unified control CLI
- `~/.local/bin/flowtap-lock` — kernel-sandbox launcher (`flowtap-lock claude`) that blocks direct sockets and local DNS
- `~/.agents/skills/flowtap/SKILL.md` — standard Agent Skill for Claude Code, Codex, Antigravity, and other coding agents

```bash
# 1. Inspect proxy ports, VPN/TUN state, PAC, ~/.zshrc, and leak risks + get recommended command
flowtap doctor --json

# 2. Preview exact field-level changes before writing anything
flowtap setup --preset auto --dry-run

# 3. Apply the recommended configuration idempotently and verify live exit IP
flowtap setup --preset auto

# 4. Hot-update curated AI domain rulesets or suppress noisy background processes
flowtap ruleset update
flowtap ignore-process add "qemu-system-*"

# 5. Roll back immediately to the automatic pre-change backup (config.yaml.bak)
flowtap rollback
```

---

## Project Structure

```text
flowtap/
├── app/                     # Native SwiftUI 6 + AppKit macOS app & menu bar popover
├── core/                    # Go 1.24 core daemon (flowtapd)
│   ├── cmd/flowtapd/        # Daemon, flowtap control CLI, and flowtap-lock entrypoint
│   └── internal/            # pktap capture, DNS/SNI parser, proxy gateway, PAC, rulesets, ctl
├── rulesets/                # Curated AI domain ruleset & guardrails (ai-domains.json)
├── skills/flowtap/          # Bundled AI Agent Skill template (SKILL.md)
├── configs/                 # Example YAML configuration (config.example.yaml)
├── scripts/                 # Single-.app bundler and DMG packaging scripts
└── docs/images/             # README screenshots and architecture diagrams
```

---

## Privacy & Safety

- **100% Local Execution**: All packet auditing, GeoIP lookups, and proxy routing stay strictly on your Mac—no telemetry, analytics, or log uploads;
- **Guardrails & Instant Rollback**: Every write goes through Unix socket IPC validation and automatically saves `config.yaml.bak` so `flowtap rollback` can undo any change in one command;
- **Clean Exit**: Disabling Proxy Guard or quitting FlowTap automatically restores your macOS system proxy configuration.

---

## License

Released under the [MIT License](./LICENSE).
