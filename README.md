<div align="center">
  <img src="docs/images/app-icon.png" width="96" height="96" alt="FlowTap App Icon" />
  <h1>FlowTap</h1>
  <p><strong>macOS AI Account Anti-Ban Guard — Egress IP Lock, Leak Auditor &amp; IP Risk Check</strong></p>
  <p>Pin Claude, OpenAI, and Gemini onto a verified country or exact IP with strict fail-closed protection—without slowing down intranet or daily browsing.</p>

  <p>
    <img src="https://img.shields.io/badge/macOS-14.0%2B-111113?style=flat-square&logo=apple&logoColor=white" alt="macOS 14.0+" />
    <img src="https://img.shields.io/badge/Arch-Apple%20Silicon%20(arm64)-30D158?style=flat-square&logo=apple&logoColor=white" alt="Apple Silicon (arm64)" />
    <img src="https://img.shields.io/badge/UI-SwiftUI%206-0A84FF?style=flat-square&logo=swift&logoColor=white" alt="SwiftUI 6" />
    <img src="https://img.shields.io/badge/Core-Go%201.27-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-6E6E73?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a> · <a href="https://github.com/kuebyte/flowtap/releases/download/latest/FlowTap.dmg"><strong>Download Latest DMG (Apple Silicon)</strong></a>
  </p>
</div>

<br />

<p align="center">
  <img src="docs/images/hero-preview.png" alt="FlowTap Overview, Menu Bar Popover, and Exit IP Quality Inspector" width="100%" />
</p>

---

## Why FlowTap?

**Your proxy client (e.g. Clash) gets you online; FlowTap keeps your AI accounts from getting banned.**

Even when you already run Clash (System Proxy or TUN), everyday habits easily trigger AI account bans:

- **Accidental node switches & region drift**: Switching Clash to another region for video or speed quietly moves background Claude Code / Cursor / ChatGPT traffic to a restricted or different country;
- **Silent direct leaks**: A proxy-unaware CLI, IDE plugin, MCP server, or dropped proxy falls back to your real local IP without warning;
- **Global TUN slowdown**: Turning on full-machine TUN just so proxy-unaware AI CLIs work slows down downloads, intranet, and normal browsing;
- **Dirty or challenged exit IPs**: Proxy apps only show latency (`ms`)—they never tell you whether an exit IP is flagged as datacenter/proxy, broadcast-mismatched, or hitting Cloudflare challenges on Claude / OpenAI / Gemini.

FlowTap sits cleanly in front of your AI traffic as a **fail-closed egress lock, leak auditor, and exit IP quality inspector**—leaving everything else untouched at full speed.

---

## Key Features

| Feature | Details |
|---|---|
| **Strict Country / Exact IP Lock** | Locks AI traffic to your target country or exact IP with **strict first-packet fail-closed** (`503` while probing, offline, or drifted—never silently falls back to direct) |
| **Exit IP Quality & AI Risk Check** | Zero-API-key inspection combining `proxycheck`, `ip-api`, and `Cloudflare` (`Residential` vs `Hosting`, 0–100 risk score, native vs broadcast check) plus live reachability & Cloudflare-challenge probes against **Claude / OpenAI / Gemini** (cached 6h per IP) |
| **Clash Verge One-Click Link + Hot-Reload** | Automatically syncs AI rules (`RULE-SET,flowtap-ai`) and pins a dedicated `:17890` listener to your chosen node with instant Mihomo hot-reload—preserves live Clash TUN/mode, auto-rollbacks if `:17890` fails, zero manual Clash refresh needed |
| **AI-Only Selective TUN (`198.19.0.0/16`)** | Optional lightweight `utun` + `/etc/resolver` that transparently captures proxy-unaware CLIs, IDEs, and MCP servers and forces QUIC fallback to TCP—while keeping **0% of non-AI / intranet / download traffic** off the TUN (automatically yields when Clash TUN is active) |
| **Blocked-Flow Audit & Native Alerts** | Passive read-only `pktap` daemon attributes DNS + TLS SNI + PID in real time, records every intercepted request in the **Blocked** tab, and fires throttled macOS notifications on blocks or direct leaks |
| **Safe & Minimal macOS Experience** | Streamlined 3-tab native SwiftUI 6 app (`Overview` / `Flows` / `Services`), 15s dual-probe safe-rollback guard, automatic network restore on quit (with optional *Keep Blocking on Quit*), plus full CLI & bundled Agent Skill |

---

## Screenshots

### Real-Time Traffic Audit, Blocked Log & Direct-Leak Alerts
Aggregates AI requests across terminals, IDEs, and browsers with service & path filters (`All` / `Proxy` / `Direct` / `Blocked`), detail & summary views, timer reset, and right-click domain/process ignore controls.

<p align="center">
  <img src="docs/images/live-flows.png" alt="FlowTap Real-Time Flow Audit and Blocked Request Log" width="100%" />
</p>

### Collapsible Service Rulesets & Noise Suppression
Manage monitored services with collapsible domain chips, one-click remote ruleset updates ([`rulesets/ai-domains.json`](rulesets/ai-domains.json)), guardrail protection against overly broad wildcards, and separate Ignored Domains / Ignored Processes (`*` wildcards).

<p align="center">
  <img src="docs/images/rules-config.png" alt="FlowTap Monitored Services and Ruleset Management" width="100%" />
</p>

---

## Architecture & Pairing with Clash

<p align="center">
  <img src="docs/images/architecture-en.svg" alt="FlowTap AI Anti-Ban and Split Routing Architecture" width="100%" />
</p>

### How FlowTap Pairs with Clash

| Your Clash Setup | How FlowTap Works | Best For |
|---|---|---|
| **Clash System Proxy (Clash TUN OFF)** | Clash handles daily browsing; enable FlowTap **Clash Link** + **AI-Only Selective TUN** (`198.19.0.0/16`) for proxy-unaware CLIs / IDEs / MCP | Fastest daily speed + full coverage for all AI CLIs without global TUN slowdown |
| **Clash TUN ON** | FlowTap automatically yields TUN (no dual-TUN conflict) and acts as a **fail-closed AI gate** behind Clash (`RULE-SET,flowtap-ai → :18900 → :17890`) | Zero-effort protection while keeping your existing Clash TUN workflow |
| **Standalone (No Clash / Global VPN)** | FlowTap manages macOS PAC + `~/.zshrc` + optional AI-Only TUN directly; other traffic goes `Direct` or to a fallback proxy | Clean standalone split routing with automatic cleanup on quit |

---

## Quick Start

### Option 1: Download Prebuilt DMG (Recommended · Apple Silicon)

Every push to `main` builds and updates the latest Apple Silicon (`arm64`) DMG via GitHub Actions:

- **Direct download**: [FlowTap.dmg (Latest · Apple Silicon)](https://github.com/kuebyte/flowtap/releases/download/latest/FlowTap.dmg)
- **All releases & SHA-256 checksums**: [GitHub Releases](https://github.com/kuebyte/flowtap/releases)

Open `FlowTap.dmg` and drag `FlowTap.app` into `/Applications`. Because the bundle is ad-hoc signed, if macOS Gatekeeper warns on first launch, run once:

```bash
xattr -cr /Applications/FlowTap.app
```

### Option 2: Build & Run from Source

- **Requirements**: macOS 14.0 (Sonoma) or later, Go 1.27+, Swift 6 (Xcode 16+ or Command Line Tools)

```bash
git clone https://github.com/kuebyte/flowtap.git
cd flowtap

# (Optional) Download free offline DB-IP Country Lite database for offline GeoIP lookup
make geoip

# Build single self-contained FlowTap.app (embedded Go daemon, flags, Skill) and launch
make run
```

Useful `make` targets:

```bash
make test   # Run all Go unit tests with race detector (go vet + go test -race)
make app    # Rebuild build/FlowTap.app (auto hot-reloads flowtapd if already installed)
make dmg    # Package and verify distributable build/FlowTap.dmg
make clean  # Remove build artifacts
```

> **First Launch**: FlowTap guides you through a one-time installation of its lightweight root `LaunchDaemon` (`/Library/LaunchDaemons/com.flowtap.daemon.plist`) for read-only `pktap` capture, AI-Only TUN, and macOS PAC management. Daily launches and updates require zero password prompts.

---

## CLI & AI Agent Control Plane

Every CLI subcommand supports `--json`. In **Overview → Advanced**, click **Install CLI & Skill** to set up:

- `~/.local/bin/flowtap` — unified control CLI
- `~/.local/bin/flowtap-lock` — kernel-sandbox launcher (`flowtap-lock claude`) blocking direct sockets and local DNS
- `~/.agents/skills/flowtap/SKILL.md` — standard Agent Skill for Claude Code, Codex, Antigravity, and other coding agents

```bash
# 1. Inspect Clash Verge and link a pinned node with instant hot-reload
flowtap clash inspect --json
flowtap clash link --node "US-West-01"

# 2. Check exit IP type, risk score (0-100), nativeness, and Claude/OpenAI/Gemini status
flowtap ip-check
flowtap ip-check --force --json

# 3. Run dual connectivity self-check (general internet + guarded AI exit)
flowtap self-check --json

# 4. Diagnose network / apply recommended setup (supports --ip and --ai-tun)
flowtap doctor --json
flowtap setup --preset auto --dry-run
flowtap setup --preset auto

# 5. Hot-update curated AI rulesets or roll back immediately to config.yaml.bak
flowtap ruleset update
flowtap rollback
```

---

## Project Structure

```text
flowtap/
├── app/                     # Native SwiftUI 6 + AppKit macOS app & menu bar popover
├── core/                    # Go 1.27 core daemon (flowtapd)
│   ├── cmd/flowtapd/        # Daemon, flowtap CLI, and flowtap-lock entrypoint
│   └── internal/            # pktap capture, Clash Verge link, AI-Only TUN, Guard gateway, IP quality check, rulesets, ctl
├── rulesets/                # Curated AI domain ruleset & guardrails (ai-domains.json)
├── skills/flowtap/          # Bundled AI Agent Skill template (SKILL.md)
├── configs/                 # Example YAML configuration (config.example.yaml)
├── scripts/                 # Single-.app bundler and DMG packaging scripts
└── docs/images/             # README screenshots and architecture diagrams
```

---

## Privacy & Safety

- **Local-First Execution**: Packet auditing, GeoIP lookup, and proxy routing stay strictly on your Mac—no telemetry, analytics, or log uploads. External calls are limited to exit IP verification and on-demand IP quality checks (cached 6h per IP);
- **Non-Invasive Clash Integration**: Clash linking only touches scoped AI rules (`// >>> FlowTap >>>` marker block in `Script.js`) with backup & one-click unlink—never modifies Clash's global TUN stack or DNS settings;
- **Guardrails & Instant Rollback**: Every config change saves `config.yaml.bak` automatically (`flowtap rollback`), and quitting FlowTap cleans up managed PAC / `/etc/resolver` routes automatically unless *Keep Blocking on Quit* is explicitly enabled.

---

## License

Released under the [MIT License](./LICENSE).
