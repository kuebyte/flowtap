---
name: flowtap
description: Inspect, diagnose, configure, update rulesets, manage ignored domains/processes, or roll back macOS FlowTap AI proxy guard via the `flowtap` CLI. Use whenever the user asks to check FlowTap status, fix slow network/leaks caused by proxy rules, apply the recommended FlowTap setup, update AI domain lists, or undo a FlowTap config change.
---

FlowTap runs a root-managed daemon (`flowtapd`) behind `/var/run/flowtapd.sock`. Always operate through the `flowtap` CLI (never edit `~/.config/flowtap/config.yaml` directly — it is root-owned, bypasses domain guardrails, and does not reload PAC or live rules). Run `flowtap help` for full command flags.

## Workflow

1. **Diagnose first** — run `flowtap doctor --json` (or `flowtap status --json` for a quick read).
   - Done when you have the current `guard` config, detected proxy ports, VPN/TUN status, findings, and `recommendation.suggestedCommand`.
2. **Preview before mutating** — when changing guard/proxy settings, run the planned `setup` command with `--dry-run --json` first (for example `flowtap setup --preset auto --dry-run --json`).
   - Done when you can show the exact field-level `changes` diff to the user (or confirm zero changes are needed).
3. **Apply cleanly** — once the user has asked to configure or fix FlowTap, execute the exact `flowtap setup ... --json` (or targeted `ruleset` / `provider` / `ignore-domain` / `ignore-process` command).
   - If `~/.zshrc` changed (`shellChanged: true`), remind the user that existing terminals can run `source ~/.zshrc` to pick up the update immediately.
4. **Verify outcome** — confirm the command returned `ok: true` and `guard.healthy: true` with the expected `upstreamExit.countryCode`, or run `flowtap doctor --json` again to verify zero `error` findings.
   - If a change causes unexpected regressions, run `flowtap rollback --json` to restore the automatic `config.yaml.bak` snapshot.

## Routing Conventions & Guardrails

- **Recommended topology (`--preset auto`)**:
  - AI upstream (`--upstream`): prefer a dedicated single-node proxy listener (e.g. `127.0.0.1:17890`) so switching the local proxy client between Rule and Global modes cannot drift AI traffic.
  - Non-AI fallback (`--fallback`): use `direct-fallback` (empty fallback) whenever a system VPN/TUN is active so intranet and local sites remain direct; use `proxy-fallback` pointing to a rule-based local proxy (e.g. `127.0.0.1:7897`) only when no VPN is active and general foreign browsing needs the local proxy.
  - Keep non-AI fallback separate from the dedicated AI node (`:17890`) so general traffic is never forced through a single overseas node.
- **Safety flags**: keep country lock (`--country`), fail-closed (`--fail-closed=true`), and the broad-domain guardrail intact unless the user explicitly instructs you to pass `--allow-unsafe`.
- **Noisy processes & domains**: prefer `flowtap ignore-process add <pattern>` (e.g. emulators/VMs) or `flowtap ignore-domain add <pattern>` over adding broad wildcards to provider rules.
