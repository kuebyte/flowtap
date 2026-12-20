import SwiftUI

struct MenuBarPopoverView: View {
    @Bindable var store: AppStore
    @Environment(\.colorScheme) private var systemScheme

    let onOpenWindow: (DashboardTab, FlowPathFilter?) -> Void
    let onQuit: () -> Void

    @State private var isDropdownOpen = false
    @State private var triggerFrame: CGRect = .zero
    @State private var hoveredFlowID: String?

    private var effectiveScheme: ColorScheme {
        store.appearance.colorScheme ?? systemScheme
    }

    private var palette: FlowTapPalette {
        FlowTapPalette.resolve(style: store.uiStyle, scheme: effectiveScheme)
    }

    var body: some View {
        let sum = store.currentSummary
        let hasLeak = sum.directCount > 0
        let options = store.scopeOptions(palette: palette)

        VStack(spacing: 0) {
                // Compact Clean Header（直接显示防封锁状态与一键总开关）
                let g = store.guardStatus
                let isGuardOn = g?.enabled == true
                let isTripped = isGuardOn && g?.state == "tripped"
                let hasConflict = isGuardOn && !(g?.systemProxyConflict?.isEmpty ?? true)
                HStack {
                    HStack(spacing: 7) {
                        Text("FlowTap")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(palette.primaryText)

                        Circle()
                            .fill(!store.daemonConnected ? palette.mutedText : (isTripped || hasLeak ? palette.red : (hasConflict ? palette.amber : (isGuardOn ? palette.green : palette.mutedText))))
                            .frame(width: 6, height: 6)

                        Text(!store.daemonConnected ? "预览数据" : (isTripped ? "已熔断防漏" : (hasConflict ? "代理冲突" : (isGuardOn ? "防封已锁" : (hasLeak ? "\(sum.directCount) 处直连" : "仅监控")))))
                            .font(.system(size: 12))
                            .foregroundStyle(!store.daemonConnected ? palette.mutedText : (isTripped || hasLeak ? palette.red : (hasConflict ? palette.amber : palette.mutedText)))
                    }
                    Spacer()
                    FlowTapToggle(
                        isOn: Binding(
                            get: { isGuardOn },
                            set: { on in quickToggleGuard(on) }
                        ),
                        palette: palette
                    )
                }
                .padding(.horizontal, 16)
                .padding(.top, 14)
                .padding(.bottom, 10)

                // Single Focal Hero Card (The ONLY Flag in the Popover!)
                VStack(alignment: .leading, spacing: 11) {
                    // Top row: Custom Unified App Switcher + Latency & Refresh
                    HStack(spacing: 8) {
                        UnifiedScopeDropdownButton(
                            options: options,
                            selectedID: store.selectedScopeID,
                            palette: palette,
                            isOpen: $isDropdownOpen,
                            compact: true,
                            coordinateSpaceName: "popoverDropdownSpace",
                            triggerFrame: $triggerFrame
                        )

                        Spacer()

                        if sum.latencyMs > 0 {
                            Text("\(sum.latencyMs)ms")
                                .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(palette.green)
                        }

                        if store.flowSinceDate != nil {
                            Button {
                                store.resetFlowTimerFilter()
                            } label: {
                                Text("恢复")
                                    .font(.system(size: 12))
                                    .foregroundStyle(palette.blue)
                            }
                            .buttonStyle(.plain)
                            .help("恢复显示 \(store.formattedFlowSinceTime ?? "") 之前的旧记录")
                        } else if sum.totalFlows > 0 {
                            Button {
                                store.startFreshTimerFromNow()
                            } label: {
                                Text("清零")
                                    .font(.system(size: 12))
                                    .foregroundStyle(palette.mutedText)
                            }
                            .buttonStyle(.plain)
                            .help("从此刻重新计时，过滤旧流量")
                        }

                        Button {
                            store.triggerProbeRefresh()
                        } label: {
                            Text(store.probeToast ?? "刷新")
                                .font(.system(size: 12))
                                .foregroundStyle(palette.mutedText)
                        }
                        .buttonStyle(.plain)
                    }

                    // Hero IP + Single Crisp 4:3 Flag
                    HStack(spacing: 13) {
                        Flag43View(countryCode: sum.heroCountryCode, height: 27)

                        VStack(alignment: .leading, spacing: 2) {
                            Text(sum.heroIP)
                                .font(.system(size: 19, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(palette.primaryText)
                                .lineLimit(1)

                            Text(sum.heroPopSubtitle)
                                .font(.system(size: 12))
                                .foregroundStyle(palette.mutedText)
                                .lineLimit(1)
                        }
                        Spacer(minLength: 0)
                    }

                    // Integrated Quiet Footer inside Hero (No loud separate red bar)
                    Rectangle()
                        .fill(palette.hairline)
                        .frame(height: 1)

                    HStack(spacing: 8) {
                        if hasLeak, let leakIP = sum.directLeakIP, let leakCountry = sum.directLeakCountry {
                            Text("直连暴露 · \(leakCountry) \(leakIP)")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.red)
                                .lineLimit(1)
                            Spacer(minLength: 4)
                            Button {
                                onOpenWindow(.flows, .direct)
                            } label: {
                                Text("排查 →")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(palette.red)
                            }
                            .buttonStyle(.plain)
                        } else {
                            HStack(spacing: 4) {
                                Text("一致性")
                                    .foregroundStyle(palette.mutedText)
                                Text("\(sum.consistencyPercent)%")
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundStyle(palette.primaryText)
                                Text("· 拦截 \(store.totalBlockedFlowCount)")
                                    .foregroundStyle(store.totalBlockedFlowCount > 0 ? palette.blue : palette.mutedText)
                            }
                            .font(.system(size: 12))
                            Spacer(minLength: 4)
                            Button {
                                onOpenWindow(.overview, nil)
                            } label: {
                                Text("总览 →")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(palette.blue)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .padding(14)
                .background(
                    ZStack(alignment: .topLeading) {
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(palette.heroBg)
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(
                                RadialGradient(
                                    colors: [palette.heroGlow, Color.clear],
                                    center: .topLeading,
                                    startRadius: 2,
                                    endRadius: 220
                                )
                            )
                    }
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(palette.heroBorder, lineWidth: 1)
                )
                .padding(.horizontal, 14)
                .padding(.bottom, 12)

                // Clean List Header
                HStack {
                    Text("最近命中")
                    Spacer()
                    Text("出口 IP")
                }
                .font(.system(size: 11.5))
                .foregroundStyle(palette.mutedText)
                .padding(.horizontal, 16)
                .padding(.top, 2)
                .padding(.bottom, 6)

                Rectangle()
                    .fill(palette.hairline)
                    .frame(height: 1)

                // Zero-Flag Clean Typographic Rows (Max 4)
                VStack(spacing: 0) {
                    let rows = store.recentPopoverFlows
                    if rows.isEmpty {
                        Text("暂无命中连接")
                            .font(.system(size: 12))
                            .foregroundStyle(palette.mutedText)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 24)
                    } else {
                        ForEach(Array(rows.enumerated()), id: \.element.id) { idx, flow in
                            if idx > 0 {
                                Rectangle()
                                    .fill(palette.hairline)
                                    .frame(height: 1)
                            }
                            popoverFlowRow(flow: flow, heroCC: sum.heroCountryCode)
                        }
                    }
                }

                Rectangle()
                    .fill(palette.hairline)
                    .frame(height: 1)

                // Footer Actions
                HStack {
                    Button {
                        onOpenWindow(.overview, nil)
                    } label: {
                        HStack(spacing: 5) {
                            Text("打开主窗口")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.primaryText)
                            Text("⌘O")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(palette.mutedText)
                        }
                    }
                    .buttonStyle(.plain)

                    Spacer()

                    HStack(spacing: 14) {
                        if !store.daemonConnected {
                            Button {
                                store.startDaemonPrivileged()
                            } label: {
                                Text(store.isStartingDaemon ? "启动中…" : "启动引擎")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(palette.blue)
                            }
                            .buttonStyle(.plain)
                        }

                        Button {
                            onOpenWindow(.rules, nil)
                        } label: {
                            Text("规则")
                                .font(.system(size: 12))
                                .foregroundStyle(palette.mutedText)
                        }
                        .buttonStyle(.plain)

                        Button {
                            onQuit()
                        } label: {
                            Text("退出")
                                .font(.system(size: 12))
                                .foregroundStyle(palette.mutedText)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
            }
        .frame(width: 356)
        .background(palette.windowBg)
        .coordinateSpace(name: "popoverDropdownSpace")
        .overlay(alignment: .topLeading) {
            UnifiedScopeDropdownOverlay(
                options: options,
                selectedID: store.selectedScopeID,
                palette: palette,
                triggerFrame: triggerFrame,
                menuWidth: 244,
                isOpen: $isDropdownOpen
            ) { picked in
                store.selectedScopeID = picked
            }
        }
        .preferredColorScheme(store.appearance.colorScheme)
    }

    @ViewBuilder
    private func popoverFlowRow(flow: FlowRecord, heroCC: String) -> some View {
        let isDirect = (flow.pathKind == .direct)
        let isSplit = !isDirect && (flow.exitCountryCode != heroCC)
        let isHovered = (hoveredFlowID == flow.id)

        Button {
            store.selectedFlowID = flow.id
            onOpenWindow(.flows, nil)
        } label: {
            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(flow.targetDomain)
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(palette.primaryText)
                        .lineLimit(1)
                    Text(flow.processName)
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.mutedText)
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                VStack(alignment: .trailing, spacing: 2) {
                    HStack(spacing: 6) {
                        if isDirect {
                            Circle()
                                .fill(palette.red)
                                .frame(width: 6, height: 6)
                        }
                        Text(flow.exitIP)
                            .font(.system(size: 12, weight: isDirect ? .semibold : .medium, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(isDirect ? palette.red : (isSplit ? palette.amber : palette.primaryText))
                    }
                    Text("\(flow.exitCountryName) · \(flow.pathKind.label)")
                        .font(.system(size: 11.5))
                        .foregroundStyle(isDirect ? palette.red : palette.mutedText)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(isHovered ? palette.hoverRowBg : Color.clear)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { inside in
            hoveredFlowID = inside ? flow.id : (hoveredFlowID == flow.id ? nil : hoveredFlowID)
        }
    }

    private func quickToggleGuard(_ on: Bool) {
        guard let g = store.guardStatus else {
            onOpenWindow(.overview, nil)
            return
        }
        if on && g.upstreamAddr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            onOpenWindow(.overview, nil)
            return
        }
        let cfg = GuardConfig(
            enabled: on,
            listenPort: g.parsedPort,
            upstreamAddr: g.upstreamAddr,
            fallbackProxy: g.fallbackProxy ?? "",
            allowedCountries: g.allowedCountries.isEmpty ? ["US"] : g.allowedCountries,
            allowedIps: g.effectiveAllowedIPs,
            failClosed: true,
            strictFailClosed: g.strictFailClosed ?? true,
            keepBlockingOnQuit: g.keepBlockingOnQuit ?? false,
            onlyAllowedHosts: g.onlyAllowedHosts,
            systemProxy: on ? (g.systemProxy ?? false) : false,
            integrationMode: g.integrationMode ?? "auto",
            aiTunEnabled: on ? (g.aiTunEnabled ?? false) : false,
            clashTargetNode: g.clashTargetNode ?? ""
        )
        store.updateGuardConfig(cfg)
    }
}
