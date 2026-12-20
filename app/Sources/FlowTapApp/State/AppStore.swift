import SwiftUI
import AppKit
import UniformTypeIdentifiers

enum DashboardTab: String, CaseIterable, Identifiable {
    case overview
    case flows
    case rules

    var id: String { rawValue }
    var title: String {
        switch self {
        case .overview: return "总览"
        case .flows: return "流量"
        case .rules: return "服务"
        }
    }
}

enum FlowPathFilter: String, CaseIterable, Identifiable {
    case all
    case proxy
    case direct
    case blocked

    var id: String { rawValue }
    var title: String {
        switch self {
        case .all: return "全部"
        case .proxy: return "代理"
        case .direct: return "仅直连"
        case .blocked: return "已拦截"
        }
    }
}

/// 单个 AI 服务的防封安全档案汇总。
struct ProviderSafetyCardSummary: Equatable {
    let providerID: String
    let totalFlows: Int
    let blockedCount: Int
    let directCount: Int
    let uniqueExitCount: Int
    let consistencyPercent: Int
    let primaryCountryCode: String
    let primaryCountryName: String
    let primaryExitIP: String
}

enum FlowViewMode: String, CaseIterable, Identifiable {
    case detail
    case summary

    var id: String { rawValue }
    var title: String {
        switch self {
        case .detail: return "明细"
        case .summary: return "汇总"
        }
    }
}

enum FlowGroupDimension: String, CaseIterable, Identifiable {
    case process
    case target
    case exitIP
    case path

    var id: String { rawValue }
    var title: String {
        switch self {
        case .process: return "按进程"
        case .target: return "按访问目标"
        case .exitIP: return "按出口 IP"
        case .path: return "按路径"
        }
    }
}

struct FlowGroupSubItem: Identifiable, Equatable {
    let id: String
    let label: String
    let exitIP: String
    let exitCountryCode: String
    let exitCountryName: String
    let pathKind: RoutePathKind
    let count: Int
    let bytes: UInt64
    let latestTime: String
    let isAlert: Bool
    let isSplit: Bool

    var formattedBytes: String {
        AppStore.formatByteCount(bytes)
    }
}

struct FlowGroupSummary: Identifiable, Equatable {
    let id: String
    let title: String
    let subtitle: String
    let primaryExitIP: String
    let primaryCountryCode: String
    let primaryCountryName: String
    let uniqueExitCount: Int
    let hasDirect: Bool
    let hasSplit: Bool
    let flowCount: Int
    let percentage: Int
    let totalBytes: UInt64
    let latestTime: String
    let drillSearch: String?
    let drillPathFilter: FlowPathFilter?
    let subItems: [FlowGroupSubItem]

    var formattedBytes: String {
        AppStore.formatByteCount(totalBytes)
    }
}

@MainActor
@Observable
final class AppStore {
    // Core Monitoring & Daemon State
    var isMonitoring: Bool = true {
        didSet {
            onMenuBarStateDidChange?()
            if !suppressIPCWrite && daemonConnected {
                daemonClient.send(IPCRequest(
                    id: UUID().uuidString,
                    method: "set_monitoring",
                    enabled: isMonitoring
                ))
            }
        }
    }
    var daemonConnected: Bool = false {
        didSet { onMenuBarStateDidChange?() }
    }
    var isStartingDaemon: Bool = false
    var daemonErrorMessage: String? = nil
    var liveStatus: DaemonStatusPayload? = nil

    var isProbing: Bool = false
    var probeToast: String? = nil

    // Proxy Guard (Phase 2: Fail-Closed Gateway + Kernel Lock)
    var isProbingGuard: Bool = false
    var guardToast: String? = nil
    var guardErrorMessage: String? = nil
    private var pendingGuardRequestID: String? = nil
    private var didHandleLaunchRestore: Bool = false

    // Clash Verge 联动与 15 秒安全回滚状态
    var clashInfo: ClashInspectResult? = nil
    var isLoadingClash: Bool = false
    var isApplyingClashAction: Bool = false
    var clashActionToast: String? = nil
    var clashActionIsError: Bool = false
    var selfCheckResult: SelfCheckResult? = nil
    var isRunningSelfCheck: Bool = false
    var ipQuality: IPQualityReport? = nil
    var isCheckingIPQuality: Bool = false
    var rollbackCountdown: Int = 0
    var rollbackReason: String = ""

    private var pendingClashInspectID: String? = nil
    private var pendingClashActionID: String? = nil
    private var pendingSelfCheckID: String? = nil
    private var pendingIPQualityID: String? = nil
    private var pendingRollbackID: String? = nil
    private var rollbackTimerTask: Task<Void, Never>? = nil

    // Standalone Ruleset Updater
    var isUpdatingRuleset: Bool = false
    var rulesetToast: String? = nil
    var rulesetError: String? = nil
    private var pendingRulesetRequestID: String? = nil

    private enum PersistKey {
        static let restoreGuardOnLaunch = "flowtap.guard.restoreOnLaunch"
        static let restoreSystemProxy = "flowtap.guard.restoreSystemProxy"
        static let restoreShellEnv = "flowtap.guard.restoreShellEnv"
        static let restoreAITun = "flowtap.guard.restoreAITun"
    }

    // Navigation & Filtering
    var activeTab: DashboardTab = .overview
    var selectedScopeID: String = "all" {
        didSet { onMenuBarStateDidChange?() }
    }
    var flowFilter: FlowPathFilter = .all
    var flowViewMode: FlowViewMode = .detail
    var flowGroupDimension: FlowGroupDimension = .process
    var searchText: String = ""
    var selectedFlowID: String?
    var flowSinceDate: Date? = nil {
        didSet { onMenuBarStateDidChange?() }
    }

    // Appearance & Display Preferences
    var uiStyle: UIStyle = .appleNative
    var appearance: AppearancePreference = .dark {
        didSet { onAppearanceDidChange?(appearance) }
    }
    var menuBarFormat: MenuBarFormat = .dotCode {
        didSet { onMenuBarStateDidChange?() }
    }

    // AI Providers (Unified isolation unit for monitoring & proxy guard) + Exclusions
    var providers: [AIProvider] = []
    var ignoredDomains: [DomainRule] = []
    var ignoredProcesses: [DomainRule] = []
    var flows: [FlowRecord] = []

    // Undo support for accidental 1-click domain ignore
    struct IgnoredUndoState: Equatable {
        let ruleID: String
        let pattern: String
        let removedFlows: [FlowRecord]
    }
    var recentIgnoreUndo: IgnoredUndoState? = nil
    private var undoDismissTask: Task<Void, Never>? = nil

    // Callbacks wired by AppDelegate
    var onMenuBarStateDidChange: (() -> Void)?
    var onAppearanceDidChange: ((AppearancePreference) -> Void)?
    var onOpenMainWindow: (() -> Void)?

    private let daemonClient = DaemonClient()
    private var suppressIPCWrite = false
    private var hasReceivedLiveSnapshot = false

    init() {
        loadDefaultPreviewData()
        selectedFlowID = flows.first?.id

        daemonClient.start(
            onStateChange: { [weak self] st in
                guard let self else { return }
                let wasConnected = self.daemonConnected
                self.daemonConnected = (st == .connected)
                if self.daemonConnected {
                    self.daemonErrorMessage = nil
                    self.isStartingDaemon = false
                } else if wasConnected {
                    // Daemon stopped; keep last observed live state cleanly
                    self.liveStatus = nil
                }
            },
            onEvent: { [weak self] ev in
                self?.handleDaemonEvent(ev)
            }
        )
    }

    func shutdown() {
        rollbackTimerTask?.cancel()
        let defaults = UserDefaults.standard
        let currentGuard = liveStatus?.guardStatus
        let wasGuardEnabled = currentGuard?.enabled ?? false
        let wasSystemProxy = currentGuard?.systemProxy ?? false
        let wasAITun = currentGuard?.aiTunEnabled ?? false
        let keepBlocking = currentGuard?.keepBlockingOnQuit ?? false
        let wasShellEnv = GuardLauncher.isShellEnvEnabled
        let port = currentGuard?.parsedPort ?? 18900

        // 若用户在高级设置中开启了“退出后保持阻断 AI 流量”，则保持后台防护运行不自动关闭。
        if keepBlocking && wasGuardEnabled {
            daemonClient.stop()
            return
        }

        // 记住退出前的防护状态以便下次启动自动恢复，同时退出时 100% 还原系统 PAC、AI 轻 TUN 与 ~/.zshrc。
        if wasGuardEnabled || wasShellEnv {
            defaults.set(wasGuardEnabled, forKey: PersistKey.restoreGuardOnLaunch)
            defaults.set(wasSystemProxy, forKey: PersistKey.restoreSystemProxy)
            defaults.set(wasShellEnv, forKey: PersistKey.restoreShellEnv)
            defaults.set(wasAITun, forKey: PersistKey.restoreAITun)
        } else {
            defaults.set(false, forKey: PersistKey.restoreGuardOnLaunch)
            defaults.set(false, forKey: PersistKey.restoreSystemProxy)
            defaults.set(false, forKey: PersistKey.restoreShellEnv)
            defaults.set(false, forKey: PersistKey.restoreAITun)
        }

        if wasShellEnv {
            _ = GuardLauncher.setShellEnvEnabled(false, listenPort: port)
        }

        if wasGuardEnabled, let g = currentGuard {
            let offCfg = GuardConfig(
                enabled: false,
                listenPort: g.parsedPort,
                upstreamAddr: g.upstreamAddr,
                fallbackProxy: g.fallbackProxy ?? "",
                allowedCountries: g.allowedCountries,
                allowedIps: g.effectiveAllowedIPs,
                failClosed: g.failClosed,
                strictFailClosed: g.strictFailClosed ?? true,
                keepBlockingOnQuit: false,
                onlyAllowedHosts: g.onlyAllowedHosts,
                systemProxy: false,
                integrationMode: g.integrationMode ?? "auto",
                aiTunEnabled: false,
                clashTargetNode: g.clashTargetNode ?? ""
            )
            let req = IPCRequest(
                id: "shutdown-" + UUID().uuidString,
                method: "update_guard",
                guardConfig: offCfg
            )
            _ = daemonClient.sendSync(req, timeoutMs: 1800)
        }

        daemonClient.stop()
    }

    // MARK: - Daemon Event Handling

    private func handleDaemonEvent(_ ev: IPCEvent) {
        switch ev.type {
        case "snapshot":
            hasReceivedLiveSnapshot = true
            if let st = ev.status {
                applyDaemonStatus(st)
            }
            if let liveProviders = ev.providers {
                providers = liveProviders
            }
            if let liveIgnored = ev.ignoredDomains {
                ignoredDomains = liveIgnored
            }
            if let liveIgnoredProcs = ev.ignoredProcesses {
                ignoredProcesses = liveIgnoredProcs
            }
            flows = ev.flows ?? []
            if selectedFlowID == nil || !flows.contains(where: { $0.id == selectedFlowID }) {
                selectedFlowID = flows.first?.id
            }
            onMenuBarStateDidChange?()

        case "status":
            if let st = ev.status {
                applyDaemonStatus(st)
            }
            onMenuBarStateDidChange?()

        case "flow":
            guard let flow = ev.flow else { return }
            if !hasReceivedLiveSnapshot {
                hasReceivedLiveSnapshot = true
                flows = []
            }
            if let existingIdx = flows.firstIndex(where: { $0.id == flow.id }) {
                flows.remove(at: existingIdx)
            }
            flows.insert(flow, at: 0)
            if flows.count > 500 {
                flows.removeLast(flows.count - 500)
            }
            if selectedFlowID == nil {
                selectedFlowID = flow.id
            }
            // 触发 macOS 原生救命通知（拦截成功 / 监控态直连泄露预警）
            let pName = providerName(for: flow.appRuleID)
            if flow.pathKind == .blocked {
                NotificationManager.shared.notifyBlocked(
                    providerID: flow.appRuleID,
                    providerName: pName,
                    domain: flow.targetDomain,
                    reason: flow.blockReason ?? flow.commandLine
                )
            } else if flow.pathKind == .direct {
                NotificationManager.shared.notifyDirectLeak(
                    providerID: flow.appRuleID,
                    providerName: pName,
                    processName: flow.processName,
                    domain: flow.targetDomain,
                    countryName: flow.exitCountryName
                )
            }
            onMenuBarStateDidChange?()

        case "ack":
            if let id = ev.id, id == pendingGuardRequestID {
                pendingGuardRequestID = nil
                if ev.ok == false {
                    guardErrorMessage = ev.error ?? "更新防护配置失败"
                } else {
                    guardErrorMessage = nil
                }
            }
            if let id = ev.id, id == pendingClashInspectID {
                pendingClashInspectID = nil
                isLoadingClash = false
                if let info = ev.clash {
                    clashInfo = info
                }
            }
            if let id = ev.id, id == pendingClashActionID {
                pendingClashActionID = nil
                isApplyingClashAction = false
                if let info = ev.clash {
                    clashInfo = info
                }
                if ev.ok == false {
                    clashActionIsError = true
                    clashActionToast = ev.error ?? "操作失败"
                } else {
                    clashActionIsError = false
                    let msg = ev.message ?? "已生效"
                    clashActionToast = msg
                    // 正常成功提示 2.5 秒后自动淡出，保持主屏干净
                    Task {
                        try? await Task.sleep(for: .milliseconds(2500))
                        if !self.clashActionIsError && self.clashActionToast == msg {
                            self.clashActionToast = nil
                        }
                    }
                }
            }
            if let id = ev.id, id == pendingSelfCheckID {
                pendingSelfCheckID = nil
                isRunningSelfCheck = false
                if let sc = ev.selfCheck {
                    selfCheckResult = sc
                }
            }
            if let id = ev.id, id == pendingIPQualityID {
                pendingIPQualityID = nil
                isCheckingIPQuality = false
                if let rep = ev.ipQuality {
                    ipQuality = rep
                }
            }
            if let id = ev.id, id == pendingRollbackID {
                pendingRollbackID = nil
                rollbackTimerTask?.cancel()
                rollbackCountdown = 0
                rollbackReason = ""
                if ev.ok == false {
                    guardErrorMessage = ev.error ?? "回滚失败"
                } else {
                    clashActionIsError = false
                    clashActionToast = ev.message ?? "已自动回滚到上一次稳定网络配置"
                }
            }
            if let id = ev.id, id == pendingRulesetRequestID {
                pendingRulesetRequestID = nil
                isUpdatingRuleset = false
                if ev.ok == false {
                    rulesetError = ev.error ?? "更新规则名单失败"
                    rulesetToast = nil
                } else {
                    rulesetError = nil
                    rulesetToast = (ev.message?.isEmpty == false) ? ev.message : "规则名单已更新"
                    Task {
                        try? await Task.sleep(for: .seconds(4))
                        if !self.isUpdatingRuleset { self.rulesetToast = nil }
                    }
                }
            }

        default:
            break
        }
    }

    private func applyDaemonStatus(_ st: DaemonStatusPayload) {
        liveStatus = st
        if let q = st.ipQuality {
            ipQuality = q
        }
        if !didHandleLaunchRestore {
            didHandleLaunchRestore = true
            let defaults = UserDefaults.standard
            let port = st.guardStatus?.parsedPort ?? 18900
            let shouldRestoreGuard = defaults.bool(forKey: PersistKey.restoreGuardOnLaunch)
            let shouldRestoreSysProxy = defaults.bool(forKey: PersistKey.restoreSystemProxy)
            let shouldRestoreShell = defaults.bool(forKey: PersistKey.restoreShellEnv)
            let shouldRestoreAITun = defaults.bool(forKey: PersistKey.restoreAITun)

            if shouldRestoreGuard || shouldRestoreShell {
                defaults.set(false, forKey: PersistKey.restoreGuardOnLaunch)
                defaults.set(false, forKey: PersistKey.restoreSystemProxy)
                defaults.set(false, forKey: PersistKey.restoreShellEnv)
                defaults.set(false, forKey: PersistKey.restoreAITun)

                if shouldRestoreShell {
                    _ = GuardLauncher.setShellEnvEnabled(true, listenPort: port)
                }
                if shouldRestoreGuard,
                   let g = st.guardStatus,
                   !g.enabled,
                   !g.upstreamAddr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    let onCfg = GuardConfig(
                        enabled: true,
                        listenPort: g.parsedPort,
                        upstreamAddr: g.upstreamAddr,
                        fallbackProxy: g.fallbackProxy ?? "",
                        allowedCountries: g.allowedCountries,
                        allowedIps: g.effectiveAllowedIPs,
                        failClosed: g.failClosed,
                        strictFailClosed: g.strictFailClosed ?? true,
                        keepBlockingOnQuit: g.keepBlockingOnQuit ?? false,
                        onlyAllowedHosts: g.onlyAllowedHosts,
                        systemProxy: shouldRestoreSysProxy,
                        integrationMode: g.integrationMode ?? "auto",
                        aiTunEnabled: shouldRestoreAITun,
                        clashTargetNode: g.clashTargetNode ?? ""
                    )
                    updateGuardConfig(onCfg)
                }
            } else {
                GuardLauncher.refreshShellEnvIfNeeded(listenPort: port)
            }
            refreshClashInfo()
        }
        if let capErr = st.captureError, !capErr.isEmpty {
            daemonErrorMessage = capErr
        } else {
            daemonErrorMessage = nil
        }
        suppressIPCWrite = true
        isMonitoring = st.monitoring
        suppressIPCWrite = false
        if isProbing {
            isProbing = false
            probeToast = "已更新"
            Task {
                try? await Task.sleep(for: .milliseconds(1200))
                if !self.isProbing { self.probeToast = nil }
            }
        }
        if isProbingGuard {
            isProbingGuard = false
            guardToast = "已校验"
            Task {
                try? await Task.sleep(for: .milliseconds(1400))
                if !self.isProbingGuard { self.guardToast = nil }
            }
        }
    }

    // MARK: - Computed Scope Options & Summaries

    func scopeOptions(palette: FlowTapPalette) -> [ScopeDropdownOption] {
        var opts: [ScopeDropdownOption] = []

        let allSum = summary(for: "all")
        let allMeta: String
        if allSum.totalFlows == 0 {
            allMeta = daemonConnected ? "等待流量" : "0 出口"
        } else {
            allMeta = "\(allSum.uniqueExitCount) 出口"
        }
        opts.append(
            ScopeDropdownOption(
                id: "all",
                label: "全部服务",
                shortMeta: allMeta,
                dotColor: allSum.directCount > 0 ? palette.red : (allSum.uniqueExitCount > 1 ? palette.amber : palette.green),
                isAlert: allSum.directCount > 0
            )
        )

        var listedIDs = Set<String>(["all"])

        for provider in providers where provider.enabled {
            listedIDs.insert(provider.id)
            opts.append(makeScopeOption(id: provider.id, name: provider.name, palette: palette))
        }

        // Fallback for any historical flow carrying an unlisted provider ID
        for f in activeFlows where !listedIDs.contains(f.appRuleID) && !f.appRuleID.isEmpty {
            listedIDs.insert(f.appRuleID)
            opts.append(makeScopeOption(id: f.appRuleID, name: f.appRuleID, palette: palette))
        }
        return opts
    }

    private func makeScopeOption(id: String, name: String, palette: FlowTapPalette) -> ScopeDropdownOption {
        let sum = summary(for: id)
        let meta: String
        let dot: Color
        if sum.directCount > 0 {
            meta = "\(sum.directCount) 直连"
            dot = palette.red
        } else if sum.uniqueExitCount > 1 {
            let countries = Array(NSOrderedSet(array: sum.distribution.map(\.countryName))) as? [String] ?? []
            meta = countries.prefix(2).joined(separator: " / ")
            dot = palette.amber
        } else if sum.totalFlows > 0 {
            meta = "单一\(sum.heroCountryName)"
            dot = palette.green
        } else {
            meta = "待捕获"
            dot = palette.mutedText
        }

        return ScopeDropdownOption(
            id: id,
            label: name,
            shortMeta: meta,
            dotColor: dot,
            isAlert: sum.directCount > 0
        )
    }

    var currentSummary: ScopeExitSummary {
        summary(for: selectedScopeID)
    }

    func summary(for scopeID: String) -> ScopeExitSummary {
        let scoped = flowsForScope(scopeID)
        let scopeTitle: String = {
            if scopeID == "all" { return "全部服务" }
            if let p = providers.first(where: { $0.id == scopeID }) { return p.name }
            return scopeID
        }()

        // When live daemon is connected and we have probed exit IP even before first matched flow,
        // prefer active System Proxy exit if enabled, otherwise TUN/system default exit (never idle proxy ports).
        guard !scoped.isEmpty else {
            if let probe = liveStatus?.probe {
                let candidate: (ProbeExitInfo, String)? = {
                    if probe.systemProxyEnabled == true, !probe.proxyExit.ip.isEmpty {
                        let node = probe.proxyExit.nodeName.isEmpty
                            ? (probe.detectedProxy.isEmpty ? "本地代理" : "本地代理 · \(probe.detectedProxy)")
                            : "Clash · \(probe.proxyExit.nodeName)"
                        return (probe.proxyExit, node)
                    }
                    if let tun = probe.tunExit, !tun.ip.isEmpty {
                        let node = tun.nodeName.isEmpty ? "系统默认出口" : "Clash · \(tun.nodeName)"
                        return (tun, node)
                    }
                    if !probe.directExit.ip.isEmpty {
                        return (probe.directExit, "本机直连")
                    }
                    if !probe.proxyExit.ip.isEmpty {
                        let node = probe.proxyExit.nodeName.isEmpty ? "本地代理" : "Clash · \(probe.proxyExit.nodeName)"
                        return (probe.proxyExit, node)
                    }
                    return nil
                }()

                if let (p, nodeStr) = candidate {
                    let cc = p.countryCode.isEmpty ? "US" : p.countryCode
                    let cn = CountryCatalog.chineseName(for: cc)
                    let sub = [cn, p.city, p.asn].filter { !$0.isEmpty }.joined(separator: " · ")
                    return ScopeExitSummary(
                        scopeID: scopeID,
                        scopeTitle: scopeTitle,
                        heroIP: p.ip,
                        heroCountryCode: cc,
                        heroCountryName: cn,
                        heroSubtitle: sub,
                        heroPopSubtitle: "\(cn) · \(nodeStr)",
                        heroTag: "实时探测",
                        heroIsWarning: false,
                        heroIsAlert: false,
                        latencyMs: p.latencyMs,
                        heroNode: nodeStr,
                        consistencyPercent: 100,
                        uniqueExitCount: 0,
                        directCount: 0,
                        totalFlows: 0,
                        directLeakIP: nil,
                        directLeakCountry: nil,
                        distribution: []
                    )
                }
            }

            return ScopeExitSummary(
                scopeID: scopeID,
                scopeTitle: scopeTitle,
                heroIP: "—",
                heroCountryCode: "US",
                heroCountryName: "暂无流量",
                heroSubtitle: "等待该目标产生网络连接",
                heroPopSubtitle: "等待网络连接",
                heroTag: "待捕获",
                heroIsWarning: false,
                heroIsAlert: false,
                latencyMs: 0,
                heroNode: "—",
                consistencyPercent: 100,
                uniqueExitCount: 0,
                directCount: 0,
                totalFlows: 0,
                directLeakIP: nil,
                directLeakCountry: nil,
                distribution: []
            )
        }

        let total = scoped.count
        let grouped = Dictionary(grouping: scoped, by: { "\($0.exitIP)|\($0.pathKind == .direct ? "direct" : "proxy")" })

        let sortedGroups = grouped.values.sorted { lhs, rhs in
            if lhs.count != rhs.count { return lhs.count > rhs.count }
            return (lhs.first?.timestamp ?? .distantPast) > (rhs.first?.timestamp ?? .distantPast)
        }

        let primaryRecords = sortedGroups.first!
        let primarySample = primaryRecords.first!
        let primaryCount = primaryRecords.count
        let consistency = Int((Double(primaryCount) / Double(total) * 100.0).rounded())

        let directRecords = scoped.filter { $0.pathKind == .direct }
        let directCount = directRecords.count
        let leakSample = directRecords.first

        let globalMainCC = activeFlows.first(where: { $0.pathKind != .direct })?.exitCountryCode ?? primarySample.exitCountryCode

        let distribution: [ExitDistributionItem] = sortedGroups.map { group in
            let s = group.first!
            let pct = max(1, Int((Double(group.count) / Double(total) * 100.0).rounded()))
            let isSplit = (s.pathKind != .direct) && (s.exitCountryCode != globalMainCC)
            let tag: String
            if s.pathKind == .direct {
                let leakDomains = Array(Set(group.map { $0.targetDomain.split(separator: ".").first.map(String.init) ?? $0.targetDomain })).sorted()
                tag = leakDomains.isEmpty ? "直连" : "直连（\(leakDomains.prefix(2).joined(separator: " / "))）"
            } else {
                tag = "\(s.pathKind.label) · \(s.exitNode)"
            }
            return ExitDistributionItem(
                id: "\(s.exitIP)-\(s.pathKind == .direct ? "direct" : "proxy")",
                ip: s.exitIP,
                countryCode: s.exitCountryCode,
                countryName: s.exitCountryName,
                city: s.exitCity,
                asn: s.exitASN,
                nodeLabel: tag,
                latencyMs: s.latencyMs,
                pathKind: s.pathKind,
                count: group.count,
                percentage: pct,
                isSplit: isSplit
            )
        }

        let heroIsAlert = primarySample.pathKind == .direct
        let heroIsWarning = !heroIsAlert && (primarySample.exitCountryCode != globalMainCC)
        let heroTag: String
        if heroIsAlert {
            heroTag = "直连主出口"
        } else if heroIsWarning {
            heroTag = "异地主出口"
        } else if distribution.count == 1 {
            heroTag = "单一出口"
        } else {
            heroTag = "主出口"
        }

        let heroSub = [primarySample.exitCountryName, primarySample.exitCity, primarySample.exitASN]
            .filter { !$0.isEmpty }
            .joined(separator: " · ")

        let nodeDisplay = primarySample.pathKind == .direct
            ? "本机直连"
            : (primarySample.exitNode.isEmpty ? primarySample.pathKind.label : primarySample.exitNode)
        let popSub = "\(primarySample.exitCountryName) · \(nodeDisplay)"

        return ScopeExitSummary(
            scopeID: scopeID,
            scopeTitle: scopeTitle,
            heroIP: primarySample.exitIP,
            heroCountryCode: primarySample.exitCountryCode,
            heroCountryName: primarySample.exitCountryName,
            heroSubtitle: heroSub,
            heroPopSubtitle: popSub,
            heroTag: heroTag,
            heroIsWarning: heroIsWarning,
            heroIsAlert: heroIsAlert,
            latencyMs: primarySample.latencyMs,
            heroNode: nodeDisplay,
            consistencyPercent: consistency,
            uniqueExitCount: distribution.count,
            directCount: directCount,
            totalFlows: total,
            directLeakIP: leakSample?.exitIP,
            directLeakCountry: leakSample?.exitCountryName,
            distribution: distribution
        )
    }

    var activeFlows: [FlowRecord] {
        guard let since = flowSinceDate else { return flows }
        return flows.filter { $0.timestamp >= since }
    }

    var hiddenOlderFlowsCount: Int {
        max(0, flows.count - activeFlows.count)
    }

    var formattedFlowSinceTime: String? {
        guard let since = flowSinceDate else { return nil }
        return Self.sinceTimeFormatter.string(from: since)
    }

    private static let sinceTimeFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        return df
    }()

    func startFreshTimerFromNow() {
        flowSinceDate = Date()
        selectedFlowID = filteredFlows.first?.id
    }

    func startFreshTimerFrom(flow: FlowRecord) {
        flowSinceDate = flow.timestamp
        selectedFlowID = flow.id
    }

    func resetFlowTimerFilter() {
        flowSinceDate = nil
        if selectedFlowID == nil {
            selectedFlowID = filteredFlows.first?.id
        }
    }

    func flowsForScope(_ scopeID: String) -> [FlowRecord] {
        if scopeID == "all" { return activeFlows }
        return activeFlows.filter { $0.appRuleID == scopeID }
    }

    var filteredFlows: [FlowRecord] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return flowsForScope(selectedScopeID).filter { f in
            switch flowFilter {
            case .all: break
            case .proxy: if f.pathKind == .direct || f.pathKind == .blocked { return false }
            case .direct: if f.pathKind != .direct { return false }
            case .blocked: if f.pathKind != .blocked { return false }
            }
            if !q.isEmpty {
                let hay = "\(f.processName) \(f.targetDomain) \(f.exitIP) \(f.exitCountryName) \(f.targetIP) \(f.blockReason ?? "") \(providerName(for: f.appRuleID))".lowercased()
                if !hay.contains(q) { return false }
            }
            return true
        }
    }

    var totalBlockedFlowCount: Int {
        let liveBlocked = Int(guardStatus?.blockedCount ?? 0)
        let recorded = activeFlows.filter { $0.pathKind == .blocked }.count
        return max(liveBlocked, recorded)
    }

    /// 统计单个 AI 服务的出口一致性、直连与拦截次数，用于防封总览档案卡。
    func providerSafetySummary(for providerID: String) -> ProviderSafetyCardSummary {
        let scoped = flowsForScope(providerID)
        let blocked = scoped.filter { $0.pathKind == .blocked }.count
        let nonBlocked = scoped.filter { $0.pathKind != .blocked }
        let direct = nonBlocked.filter { $0.pathKind == .direct }.count

        guard !nonBlocked.isEmpty else {
            return ProviderSafetyCardSummary(
                providerID: providerID,
                totalFlows: scoped.count,
                blockedCount: blocked,
                directCount: 0,
                uniqueExitCount: 0,
                consistencyPercent: 100,
                primaryCountryCode: "",
                primaryCountryName: "",
                primaryExitIP: ""
            )
        }

        let grouped = Dictionary(grouping: nonBlocked, by: { "\($0.exitIP)|\($0.pathKind == .direct ? "direct" : "proxy")" })
        let sorted = grouped.values.sorted { lhs, rhs in
            if lhs.count != rhs.count { return lhs.count > rhs.count }
            return (lhs.first?.timestamp ?? .distantPast) > (rhs.first?.timestamp ?? .distantPast)
        }
        let primary = sorted.first!.first!
        let pct = Int((Double(sorted.first!.count) / Double(nonBlocked.count) * 100.0).rounded())
        return ProviderSafetyCardSummary(
            providerID: providerID,
            totalFlows: scoped.count,
            blockedCount: blocked,
            directCount: direct,
            uniqueExitCount: grouped.count,
            consistencyPercent: pct,
            primaryCountryCode: primary.exitCountryCode,
            primaryCountryName: primary.exitCountryName,
            primaryExitIP: primary.exitIP
        )
    }

    var groupedFlows: [FlowGroupSummary] {
        let source = filteredFlows
        guard !source.isEmpty else { return [] }
        let total = source.count
        let heroCC = currentSummary.heroCountryCode

        let buckets = Dictionary(grouping: source) { f -> String in
            switch flowGroupDimension {
            case .process: return f.processName
            case .target:  return f.targetDomain
            case .exitIP:  return f.exitIP
            case .path:    return f.pathKind.rawValue
            }
        }

        let summaries: [FlowGroupSummary] = buckets.map { key, items in
            let sortedItems = items.sorted { $0.timestamp > $1.timestamp }
            let newest = sortedItems.first!
            let totalBytes = items.reduce(UInt64(0)) { $0 + $1.bytesTransferred }
            let pct = max(1, Int((Double(items.count) / Double(total) * 100.0).rounded()))

            // Primary exit IP inside this group (most frequent)
            let exitCounts = Dictionary(grouping: items, by: \.exitIP)
            let primaryExitItems = exitCounts.values.max { lhs, rhs in
                if lhs.count != rhs.count { return lhs.count < rhs.count }
                return (lhs.first?.timestamp ?? .distantPast) < (rhs.first?.timestamp ?? .distantPast)
            } ?? items
            let primaryExitSample = primaryExitItems.first!
            let uniqueExitCount = exitCounts.count
            let hasDirect = items.contains { $0.pathKind == .direct }
            let hasSplit = uniqueExitCount > 1 || items.contains { $0.pathKind != .direct && $0.exitCountryCode != heroCC }

            let title: String
            let subtitle: String
            let drillSearch: String?
            let drillPathFilter: FlowPathFilter?

            let providerNames = Array(NSOrderedSet(array: sortedItems.map { providerName(for: $0.appRuleID) })) as? [String] ?? []
            let providerStr = providerNames.prefix(2).joined(separator: " / ")

            switch flowGroupDimension {
            case .process:
                title = key
                let targetCount = Set(items.map(\.targetDomain)).count
                let pidCount = Set(items.map(\.pid)).count
                subtitle = "\(providerStr) · \(targetCount) 个目标 · \(pidCount) 个 PID"
                drillSearch = key
                drillPathFilter = nil

            case .target:
                title = key
                let procs = Array(NSOrderedSet(array: sortedItems.map(\.processName))) as? [String] ?? []
                let procPreview = procs.prefix(3).joined(separator: ", ") + (procs.count > 3 ? " 等 \(procs.count) 个进程" : "")
                subtitle = "\(providerStr) · \(procPreview)"
                drillSearch = key
                drillPathFilter = nil

            case .exitIP:
                title = key
                let procs = Array(NSOrderedSet(array: sortedItems.map(\.processName))) as? [String] ?? []
                let targetCount = Set(items.map(\.targetDomain)).count
                subtitle = "\(primaryExitSample.exitCountryName) · \(procs.count) 个进程 · \(targetCount) 个目标"
                drillSearch = key
                drillPathFilter = nil

            case .path:
                let kind = RoutePathKind(rawValue: key) ?? .proxy
                title = kind.label
                let procs = Array(NSOrderedSet(array: sortedItems.map(\.processName))) as? [String] ?? []
                subtitle = "\(providerStr) · \(procs.prefix(3).joined(separator: ", "))\(procs.count > 3 ? " 等 \(procs.count) 个进程" : "")"
                drillSearch = nil
                drillPathFilter = (kind == .direct) ? .direct : (kind == .blocked ? .blocked : (kind == .proxy ? .proxy : nil))
            }

            // Build diagnostic sub-items for inline drill-down
            let subBuckets = Dictionary(grouping: items) { f -> String in
                switch flowGroupDimension {
                case .process: return "\(f.pid)|\(f.exitIP)|\(f.pathKind.rawValue)"
                case .target:  return "\(f.processName)|\(f.exitIP)|\(f.pathKind.rawValue)"
                case .exitIP:  return "\(f.processName)|\(f.targetDomain)|\(f.pathKind.rawValue)"
                case .path:    return "\(f.processName)|\(f.exitIP)|\(f.targetDomain)"
                }
            }

            let subItems: [FlowGroupSubItem] = subBuckets.map { subKey, subList in
                let newestSub = subList.max(by: { $0.timestamp < $1.timestamp })!
                let subBytes = subList.reduce(UInt64(0)) { $0 + $1.bytesTransferred }
                let label: String
                switch flowGroupDimension {
                case .process:
                    let doms = Array(NSOrderedSet(array: subList.map(\.targetDomain))) as? [String] ?? []
                    let domPreview = doms.prefix(2).joined(separator: ", ")
                    label = "PID \(String(newestSub.pid)) · \(domPreview)"
                case .target:
                    label = "\(newestSub.processName)（PID \(String(newestSub.pid))）"
                case .exitIP:
                    label = "\(newestSub.processName) → \(newestSub.targetDomain)"
                case .path:
                    label = "\(newestSub.processName) → \(newestSub.targetDomain)"
                }
                let isDirect = newestSub.pathKind == .direct
                let isSplit = !isDirect && newestSub.exitCountryCode != heroCC
                return FlowGroupSubItem(
                    id: subKey,
                    label: label,
                    exitIP: newestSub.exitIP,
                    exitCountryCode: newestSub.exitCountryCode,
                    exitCountryName: newestSub.exitCountryName,
                    pathKind: newestSub.pathKind,
                    count: subList.count,
                    bytes: subBytes,
                    latestTime: newestSub.formattedTime,
                    isAlert: isDirect,
                    isSplit: isSplit
                )
            }
            .sorted { lhs, rhs in
                if lhs.isAlert != rhs.isAlert { return lhs.isAlert }
                if lhs.isSplit != rhs.isSplit { return lhs.isSplit }
                if lhs.count != rhs.count { return lhs.count > rhs.count }
                return lhs.bytes > rhs.bytes
            }

            return FlowGroupSummary(
                id: "\(flowGroupDimension.rawValue):\(key)",
                title: title,
                subtitle: subtitle,
                primaryExitIP: primaryExitSample.exitIP,
                primaryCountryCode: primaryExitSample.exitCountryCode,
                primaryCountryName: primaryExitSample.exitCountryName,
                uniqueExitCount: uniqueExitCount,
                hasDirect: hasDirect,
                hasSplit: hasSplit,
                flowCount: items.count,
                percentage: pct,
                totalBytes: totalBytes,
                latestTime: newest.formattedTime,
                drillSearch: drillSearch,
                drillPathFilter: drillPathFilter,
                subItems: subItems
            )
        }

        return summaries.sorted { lhs, rhs in
            if lhs.flowCount != rhs.flowCount { return lhs.flowCount > rhs.flowCount }
            if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
            return lhs.title < rhs.title
        }
    }

    nonisolated static func formatByteCount(_ bytes: UInt64) -> String {
        if bytes >= 1_048_576 {
            return String(format: "%.1f MB", Double(bytes) / 1_048_576.0)
        } else if bytes >= 1024 {
            let kb = Double(bytes) / 1024.0
            return kb >= 100 ? String(format: "%.0f KB", kb) : String(format: "%.1f KB", kb)
        }
        return "\(bytes) B"
    }

    var recentPopoverFlows: [FlowRecord] {
        Array(flowsForScope(selectedScopeID).prefix(4))
    }

    var totalRulesCount: Int {
        providers.filter(\.enabled).count
    }

    func providerName(for id: String) -> String {
        if let p = providers.first(where: { $0.id == id }) {
            return p.name
        }
        return id.isEmpty ? "—" : id
    }

    var guardStatus: GuardStatus? {
        liveStatus?.guardStatus
    }

    func updateGuardConfig(_ cfg: GuardConfig) {
        guardErrorMessage = nil
        guard daemonConnected else {
            guardErrorMessage = "请先启用后台引擎 flowtapd 后再开启防护网关"
            return
        }
        let reqID = UUID().uuidString
        pendingGuardRequestID = reqID
        daemonClient.send(IPCRequest(
            id: reqID,
            method: "update_guard",
            guardConfig: cfg
        ))
    }

    func probeGuardNow() {
        guard !isProbingGuard else { return }
        guard daemonConnected else {
            guardErrorMessage = "后台引擎未连接"
            return
        }
        guardErrorMessage = nil
        isProbingGuard = true
        guardToast = "校验中…"
        daemonClient.send(IPCRequest(id: UUID().uuidString, method: "probe_guard"))
        Task {
            try? await Task.sleep(for: .seconds(6))
            if self.isProbingGuard {
                self.isProbingGuard = false
                self.guardToast = nil
            }
        }
    }

    // MARK: - Clash Verge 一键联动与 15 秒断网自动回滚保护

    func refreshClashInfo() {
        guard daemonConnected else { return }
        isLoadingClash = true
        let reqID = "clash-inspect-" + UUID().uuidString
        pendingClashInspectID = reqID
        daemonClient.send(IPCRequest(id: reqID, method: "clash_inspect"))
    }

    func applyClashLink(targetNode: String, dedicatedPort: Int = 17890) {
        guard daemonConnected else {
            clashActionIsError = true
            clashActionToast = "请先启动后台引擎 flowtapd"
            return
        }
        isApplyingClashAction = true
        clashActionToast = nil
        clashActionIsError = false
        let reqID = "clash-link-" + UUID().uuidString
        pendingClashActionID = reqID
        daemonClient.send(IPCRequest(
            id: reqID,
            method: "clash_apply_link",
            targetNode: targetNode,
            dedicatedPort: dedicatedPort
        ))
    }

    func removeClashLink() {
        guard daemonConnected else { return }
        isApplyingClashAction = true
        clashActionToast = nil
        clashActionIsError = false
        let reqID = "clash-unlink-" + UUID().uuidString
        pendingClashActionID = reqID
        daemonClient.send(IPCRequest(id: reqID, method: "clash_remove_link"))
    }

    func runSelfCheck() {
        guard daemonConnected else { return }
        isRunningSelfCheck = true
        selfCheckResult = nil
        let reqID = "selfcheck-" + UUID().uuidString
        pendingSelfCheckID = reqID
        daemonClient.send(IPCRequest(id: reqID, method: "self_check"))
    }

    func checkIPQuality(force: Bool = false) {
        guard daemonConnected else { return }
        isCheckingIPQuality = true
        let reqID = "ipq-" + UUID().uuidString
        pendingIPQualityID = reqID
        daemonClient.send(IPCRequest(id: reqID, method: "ip_quality", force: force))
    }

    /// 切换网络接管模式后启动 15 秒安全倒计时并自动双探针校验；超时未确认将自动回滚，防止断网失控。
    func startSafeRollbackGuard(reason: String) {
        rollbackTimerTask?.cancel()
        rollbackReason = reason
        rollbackCountdown = 15
        runSelfCheck()

        rollbackTimerTask = Task { [weak self] in
            for remaining in stride(from: 14, through: 0, by: -1) {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled, let self else { return }
                if remaining == 0 {
                    // 若普通外网连通性已确认正常，停止倒计时并保留；若未确认或不通，自动回滚！
                    if let sc = self.selfCheckResult, sc.generalOk && sc.aiOk {
                        self.rollbackCountdown = 0
                        self.rollbackReason = ""
                    } else {
                        self.rollbackNow()
                    }
                    return
                }
                self.rollbackCountdown = remaining
            }
        }
    }

    func confirmKeepNetworkChanges() {
        rollbackTimerTask?.cancel()
        rollbackCountdown = 0
        rollbackReason = ""
    }

    func rollbackNow() {
        rollbackTimerTask?.cancel()
        rollbackCountdown = 0
        rollbackReason = ""
        guard daemonConnected else { return }
        let reqID = "rollback-" + UUID().uuidString
        pendingRollbackID = reqID
        daemonClient.send(IPCRequest(id: reqID, method: "rollback"))
    }

    // MARK: - Actions

    func startDaemonPrivileged() {
        guard !isStartingDaemon else { return }
        isStartingDaemon = true
        daemonErrorMessage = nil
        Task {
            let res = await DaemonLauncher.startPrivileged()
            switch res {
            case .success:
                // Wait briefly for socket to appear; DaemonClient auto-connect loop will pick it up
                try? await Task.sleep(for: .seconds(3))
                if !self.daemonConnected {
                    self.isStartingDaemon = false
                }
            case .failure(let err):
                self.isStartingDaemon = false
                self.daemonErrorMessage = err.localizedDescription
            }
        }
    }

    func stopDaemonPrivileged() {
        Task {
            _ = await DaemonLauncher.stopPrivileged()
            self.daemonConnected = false
            self.liveStatus = nil
        }
    }

    func triggerProbeRefresh() {
        guard !isProbing else { return }
        isProbing = true
        probeToast = "探测中…"
        if daemonConnected {
            daemonClient.send(IPCRequest(id: UUID().uuidString, method: "probe_now"))
            Task {
                try? await Task.sleep(for: .seconds(6))
                if self.isProbing {
                    self.isProbing = false
                    self.probeToast = nil
                }
            }
        } else {
            Task {
                try? await Task.sleep(for: .milliseconds(420))
                isProbing = false
                probeToast = "已更新"
                onMenuBarStateDidChange?()
                try? await Task.sleep(for: .milliseconds(1200))
                if !isProbing { probeToast = nil }
            }
        }
    }

    func clearFlows() {
        if daemonConnected {
            daemonClient.send(IPCRequest(id: UUID().uuidString, method: "clear_flows"))
        }
        flows = []
        selectedFlowID = nil
        onMenuBarStateDidChange?()
    }

    private func pushProvidersToDaemon() {
        guard daemonConnected else { return }
        daemonClient.send(IPCRequest(
            id: UUID().uuidString,
            method: "update_providers",
            providers: providers,
            ignoredDomains: ignoredDomains,
            ignoredProcesses: ignoredProcesses
        ))
    }

    func updateRulesetNow() {
        guard !isUpdatingRuleset else { return }
        guard daemonConnected else {
            rulesetError = "后台引擎未连接"
            return
        }
        rulesetError = nil
        rulesetToast = nil
        isUpdatingRuleset = true
        let reqID = "ruleset-" + UUID().uuidString
        pendingRulesetRequestID = reqID
        daemonClient.send(IPCRequest(id: reqID, method: "update_ruleset"))
        Task {
            try? await Task.sleep(for: .seconds(15))
            if self.pendingRulesetRequestID == reqID {
                self.pendingRulesetRequestID = nil
                self.isUpdatingRuleset = false
                self.rulesetError = "拉取超时，请检查网络连接"
            }
        }
    }

    func toggleProviderEnabled(_ id: String) {
        if let idx = providers.firstIndex(where: { $0.id == id }) {
            providers[idx].enabled.toggle()
            if !providers[idx].enabled && selectedScopeID == id {
                selectedScopeID = "all"
            }
            pushProvidersToDaemon()
        }
    }

    func toggleProviderGuard(_ id: String) {
        if let idx = providers.firstIndex(where: { $0.id == id }) {
            providers[idx].guardEnabled.toggle()
            pushProvidersToDaemon()
        }
    }

    func setProviderUpstream(_ id: String, upstream: String) {
        if let idx = providers.firstIndex(where: { $0.id == id }) {
            let trimmed = upstream.trimmingCharacters(in: .whitespacesAndNewlines)
            providers[idx].upstreamAddr = trimmed.isEmpty ? nil : trimmed
            pushProvidersToDaemon()
        }
    }

    func addProvider(name: String, domains: [String]) {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else { return }
        let cleanedDoms = domains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }
        guard !cleanedDoms.isEmpty else { return }

        let idBase = trimmedName.lowercased()
            .replacingOccurrences(of: " ", with: "-")
            .filter { $0.isLetter || $0.isNumber || $0 == "-" }
        let id = (idBase.isEmpty || providers.contains(where: { $0.id == idBase }))
            ? UUID().uuidString.lowercased()
            : idBase

        providers.append(AIProvider(
            id: id,
            name: trimmedName,
            domains: Array(NSOrderedSet(array: cleanedDoms)) as? [String] ?? cleanedDoms,
            enabled: true,
            guardEnabled: true,
            upstreamAddr: nil
        ))
        pushProvidersToDaemon()
    }

    func removeProvider(_ id: String) {
        providers.removeAll { $0.id == id }
        if selectedScopeID == id {
            selectedScopeID = "all"
        }
        pushProvidersToDaemon()
    }

    func addDomain(to providerID: String, pattern: String) {
        let cleaned = pattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !cleaned.isEmpty,
              let idx = providers.firstIndex(where: { $0.id == providerID }) else { return }
        if !providers[idx].domains.contains(cleaned) {
            providers[idx].domains.append(cleaned)
            pushProvidersToDaemon()
        }
    }

    func removeDomain(from providerID: String, pattern: String) {
        guard let idx = providers.firstIndex(where: { $0.id == providerID }) else { return }
        providers[idx].domains.removeAll { $0 == pattern }
        pushProvidersToDaemon()
    }

    func addIgnoredDomain(_ pattern: String) {
        let cleaned = pattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !cleaned.isEmpty else { return }

        let ruleID: String
        if let existing = ignoredDomains.first(where: { $0.pattern == cleaned }) {
            ruleID = existing.id
        } else {
            ruleID = UUID().uuidString.lowercased()
            ignoredDomains.append(DomainRule(id: ruleID, pattern: cleaned, enabled: true))
        }

        // Capture pruned flows so 1-click Undo restores them immediately
        let removed = flows.filter { Self.domainMatchesPattern($0.targetDomain, pattern: cleaned) }
        flows.removeAll { Self.domainMatchesPattern($0.targetDomain, pattern: cleaned) }
        if let sel = selectedFlowID, !flows.contains(where: { $0.id == sel }) {
            selectedFlowID = flows.first?.id
        }

        recentIgnoreUndo = IgnoredUndoState(ruleID: ruleID, pattern: cleaned, removedFlows: removed)
        undoDismissTask?.cancel()
        undoDismissTask = Task {
            try? await Task.sleep(for: .seconds(6))
            if !Task.isCancelled && self.recentIgnoreUndo?.ruleID == ruleID {
                self.recentIgnoreUndo = nil
            }
        }

        onMenuBarStateDidChange?()
        pushProvidersToDaemon()
    }

    func undoRecentIgnore() {
        guard let state = recentIgnoreUndo else { return }
        undoDismissTask?.cancel()
        recentIgnoreUndo = nil

        ignoredDomains.removeAll { $0.id == state.ruleID || $0.pattern == state.pattern }
        var merged = flows
        let existingIDs = Set(merged.map(\.id))
        for f in state.removedFlows where !existingIDs.contains(f.id) {
            merged.append(f)
        }
        merged.sort { $0.timestamp > $1.timestamp }
        flows = merged
        if selectedFlowID == nil {
            selectedFlowID = flows.first?.id
        }

        onMenuBarStateDidChange?()
        pushProvidersToDaemon()
    }

    func removeIgnoredDomain(_ id: String) {
        if recentIgnoreUndo?.ruleID == id {
            undoRecentIgnore()
            return
        }
        ignoredDomains.removeAll { $0.id == id }
        pushProvidersToDaemon()
    }

    func clearAllIgnoredDomains() {
        undoDismissTask?.cancel()
        recentIgnoreUndo = nil
        ignoredDomains.removeAll()
        pushProvidersToDaemon()
    }

    func addIgnoredProcess(_ pattern: String) {
        let cleaned = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return }
        let lower = cleaned.lowercased()
        if !ignoredProcesses.contains(where: { $0.pattern.lowercased() == lower }) {
            ignoredProcesses.append(DomainRule(id: UUID().uuidString.lowercased(), pattern: cleaned, enabled: true))
        }
        flows.removeAll { Self.processMatchesPattern($0.processName, pattern: cleaned) }
        if let sel = selectedFlowID, !flows.contains(where: { $0.id == sel }) {
            selectedFlowID = flows.first?.id
        }
        onMenuBarStateDidChange?()
        pushProvidersToDaemon()
    }

    func removeIgnoredProcess(_ id: String) {
        ignoredProcesses.removeAll { $0.id == id }
        pushProvidersToDaemon()
    }

    func clearAllIgnoredProcesses() {
        ignoredProcesses.removeAll()
        pushProvidersToDaemon()
    }

    private static func processMatchesPattern(_ procName: String, pattern: String) -> Bool {
        let n = procName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let p = pattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if p.contains("*") {
            let escaped = NSRegularExpression.escapedPattern(for: p).replacingOccurrences(of: "\\*", with: ".*")
            return n.range(of: "^" + escaped + "$", options: .regularExpression) != nil
        }
        return n == p
    }

    private static func domainMatchesPattern(_ domain: String, pattern: String) -> Bool {
        let d = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        let p = pattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        if p.hasPrefix("*.") {
            let suffix = String(p.dropFirst(2))
            return d == suffix || d.hasSuffix("." + suffix)
        }
        return d == p
    }

    func exportFilteredFlowsCSV() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.nameFieldStringValue = "flowtap-flows.csv"
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }

        var lines = ["时间,进程,PID,访问目标,目标IP,出口IP,出口国家,路径,节点,字节数,命令行"]
        for f in filteredFlows {
            let escapedCmd = f.commandLine.replacingOccurrences(of: "\"", with: "\"\"")
            lines.append("\(f.formattedTime),\(f.processName),\(f.pid),\(f.targetDomain),\(f.targetEndpoint),\(f.exitIP),\(f.exitCountryName),\(f.pathKind.label),\(f.exitNode),\(f.bytesTransferred),\"\(escapedCmd)\"")
        }
        try? lines.joined(separator: "\n").write(to: url, atomically: true, encoding: .utf8)
    }

    // MARK: - Default Preview Dataset (Shown only before live flowtapd connects)

    private func loadDefaultPreviewData() {
        providers = [
            AIProvider(id: "claude", name: "Claude", domains: ["*.anthropic.com", "*.claude.ai", "*.claude.com", "*.claudeusercontent.com", "statsig.anthropic.com"]),
            AIProvider(id: "openai", name: "OpenAI", domains: ["*.openai.com", "*.chatgpt.com", "*.oaistatic.com", "*.oaiusercontent.com"]),
            AIProvider(
                id: "gemini",
                name: "Gemini",
                domains: [
                    "*.gemini.google.com",
                    "aistudio.google.com",
                    "generativelanguage.googleapis.com",
                    "aiplatform.googleapis.com",
                    "aicode.googleapis.com",
                    "daily-cloudcode-pa.googleapis.com",
                    "cloudcode-pa.googleapis.com",
                    "jetski-webchannel.googleapis.com",
                    "oauth2.googleapis.com"
                ]
            )
        ]

        let now = Date()
        func ago(_ sec: TimeInterval) -> Date { now.addingTimeInterval(-sec) }

        flows = [
            FlowRecord(id: "f1", timestamp: ago(8), appRuleID: "claude", processName: "claude", pid: 48210, commandLine: "node ~/.local/share/claude-code/cli.js", targetDomain: "api.anthropic.com", targetIP: "160.79.104.10", targetPort: 443, exitIP: "198.51.100.42", exitCountryCode: "US", exitCity: "Washington", exitASN: "AS64512", exitNode: "出口锁", latencyMs: 46, pathKind: .proxy, bytesTransferred: 145_408),
            FlowRecord(id: "f2", timestamp: ago(14), appRuleID: "openai", processName: "pi", pid: 52110, commandLine: "pi chat --model gpt-5", targetDomain: "api.openai.com", targetIP: "172.66.0.243", targetPort: 443, exitIP: "198.51.100.42", exitCountryCode: "US", exitCity: "Washington", exitASN: "AS64512", exitNode: "出口锁", latencyMs: 49, pathKind: .proxy, bytesTransferred: 82_120),
            FlowRecord(id: "f3", timestamp: ago(22), appRuleID: "gemini", processName: "agy", pid: 31105, commandLine: "/Applications/Antigravity.app", targetDomain: "daily-cloudcode-pa.googleapis.com", targetIP: "142.250.71.106", targetPort: 443, exitIP: "198.51.100.42", exitCountryCode: "US", exitCity: "Washington", exitASN: "AS64512", exitNode: "出口锁", latencyMs: 52, pathKind: .proxy, bytesTransferred: 319_488),
            FlowRecord(id: "f4", timestamp: ago(31), appRuleID: "claude", processName: "Chrome", pid: 19302, commandLine: "/Applications/Google Chrome.app", targetDomain: "claude.ai", targetIP: "104.18.42.19", targetPort: 443, exitIP: "198.51.100.42", exitCountryCode: "US", exitCity: "Washington", exitASN: "AS64512", exitNode: "出口锁", latencyMs: 45, pathKind: .proxy, bytesTransferred: 91_136)
        ]
    }
}
