import SwiftUI
import AppKit
import UniformTypeIdentifiers

enum DashboardTab: String, CaseIterable, Identifiable {
    case exit
    case flows
    case rules
    case proxy

    var id: String { rawValue }
    var title: String {
        switch self {
        case .exit: return "出口 IP"
        case .flows: return "实时流量"
        case .rules: return "监听目标"
        case .proxy: return "住宅代理"
        }
    }
}

enum FlowPathFilter: String, CaseIterable, Identifiable {
    case all
    case proxy
    case direct

    var id: String { rawValue }
    var title: String {
        switch self {
        case .all: return "全部"
        case .proxy: return "代理"
        case .direct: return "仅直连"
        }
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

    // Navigation & Filtering
    var activeTab: DashboardTab = .exit
    var selectedScopeID: String = "all" {
        didSet { onMenuBarStateDidChange?() }
    }
    var flowFilter: FlowPathFilter = .all
    var searchText: String = ""
    var selectedFlowID: String?

    // Appearance & Display Preferences
    var uiStyle: UIStyle = .appleNative
    var appearance: AppearancePreference = .dark {
        didSet { onAppearanceDidChange?(appearance) }
    }
    var menuBarFormat: MenuBarFormat = .dotCode {
        didSet { onMenuBarStateDidChange?() }
    }

    // Monitored Rules & Captured Flows
    var appRules: [MonitoredAppRule] = []
    var domainRules: [DomainRule] = []
    var ignoredDomains: [DomainRule] = []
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
            if let liveApps = ev.appRules {
                appRules = liveApps
            }
            if let liveDomains = ev.domainRules {
                domainRules = liveDomains
            }
            if let liveIgnored = ev.ignoredDomains {
                ignoredDomains = liveIgnored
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
            onMenuBarStateDidChange?()

        default:
            break
        }
    }

    private func applyDaemonStatus(_ st: DaemonStatusPayload) {
        liveStatus = st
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
                label: "全部监听目标",
                shortMeta: allMeta,
                dotColor: allSum.directCount > 0 ? palette.red : (allSum.uniqueExitCount > 1 ? palette.amber : palette.green),
                isAlert: allSum.directCount > 0
            )
        )

        var listedIDs = Set<String>(["all"])

        for rule in appRules where rule.enabled {
            listedIDs.insert(rule.id)
            opts.append(makeScopeOption(id: rule.id, name: rule.name, palette: palette))
        }

        // Also surface any dynamic domain-matched apps (e.g., "domain:safari" or "domain:curl")
        for f in flows where !listedIDs.contains(f.appRuleID) {
            listedIDs.insert(f.appRuleID)
            let label = f.appRuleID.hasPrefix("domain:") ? "\(f.processName)（域名命中）" : f.processName
            opts.append(makeScopeOption(id: f.appRuleID, name: label, palette: palette))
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
            if scopeID == "all" { return "全部监听目标" }
            if let r = appRules.first(where: { $0.id == scopeID }) { return r.name }
            if let f = flows.first(where: { $0.appRuleID == scopeID }) { return "\(f.processName)（域名命中）" }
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

        let globalMainCC = flows.first(where: { $0.pathKind != .direct })?.exitCountryCode ?? primarySample.exitCountryCode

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

    func flowsForScope(_ scopeID: String) -> [FlowRecord] {
        if scopeID == "all" { return flows }
        return flows.filter { $0.appRuleID == scopeID }
    }

    var filteredFlows: [FlowRecord] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return flowsForScope(selectedScopeID).filter { f in
            switch flowFilter {
            case .all: break
            case .proxy: if f.pathKind == .direct { return false }
            case .direct: if f.pathKind != .direct { return false }
            }
            if !q.isEmpty {
                let hay = "\(f.processName) \(f.targetDomain) \(f.exitIP) \(f.exitCountryName) \(f.targetIP)".lowercased()
                if !hay.contains(q) { return false }
            }
            return true
        }
    }

    var recentPopoverFlows: [FlowRecord] {
        Array(flowsForScope(selectedScopeID).prefix(4))
    }

    var totalRulesCount: Int {
        appRules.filter(\.enabled).count + domainRules.filter(\.enabled).count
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

    private func pushRulesToDaemon() {
        guard daemonConnected else { return }
        daemonClient.send(IPCRequest(
            id: UUID().uuidString,
            method: "update_rules",
            appRules: appRules,
            domainRules: domainRules,
            ignoredDomains: ignoredDomains
        ))
    }

    func toggleAppScopeMode(_ id: String) {
        if let idx = appRules.firstIndex(where: { $0.id == id }) {
            let nextScoped = !appRules[idx].isDomainScoped
            appRules[idx].onlyMatchedDomains = nextScoped
            if !nextScoped && appRules[idx].matchKind == .domainOnly {
                appRules[idx].matchKind = appRules[idx].pattern.hasPrefix("/") ? .bundlePath : .commandKeyword
            }
            pushRulesToDaemon()
        }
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
        pushRulesToDaemon()
    }

    func undoRecentIgnore() {
        guard let state = recentIgnoreUndo else { return }
        undoDismissTask?.cancel()
        recentIgnoreUndo = nil

        ignoredDomains.removeAll { $0.id == state.ruleID || $0.pattern == state.pattern }
        // Restore removed flows cleanly in timestamp-descending order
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
        pushRulesToDaemon()
    }

    func removeIgnoredDomain(_ id: String) {
        if recentIgnoreUndo?.ruleID == id {
            undoRecentIgnore()
            return
        }
        ignoredDomains.removeAll { $0.id == id }
        pushRulesToDaemon()
    }

    func clearAllIgnoredDomains() {
        undoDismissTask?.cancel()
        recentIgnoreUndo = nil
        ignoredDomains.removeAll()
        pushRulesToDaemon()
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

    func toggleAppRule(_ id: String) {
        if let idx = appRules.firstIndex(where: { $0.id == id }) {
            appRules[idx].enabled.toggle()
            if !appRules[idx].enabled && selectedScopeID == id {
                selectedScopeID = "all"
            }
            pushRulesToDaemon()
        }
    }

    func addAppRule(name: String, kind: AppMatchKind, pattern: String, includeChildren: Bool = true) {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPattern = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty, !trimmedPattern.isEmpty else { return }
        if appRules.contains(where: { $0.pattern.lowercased() == trimmedPattern.lowercased() }) { return }
        let rule = MonitoredAppRule(
            id: UUID().uuidString.lowercased(),
            name: trimmedName,
            matchKind: kind,
            pattern: trimmedPattern,
            includeChildren: includeChildren,
            enabled: true
        )
        appRules.append(rule)
        pushRulesToDaemon()
    }

    func removeAppRule(_ id: String) {
        appRules.removeAll { $0.id == id }
        if selectedScopeID == id {
            selectedScopeID = "all"
        }
        pushRulesToDaemon()
    }

    func addDomainRule(_ pattern: String) {
        let cleaned = pattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !cleaned.isEmpty else { return }
        if domainRules.contains(where: { $0.pattern == cleaned }) { return }
        domainRules.append(DomainRule(id: UUID().uuidString.lowercased(), pattern: cleaned, enabled: true))
        pushRulesToDaemon()
    }

    func removeDomainRule(_ id: String) {
        domainRules.removeAll { $0.id == id }
        pushRulesToDaemon()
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
        appRules = [
            MonitoredAppRule(id: "claude-cli", name: "Claude Code CLI", matchKind: .commandKeyword, pattern: "claude", includeChildren: true, enabled: true),
            MonitoredAppRule(id: "claude-app", name: "Claude.app", matchKind: .bundlePath, pattern: "/Applications/Claude.app", includeChildren: true, enabled: true),
            MonitoredAppRule(id: "chrome", name: "Chrome（域名命中）", matchKind: .domainOnly, pattern: "/Applications/Google Chrome.app", includeChildren: false, enabled: true)
        ]
        domainRules = [
            DomainRule(id: "d1", pattern: "*.anthropic.com", enabled: true),
            DomainRule(id: "d2", pattern: "*.claude.ai", enabled: true),
            DomainRule(id: "d3", pattern: "*.claude.com", enabled: true),
            DomainRule(id: "d4", pattern: "*.claudeusercontent.com", enabled: true),
            DomainRule(id: "d5", pattern: "statsig.anthropic.com", enabled: true)
        ]

        let now = Date()
        func ago(_ sec: TimeInterval) -> Date { now.addingTimeInterval(-sec) }

        var seeded: [FlowRecord] = [
            FlowRecord(id: "f1", timestamp: ago(8), appRuleID: "claude-cli", processName: "claude", pid: 48210, commandLine: "node ~/.local/share/claude-code/cli.js", targetDomain: "api.anthropic.com", targetIP: "160.79.104.10", targetPort: 443, exitIP: "104.28.214.89", exitCountryCode: "US", exitCity: "San Jose", exitASN: "AS209242", exitNode: "美国-01", latencyMs: 46, pathKind: .proxy, bytesTransferred: 145_408),
            FlowRecord(id: "f2", timestamp: ago(11), appRuleID: "claude-cli", processName: "claude", pid: 48210, commandLine: "node ~/.local/share/claude-code/cli.js", targetDomain: "statsig.anthropic.com", targetIP: "34.120.88.21", targetPort: 443, exitIP: "203.0.113.25", exitCountryCode: "CN", exitCity: "Beijing", exitASN: "AS64514", exitNode: "直连", latencyMs: 18, pathKind: .direct, bytesTransferred: 18_432),
            FlowRecord(id: "f3", timestamp: ago(16), appRuleID: "chrome", processName: "Chrome", pid: 19302, commandLine: "/Applications/Google Chrome.app", targetDomain: "claude.ai", targetIP: "104.18.42.19", targetPort: 443, exitIP: "104.28.214.89", exitCountryCode: "US", exitCity: "San Jose", exitASN: "AS209242", exitNode: "美国-01", latencyMs: 44, pathKind: .tun, bytesTransferred: 91_136),
            FlowRecord(id: "f4", timestamp: ago(22), appRuleID: "claude-cli", processName: "claude", pid: 48210, commandLine: "node ~/.local/share/claude-code/cli.js", targetDomain: "sentry.io", targetIP: "34.117.186.192", targetPort: 443, exitIP: "203.0.113.25", exitCountryCode: "CN", exitCity: "Beijing", exitASN: "AS64514", exitNode: "直连", latencyMs: 21, pathKind: .direct, bytesTransferred: 6_553),
            FlowRecord(id: "f5", timestamp: ago(29), appRuleID: "claude-app", processName: "Claude", pid: 31105, commandLine: "/Applications/Claude.app/Contents/MacOS/Claude", targetDomain: "cdn.claudeusercontent.com", targetIP: "104.18.42.19", targetPort: 443, exitIP: "45.76.198.12", exitCountryCode: "JP", exitCity: "Tokyo", exitASN: "AS20473", exitNode: "日本-02", latencyMs: 62, pathKind: .proxy, bytesTransferred: 319_488),
            FlowRecord(id: "f6", timestamp: ago(36), appRuleID: "claude-app", processName: "Claude", pid: 31105, commandLine: "/Applications/Claude.app/Contents/MacOS/Claude", targetDomain: "api.claude.ai", targetIP: "160.79.104.10", targetPort: 443, exitIP: "104.28.214.89", exitCountryCode: "US", exitCity: "San Jose", exitASN: "AS209242", exitNode: "美国-01", latencyMs: 46, pathKind: .proxy, bytesTransferred: 57_344),
            FlowRecord(id: "f7", timestamp: ago(40), appRuleID: "claude-cli", processName: "claude", pid: 48210, commandLine: "node ~/.local/share/claude-code/cli.js", targetDomain: "platform.claude.com", targetIP: "13.225.78.91", targetPort: 443, exitIP: "104.28.214.89", exitCountryCode: "US", exitCity: "San Jose", exitASN: "AS209242", exitNode: "美国-01", latencyMs: 47, pathKind: .proxy, bytesTransferred: 24_576),
            FlowRecord(id: "f8", timestamp: ago(48), appRuleID: "chrome", processName: "Chrome", pid: 19302, commandLine: "/Applications/Google Chrome.app", targetDomain: "console.anthropic.com", targetIP: "160.79.104.10", targetPort: 443, exitIP: "104.28.214.89", exitCountryCode: "US", exitCity: "San Jose", exitASN: "AS209242", exitNode: "美国-01", latencyMs: 44, pathKind: .tun, bytesTransferred: 41_984),
            FlowRecord(id: "f9", timestamp: ago(61), appRuleID: "claude-app", processName: "Claude", pid: 31105, commandLine: "/Applications/Claude.app/Contents/MacOS/Claude", targetDomain: "assets.claude.ai", targetIP: "104.18.42.19", targetPort: 443, exitIP: "45.76.198.12", exitCountryCode: "JP", exitCity: "Tokyo", exitASN: "AS20473", exitNode: "日本-02", latencyMs: 63, pathKind: .proxy, bytesTransferred: 128_000),
            FlowRecord(id: "f10", timestamp: ago(74), appRuleID: "claude-app", processName: "Claude", pid: 31105, commandLine: "/Applications/Claude.app/Contents/MacOS/Claude", targetDomain: "a-cdn.claude.ai", targetIP: "104.18.43.19", targetPort: 443, exitIP: "45.76.198.12", exitCountryCode: "JP", exitCity: "Tokyo", exitASN: "AS20473", exitNode: "日本-02", latencyMs: 61, pathKind: .proxy, bytesTransferred: 64_512),
            FlowRecord(id: "f11", timestamp: ago(89), appRuleID: "claude-app", processName: "Claude", pid: 31105, commandLine: "/Applications/Claude.app/Contents/MacOS/Claude", targetDomain: "api.anthropic.com", targetIP: "160.79.104.10", targetPort: 443, exitIP: "104.28.214.89", exitCountryCode: "US", exitCity: "San Jose", exitASN: "AS209242", exitNode: "美国-01", latencyMs: 46, pathKind: .proxy, bytesTransferred: 88_064)
        ]

        let extraDomains = ["api.anthropic.com", "api.anthropic.com", "platform.claude.com", "api.anthropic.com", "docs.anthropic.com"]
        for i in 0..<13 {
            let domain = extraDomains[i % extraDomains.count]
            seeded.append(
                FlowRecord(
                    id: "fx\(i)",
                    timestamp: ago(Double(105 + i * 19)),
                    appRuleID: "claude-cli",
                    processName: "claude",
                    pid: 48210,
                    commandLine: "node ~/.local/share/claude-code/cli.js",
                    targetDomain: domain,
                    targetIP: "160.79.104.10",
                    targetPort: 443,
                    exitIP: "104.28.214.89",
                    exitCountryCode: "US",
                    exitCity: "San Jose",
                    exitASN: "AS209242",
                    exitNode: "美国-01",
                    latencyMs: 45 + (i % 4),
                    pathKind: .proxy,
                    bytesTransferred: UInt64(28_000 + (i * 11_300))
                )
            )
        }
        flows = seeded
    }
}
