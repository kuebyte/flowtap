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
    // Core Monitoring State
    var isMonitoring: Bool = true {
        didSet { onMenuBarStateDidChange?() }
    }
    var daemonConnected: Bool = false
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
    var flows: [FlowRecord] = []

    // Callbacks wired by AppDelegate
    var onMenuBarStateDidChange: (() -> Void)?
    var onAppearanceDidChange: ((AppearancePreference) -> Void)?
    var onOpenMainWindow: (() -> Void)?

    private let daemonClient = DaemonClient()

    init() {
        loadDefaultPreviewData()
        selectedFlowID = flows.first?.id

        daemonClient.onStateChange = { [weak self] st in
            self?.daemonConnected = (st == .connected)
        }
        daemonClient.onFlowEvent = { [weak self] flow in
            guard let self, self.isMonitoring else { return }
            self.flows.insert(flow, at: 0)
            if self.flows.count > 500 {
                self.flows.removeLast(self.flows.count - 500)
            }
            self.onMenuBarStateDidChange?()
        }
        daemonClient.connectIfAvailable()
    }

    // MARK: - Computed Scope Options & Summaries

    func scopeOptions(palette: FlowTapPalette) -> [ScopeDropdownOption] {
        var opts: [ScopeDropdownOption] = []

        let allSum = summary(for: "all")
        opts.append(
            ScopeDropdownOption(
                id: "all",
                label: "全部监听目标",
                shortMeta: "\(allSum.uniqueExitCount) 出口",
                dotColor: allSum.directCount > 0 ? palette.red : (allSum.uniqueExitCount > 1 ? palette.amber : palette.green),
                isAlert: allSum.directCount > 0
            )
        )

        for rule in appRules where rule.enabled {
            let sum = summary(for: rule.id)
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

            opts.append(
                ScopeDropdownOption(
                    id: rule.id,
                    label: rule.name,
                    shortMeta: meta,
                    dotColor: dot,
                    isAlert: sum.directCount > 0
                )
            )
        }
        return opts
    }

    var currentSummary: ScopeExitSummary {
        summary(for: selectedScopeID)
    }

    func summary(for scopeID: String) -> ScopeExitSummary {
        let scoped = flowsForScope(scopeID)
        let scopeTitle = scopeID == "all"
            ? "全部监听目标"
            : (appRules.first(where: { $0.id == scopeID })?.name ?? scopeID)

        guard !scoped.isEmpty else {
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

        // Determine primary (most frequent) exit IP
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

        // Global reference country (for detecting cross-country split when viewing a specific app)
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
                id: "\(s.exitIP)-\(s.pathKind.rawValue)",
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

        let popSub = "\(primarySample.exitCountryName) · \(primarySample.pathKind == .direct ? "直连" : "Clash \(primarySample.exitNode)")"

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
            heroNode: primarySample.pathKind == .direct ? "本机直连" : "Clash · \(primarySample.exitNode)",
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

    func triggerProbeRefresh() {
        guard !isProbing else { return }
        isProbing = true
        probeToast = "探测中…"
        Task {
            try? await Task.sleep(for: .milliseconds(420))
            isProbing = false
            probeToast = "已更新"
            onMenuBarStateDidChange?()
            try? await Task.sleep(for: .milliseconds(1200))
            if !isProbing {
                probeToast = nil
            }
        }
    }

    func toggleAppRule(_ id: String) {
        if let idx = appRules.firstIndex(where: { $0.id == id }) {
            appRules[idx].enabled.toggle()
            if !appRules[idx].enabled && selectedScopeID == id {
                selectedScopeID = "all"
            }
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
    }

    func removeAppRule(_ id: String) {
        appRules.removeAll { $0.id == id }
        if selectedScopeID == id {
            selectedScopeID = "all"
        }
    }

    func addDomainRule(_ pattern: String) {
        let cleaned = pattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !cleaned.isEmpty else { return }
        if domainRules.contains(where: { $0.pattern == cleaned }) { return }
        domainRules.append(DomainRule(id: UUID().uuidString.lowercased(), pattern: cleaned, enabled: true))
    }

    func removeDomainRule(_ id: String) {
        domainRules.removeAll { $0.id == id }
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

    // MARK: - Realistic Preview Dataset (Matches v8 Prototype Exactly)

    private func loadDefaultPreviewData() {
        appRules = [
            MonitoredAppRule(
                id: "claude-cli",
                name: "Claude Code CLI",
                matchKind: .commandKeyword,
                pattern: "claude",
                includeChildren: true,
                enabled: true
            ),
            MonitoredAppRule(
                id: "claude-app",
                name: "Claude.app",
                matchKind: .bundlePath,
                pattern: "/Applications/Claude.app",
                includeChildren: true,
                enabled: true
            ),
            MonitoredAppRule(
                id: "chrome",
                name: "Chrome（域名命中）",
                matchKind: .domainOnly,
                pattern: "/Applications/Google Chrome.app",
                includeChildren: false,
                enabled: true
            )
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

        // 24 realistic records: 17 claude-cli (15 US + 2 CN direct), 5 claude-app (3 JP + 2 US), 2 chrome (2 US)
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

        // Additional claude-cli US proxy records to match exact 19 US / 3 JP / 2 CN (79% / 13% / 8%) ratios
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
