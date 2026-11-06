import Foundation

// MARK: - Shared Domain Models (Aligned 1-to-1 with future Go flowtapd IPC)

enum RoutePathKind: String, Codable, Sendable {
    case proxy
    case tun
    case direct

    var label: String {
        switch self {
        case .proxy: return "代理"
        case .tun: return "TUN"
        case .direct: return "直连"
        }
    }
}

struct FlowRecord: Identifiable, Codable, Hashable, Sendable {
    let id: String
    let timestamp: Date
    let appRuleID: String
    let processName: String
    let pid: Int32
    let commandLine: String
    let targetDomain: String
    let targetIP: String
    let targetPort: UInt16
    let exitIP: String
    let exitCountryCode: String
    let exitCity: String
    let exitASN: String
    let exitNode: String
    let latencyMs: Int
    let pathKind: RoutePathKind
    let bytesTransferred: UInt64

    var exitCountryName: String {
        CountryCatalog.chineseName(for: exitCountryCode)
    }

    var formattedTime: String {
        Self.timeFormatter.string(from: timestamp)
    }

    var formattedBytes: String {
        if bytesTransferred >= 1_048_576 {
            return String(format: "%.1f MB", Double(bytesTransferred) / 1_048_576.0)
        } else if bytesTransferred >= 1024 {
            let kb = Double(bytesTransferred) / 1024.0
            return kb >= 100 ? String(format: "%.0f KB", kb) : String(format: "%.1f KB", kb)
        }
        return "\(bytesTransferred) B"
    }

    var targetEndpoint: String {
        "\(targetIP):\(targetPort)"
    }

    private static let timeFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        return df
    }()
}

enum AppMatchKind: String, Codable, Sendable {
    case bundlePath
    case commandKeyword
    case domainOnly
}

struct MonitoredAppRule: Identifiable, Codable, Hashable, Sendable {
    let id: String
    var name: String
    var matchKind: AppMatchKind
    var pattern: String
    var includeChildren: Bool
    var enabled: Bool

    var subtitle: String {
        switch matchKind {
        case .bundlePath:
            return pattern
        case .commandKeyword:
            return includeChildren ? "\(pattern) · 含子进程" : pattern
        case .domainOnly:
            return "按域名规则捕获"
        }
    }
}

struct DomainRule: Identifiable, Codable, Hashable, Sendable {
    let id: String
    var pattern: String
    var enabled: Bool
}

struct ExitDistributionItem: Identifiable, Equatable, Sendable {
    let id: String
    let ip: String
    let countryCode: String
    let countryName: String
    let city: String
    let asn: String
    let nodeLabel: String
    let latencyMs: Int
    let pathKind: RoutePathKind
    let count: Int
    let percentage: Int
    let isSplit: Bool

    var badgeText: String? {
        if pathKind == .direct { return "直连" }
        if isSplit { return "异地分叉" }
        return nil
    }
}

struct ScopeExitSummary: Equatable, Sendable {
    let scopeID: String
    let scopeTitle: String
    let heroIP: String
    let heroCountryCode: String
    let heroCountryName: String
    let heroSubtitle: String
    let heroPopSubtitle: String
    let heroTag: String
    let heroIsWarning: Bool
    let heroIsAlert: Bool
    let latencyMs: Int
    let heroNode: String
    let consistencyPercent: Int
    let uniqueExitCount: Int
    let directCount: Int
    let totalFlows: Int
    let directLeakIP: String?
    let directLeakCountry: String?
    let distribution: [ExitDistributionItem]
}

// MARK: - NDJSON IPC Wire Protocol (Ready for Phase 1 Go flowtapd)

struct IPCRequest: Codable, Sendable {
    let id: String
    let method: String
}

struct IPCEvent: Codable, Sendable {
    let type: String
    let flow: FlowRecord?
}
