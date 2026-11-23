import Foundation

// MARK: - Shared Domain Models (Aligned 1-to-1 with Go flowtapd IPC)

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
    var onlyMatchedDomains: Bool
    var enabled: Bool

    init(
        id: String,
        name: String,
        matchKind: AppMatchKind,
        pattern: String,
        includeChildren: Bool,
        onlyMatchedDomains: Bool = false,
        enabled: Bool
    ) {
        self.id = id
        self.name = name
        self.matchKind = matchKind
        self.pattern = pattern
        self.includeChildren = includeChildren
        self.onlyMatchedDomains = onlyMatchedDomains
        self.enabled = enabled
    }

    enum CodingKeys: String, CodingKey {
        case id, name, matchKind, pattern, includeChildren, onlyMatchedDomains, enabled
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        matchKind = try c.decode(AppMatchKind.self, forKey: .matchKind)
        pattern = try c.decode(String.self, forKey: .pattern)
        includeChildren = try c.decodeIfPresent(Bool.self, forKey: .includeChildren) ?? true
        onlyMatchedDomains = try c.decodeIfPresent(Bool.self, forKey: .onlyMatchedDomains) ?? (matchKind == .domainOnly)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
    }

    var isDomainScoped: Bool {
        matchKind == .domainOnly || onlyMatchedDomains
    }

    var subtitle: String {
        switch matchKind {
        case .bundlePath:
            return pattern
        case .commandKeyword:
            return includeChildren ? "\(pattern) · 含子进程" : pattern
        case .domainOnly:
            return pattern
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

// MARK: - NDJSON IPC Wire Protocol (Aligned 1-to-1 with Go core/internal/ipc)

struct ProbeExitInfo: Codable, Equatable, Sendable {
    let ip: String
    let countryCode: String
    let city: String
    let asn: String
    let nodeName: String
    let latencyMs: Int
    let probedAt: Date?
    let error: String?
}

struct ProbeSnapshot: Codable, Equatable, Sendable {
    let proxyExit: ProbeExitInfo
    let tunExit: ProbeExitInfo?
    let directExit: ProbeExitInfo
    let detectedProxy: String
    let systemProxyEnabled: Bool?
    let clashApi: String
    let clashActive: Bool
}

struct DaemonStatusPayload: Codable, Equatable, Sendable {
    let monitoring: Bool
    let geoipReady: Bool
    let captureError: String?
    let probe: ProbeSnapshot
}

struct IPCRequest: Codable, Sendable {
    let id: String
    let method: String
    var enabled: Bool? = nil
    var appRules: [MonitoredAppRule]? = nil
    var domainRules: [DomainRule]? = nil
    var ignoredDomains: [DomainRule]? = nil
}

struct IPCEvent: Codable, Sendable {
    let type: String
    let id: String?
    let ok: Bool?
    let error: String?
    let status: DaemonStatusPayload?
    let flow: FlowRecord?
    let flows: [FlowRecord]?
    let appRules: [MonitoredAppRule]?
    let domainRules: [DomainRule]?
    let ignoredDomains: [DomainRule]?
}

enum IPCJSONCodec {
    static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { dec in
            let container = try dec.singleValueContainer()
            let str = try container.decode(String.self)
            if let d = Self.fracFormatter.date(from: str) { return d }
            if let d = Self.plainFormatter.date(from: str) { return d }
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Invalid RFC3339 date: \(str)")
        }
        return decoder
    }

    static func makeEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }

    private nonisolated(unsafe) static let fracFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    private nonisolated(unsafe) static let plainFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()
}
