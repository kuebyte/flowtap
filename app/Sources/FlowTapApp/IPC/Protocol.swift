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

struct AIProvider: Identifiable, Codable, Hashable, Sendable {
    let id: String
    var name: String
    var domains: [String]
    var enabled: Bool
    var guardEnabled: Bool
    var upstreamAddr: String?

    init(
        id: String,
        name: String,
        domains: [String],
        enabled: Bool = true,
        guardEnabled: Bool = true,
        upstreamAddr: String? = nil
    ) {
        self.id = id
        self.name = name
        self.domains = domains
        self.enabled = enabled
        self.guardEnabled = guardEnabled
        self.upstreamAddr = upstreamAddr
    }

    enum CodingKeys: String, CodingKey {
        case id, name, domains, enabled, guardEnabled, upstreamAddr
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        domains = try c.decodeIfPresent([String].self, forKey: .domains) ?? []
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        guardEnabled = try c.decodeIfPresent(Bool.self, forKey: .guardEnabled) ?? true
        upstreamAddr = try c.decodeIfPresent(String.self, forKey: .upstreamAddr)
    }

    var trimmedUpstream: String {
        (upstreamAddr ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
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

struct GuardConfig: Codable, Equatable, Sendable {
    var enabled: Bool
    var listenPort: Int
    var upstreamAddr: String
    var fallbackProxy: String
    var allowedCountries: [String]
    var failClosed: Bool
    var onlyAllowedHosts: Bool
    var systemProxy: Bool

    static let defaultValue = GuardConfig(
        enabled: false,
        listenPort: 18900,
        upstreamAddr: "",
        fallbackProxy: "",
        allowedCountries: [],
        failClosed: true,
        onlyAllowedHosts: false,
        systemProxy: false
    )
}

struct GuardStatus: Codable, Equatable, Sendable {
    let enabled: Bool
    let listening: Bool
    let listenAddr: String
    let listenError: String?
    let upstreamAddr: String
    let fallbackProxy: String?
    let allowedCountries: [String]
    let failClosed: Bool
    let onlyAllowedHosts: Bool
    let systemProxy: Bool?
    let systemProxyActive: Bool?
    let systemProxyError: String?
    let healthy: Bool
    let state: String
    let trippedReason: String?
    let upstreamExit: ProbeExitInfo
    let providerExits: [String: ProbeExitInfo]?
    let forwardedCount: UInt64
    let passthroughCount: UInt64?
    let blockedCount: UInt64
    let lastBlockedTarget: String?
    let lastBlockedReason: String?

    var parsedPort: Int {
        if let lastColon = listenAddr.lastIndex(of: ":"),
           let p = Int(listenAddr[listenAddr.index(after: lastColon)...]),
           p > 0 {
            return p
        }
        return 18900
    }
}

struct DaemonStatusPayload: Codable, Equatable, Sendable {
    let monitoring: Bool
    let geoipReady: Bool
    let captureError: String?
    let rulesetVersion: String?
    let rulesetUrl: String?
    let probe: ProbeSnapshot
    let guardStatus: GuardStatus?

    enum CodingKeys: String, CodingKey {
        case monitoring, geoipReady, captureError, rulesetVersion, rulesetUrl, probe
        case guardStatus = "guard"
    }
}

struct IPCRequest: Codable, Sendable {
    let id: String
    let method: String
    var enabled: Bool? = nil
    var providers: [AIProvider]? = nil
    var ignoredDomains: [DomainRule]? = nil
    var ignoredProcesses: [DomainRule]? = nil
    var guardConfig: GuardConfig? = nil
    var rulesetUrl: String? = nil

    enum CodingKeys: String, CodingKey {
        case id, method, enabled, providers, ignoredDomains, ignoredProcesses, rulesetUrl
        case guardConfig = "guard"
    }
}

struct IPCEvent: Codable, Sendable {
    let type: String
    let id: String?
    let ok: Bool?
    let message: String?
    let error: String?
    let status: DaemonStatusPayload?
    let flow: FlowRecord?
    let flows: [FlowRecord]?
    let providers: [AIProvider]?
    let ignoredDomains: [DomainRule]?
    let ignoredProcesses: [DomainRule]?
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
