import Foundation
import Darwin

/// Manages local proxy auto-detection (Guard setup only), global terminal proxy
/// env block in `~/.zshrc`, and optional `flowtap-lock` CLI kernel-lock symlink.
enum GuardLauncher {
    private static let markerStart = "# >>> FlowTap Guard >>>"
    private static let markerEnd = "# <<< FlowTap Guard <<<"

    struct DetectedLocalProxy: Identifiable, Hashable, Sendable {
        var id: String { address }
        let address: String
        let label: String
        let note: String
        let recommended: Bool
    }

    struct DoctorFinding: Identifiable, Codable, Hashable, Sendable {
        var id: String { code }
        let severity: String
        let code: String
        let summary: String
        let detail: String?
    }

    struct DoctorRecommendation: Codable, Hashable, Sendable {
        let preset: String
        let upstream: String
        let fallback: String
        let countries: [String]
        let failClosed: Bool
        let systemProxy: Bool
        let shellEnv: Bool
        let reason: String
        let suggestedCommand: String
    }

    struct DoctorResult: Codable, Hashable, Sendable {
        let ok: Bool
        let healthy: Bool
        let findings: [DoctorFinding]
        let recommendation: DoctorRecommendation
    }

    struct SetupResult: Codable, Hashable, Sendable {
        let ok: Bool
        let preset: String?
        let shellChanged: Bool?
        let error: String?
    }

    // MARK: - Local Proxy Port Auto-Detection (Used ONLY in Proxy Guard setup)

    static func detectLocalProxies() async -> [DetectedLocalProxy] {
        let candidates: [(port: UInt16, addr: String, label: String, note: String, recommended: Bool)] = [
            (17890, "127.0.0.1:17890", "独立专线",    "锁死单节点，不随模式变化", true),
            (7897,  "127.0.0.1:7897",  "默认分流口",  "随 Clash 规则与节点切换", false),
            (7890,  "127.0.0.1:7890",  "默认分流口",  "随 Clash 规则与节点切换", false),
            (6152,  "127.0.0.1:6152",  "Surge 分流口", "本机 Surge 代理端口", false),
            (1087,  "127.0.0.1:1087",  "本地 HTTP",   "本机 HTTP 代理端口", false),
            (1080,  "socks5://127.0.0.1:1080", "SOCKS5", "本机 SOCKS5 代理端口", false)
        ]

        return await withTaskGroup(of: (Int, DetectedLocalProxy?).self) { group in
            for (idx, item) in candidates.enumerated() {
                group.addTask {
                    let open = isLoopbackPortOpen(port: item.port, timeoutMs: 120)
                    return (
                        idx,
                        open
                            ? DetectedLocalProxy(
                                address: item.addr,
                                label: item.label,
                                note: item.note,
                                recommended: item.recommended
                            )
                            : nil
                    )
                }
            }
            var found: [(Int, DetectedLocalProxy)] = []
            for await (idx, proxy) in group {
                if let proxy { found.append((idx, proxy)) }
            }
            return found.sorted { $0.0 < $1.0 }.map(\.1)
        }
    }

    // MARK: - Embedded Control CLI Bridge (Single Source of Truth for doctor / setup)

    static func runDoctor() async -> DoctorResult? {
        guard let daemon = bundledDaemonPath() else { return nil }
        return await runCTLCommand(executable: daemon, args: ["ctl", "doctor", "--json"]).flatMap { data in
            try? JSONDecoder().decode(DoctorResult.self, from: data)
        }
    }

    static func runRecommendedSetup() async -> Result<SetupResult, Error> {
        guard let daemon = bundledDaemonPath() else {
            return .failure(NSError(domain: "FlowTap", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "未找到内置 flowtapd，请从 FlowTap.app 运行"
            ]))
        }
        guard let data = await runCTLCommand(
            executable: daemon,
            args: ["ctl", "setup", "--preset", "auto", "--update-ruleset=false", "--json"]
        ) else {
            return .failure(NSError(domain: "FlowTap", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "执行推荐配置失败，请确认守护进程正常运行"
            ]))
        }
        guard let decoded = try? JSONDecoder().decode(SetupResult.self, from: data) else {
            return .failure(NSError(domain: "FlowTap", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "无法解析推荐配置返回结果"
            ]))
        }
        if !decoded.ok {
            return .failure(NSError(domain: "FlowTap", code: 4, userInfo: [
                NSLocalizedDescriptionKey: decoded.error ?? "推荐配置未能生效"
            ]))
        }
        return .success(decoded)
    }

    private static func runCTLCommand(executable: String, args: [String]) async -> Data? {
        await Task.detached(priority: .userInitiated) {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: executable)
            proc.arguments = args
            let outPipe = Pipe()
            let errPipe = Pipe()
            proc.standardOutput = outPipe
            proc.standardError = errPipe
            do {
                try proc.run()
            } catch {
                return nil
            }
            let data = outPipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            return data.isEmpty ? nil : data
        }.value
    }

    private static func isLoopbackPortOpen(port: UInt16, timeoutMs: Int32) -> Bool {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if res == 0 { return true }
        guard errno == EINPROGRESS else { return false }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pr = Darwin.poll(&pfd, 1, timeoutMs)
        guard pr > 0 else { return false }

        var soErr: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
        return soErr == 0
    }

    // MARK: - Global Shell Proxy Env (~/.zshrc) + CLI Symlinks (flowtap / flowtap-lock) + AI Skill

    static var cliInstallURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".local/bin/flowtap-lock")
    }

    static var controlCLIInstallURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".local/bin/flowtap")
    }

    static var aiSkillInstallURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".agents/skills/flowtap/SKILL.md")
    }

    static let aiQuickPrompt = "请先运行 flowtap doctor --json 检查我当前的 FlowTap 配置与网络环境，再用 --dry-run 预览最推荐的改动，确认后帮我应用并验证出口。"

    static var zshrcURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".zshrc")
    }

    static func bundledDaemonPath() -> String? {
        let helper = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Helpers/flowtapd").path
        if FileManager.default.isExecutableFile(atPath: helper) {
            return helper
        }
        return nil
    }

    static func bundledSkillContent() -> String? {
        guard let url = Bundle.main.url(forResource: "flowtap-skill", withExtension: "md"),
              let text = try? String(contentsOf: url, encoding: .utf8),
              !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return nil
        }
        return text
    }

    private static func isSymlinkReady(at url: URL) -> Bool {
        let linkPath = url.path
        guard FileManager.default.isExecutableFile(atPath: linkPath) else { return false }
        guard let target = try? FileManager.default.destinationOfSymbolicLink(atPath: linkPath) else {
            return true
        }
        if let bundled = bundledDaemonPath() {
            return target == bundled
        }
        return FileManager.default.isExecutableFile(atPath: target)
    }

    static var isCLIInstalled: Bool {
        isSymlinkReady(at: cliInstallURL)
    }

    static var isControlCLIInstalled: Bool {
        isSymlinkReady(at: controlCLIInstallURL)
    }

    static var isAISkillInstalled: Bool {
        FileManager.default.fileExists(atPath: aiSkillInstallURL.path)
    }

    static var isAIInterfaceInstalled: Bool {
        isControlCLIInstalled && isAISkillInstalled
    }

    private static func installSymlink(at linkURL: URL, to daemon: String) throws {
        let fm = FileManager.default
        let binDir = linkURL.deletingLastPathComponent()
        try fm.createDirectory(at: binDir, withIntermediateDirectories: true)
        if fm.fileExists(atPath: linkURL.path) || (try? fm.attributesOfItem(atPath: linkURL.path)) != nil {
            try fm.removeItem(at: linkURL)
        }
        try fm.createSymbolicLink(atPath: linkURL.path, withDestinationPath: daemon)
    }

    static func ensureCLIInstalled() -> Result<String, Error> {
        guard let daemon = bundledDaemonPath() else {
            return .failure(NSError(domain: "FlowTap", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "未找到内置 flowtapd，请从 FlowTap.app 运行"
            ]))
        }
        do {
            try installSymlink(at: cliInstallURL, to: daemon)
            try installSymlink(at: controlCLIInstallURL, to: daemon)
            return .success(cliInstallURL.path)
        } catch {
            return .failure(error)
        }
    }

    static func installAIControlInterface() -> Result<String, Error> {
        guard let daemon = bundledDaemonPath() else {
            return .failure(NSError(domain: "FlowTap", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "未找到内置 flowtapd，请从 FlowTap.app 运行"
            ]))
        }
        guard let skillText = bundledSkillContent() else {
            return .failure(NSError(domain: "FlowTap", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "未找到内置 flowtap-skill.md 模板，请重新编译应用"
            ]))
        }
        do {
            try installSymlink(at: controlCLIInstallURL, to: daemon)
            try installSymlink(at: cliInstallURL, to: daemon)
            let fm = FileManager.default
            let skillDir = aiSkillInstallURL.deletingLastPathComponent()
            try fm.createDirectory(at: skillDir, withIntermediateDirectories: true)
            try skillText.write(to: aiSkillInstallURL, atomically: true, encoding: .utf8)
            return .success("已安装 ~/.local/bin/flowtap 与 Agent Skill（~/.agents/skills/flowtap/SKILL.md）")
        } catch {
            return .failure(error)
        }
    }

    static var isShellEnvEnabled: Bool {
        guard let block = managedShellBlock() else { return false }
        return block.contains("HTTPS_PROXY=")
    }

    /// Automatically upgrades an older FlowTap managed block in `~/.zshrc` in-place
    /// when compatibility exports change (e.g. removing `socks5h://`, adding `NODE_USE_ENV_PROXY=1`
    /// and private LAN `NO_PROXY` CIDRs).
    static func refreshShellEnvIfNeeded(listenPort: Int) {
        guard let block = managedShellBlock(), block.contains("HTTPS_PROXY=") else { return }
        if block.contains("socks5h://")
            || !block.contains("NODE_USE_ENV_PROXY=1")
            || !block.contains("https_proxy=")
            || !block.contains("10.0.0.0/8") {
            _ = setShellEnvEnabled(true, listenPort: listenPort)
        }
    }

    private static func managedShellBlock() -> Substring? {
        guard let content = try? String(contentsOf: zshrcURL, encoding: .utf8),
              let startRange = content.range(of: markerStart),
              let endRange = content.range(of: markerEnd),
              startRange.upperBound < endRange.lowerBound else {
            return nil
        }
        return content[startRange.upperBound..<endRange.lowerBound]
    }

    static func setShellEnvEnabled(_ enabled: Bool, listenPort: Int) -> Result<Void, Error> {
        let existing = (try? String(contentsOf: zshrcURL, encoding: .utf8)) ?? ""
        let stripped = stripManagedBlock(from: existing)

        if !enabled {
            do {
                try stripped.write(to: zshrcURL, atomically: true, encoding: .utf8)
                return .success(())
            } catch {
                return .failure(error)
            }
        }

        _ = ensureCLIInstalled()

        let port = (listenPort > 0 && listenPort <= 65535) ? listenPort : 18900
        let noProxy = "localhost,127.0.0.1,::1,.local,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
        let block = """
        \(markerStart)
        export PATH="$HOME/.local/bin:$PATH"
        export HTTP_PROXY="http://127.0.0.1:\(port)"
        export HTTPS_PROXY="http://127.0.0.1:\(port)"
        export ALL_PROXY="http://127.0.0.1:\(port)"
        export NO_PROXY="\(noProxy)"
        export http_proxy="http://127.0.0.1:\(port)"
        export https_proxy="http://127.0.0.1:\(port)"
        export all_proxy="http://127.0.0.1:\(port)"
        export no_proxy="\(noProxy)"
        export NODE_USE_ENV_PROXY=1
        \(markerEnd)
        """
        let separator = stripped.isEmpty || stripped.hasSuffix("\n") ? "\n" : "\n\n"
        let updated = stripped + (stripped.isEmpty ? "" : separator) + block + "\n"
        do {
            try updated.write(to: zshrcURL, atomically: true, encoding: .utf8)
            return .success(())
        } catch {
            return .failure(error)
        }
    }

    private static func stripManagedBlock(from content: String) -> String {
        guard let startRange = content.range(of: markerStart),
              let endRange = content.range(of: markerEnd),
              startRange.lowerBound < endRange.lowerBound else {
            return content
        }
        var upper = endRange.upperBound
        while upper < content.endIndex && content[upper] == "\n" {
            upper = content.index(after: upper)
        }
        var lower = startRange.lowerBound
        while lower > content.startIndex {
            let prev = content.index(before: lower)
            if content[prev] == "\n" {
                lower = prev
            } else {
                break
            }
        }
        var copy = content
        copy.removeSubrange(lower..<upper)
        return copy.isEmpty ? "" : (copy.hasSuffix("\n") ? copy : copy + "\n")
    }
}
