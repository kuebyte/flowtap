import AppKit
import Foundation

@MainActor
enum DaemonLauncher {
    static let label = "com.flowtap.daemon"
    static let plistPath = "/Library/LaunchDaemons/com.flowtap.daemon.plist"
    static let socketPath = "/var/run/flowtapd.sock"
    static let logFilePath = "/tmp/flowtapd.log"

    static var isLaunchDaemonInstalled: Bool {
        FileManager.default.fileExists(atPath: plistPath)
    }

    static var helperBinaryPath: String? {
        let bundled = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Helpers/flowtapd").path
        if FileManager.default.isExecutableFile(atPath: bundled) {
            return bundled
        }
        return nil
    }

    /// One-time privileged installation of `/Library/LaunchDaemons/com.flowtap.daemon.plist`
    /// with `RunAtLoad=true` & `KeepAlive=true`. Afterwards `launchd` keeps `flowtapd` alive
    /// across reboots and automatically respawns updated binaries without password prompts.
    static func startPrivileged() async -> Result<Void, Error> {
        guard let bin = helperBinaryPath else {
            return .failure(NSError(domain: "FlowTap", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "未找到内置引擎 flowtapd，请先重新编译打包 FlowTap.app"
            ]))
        }

        let configPath = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/flowtap/config.yaml").path

        let plistContent = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key>
            <string>\(label)</string>
            <key>ProgramArguments</key>
            <array>
                <string>\(xmlEscape(bin))</string>
                <string>run</string>
                <string>--config</string>
                <string>\(xmlEscape(configPath))</string>
                <string>--socket</string>
                <string>\(socketPath)</string>
            </array>
            <key>RunAtLoad</key>
            <true/>
            <key>KeepAlive</key>
            <true/>
            <key>ThrottleInterval</key>
            <integer>1</integer>
            <key>StandardOutPath</key>
            <string>\(logFilePath)</string>
            <key>StandardErrorPath</key>
            <string>\(logFilePath)</string>
        </dict>
        </plist>
        """

        let tmpPlist = "/tmp/com.flowtap.daemon.plist.tmp"
        do {
            try plistContent.write(toFile: tmpPlist, atomically: true, encoding: .utf8)
        } catch {
            return .failure(error)
        }

        let shellCmd = """
        launchctl bootout system/\(label) 2>/dev/null || true; \
        pkill -x flowtapd 2>/dev/null || true; \
        rm -f '\(socketPath)' /var/run/flowtapd.pid; \
        mv '\(tmpPlist)' '\(plistPath)'; \
        chown root:wheel '\(plistPath)'; \
        chmod 644 '\(plistPath)'; \
        launchctl bootstrap system '\(plistPath)'; \
        launchctl kickstart -k system/\(label) 2>/dev/null || true; \
        sleep 0.5; \
        if ! pgrep -x flowtapd >/dev/null 2>&1; then tail -n 20 '\(logFilePath)' >&2; exit 1; fi
        """

        return await runAdminShellScript(shellCmd)
    }

    /// Cleanly stops and uninstalls the system LaunchDaemon, leaving zero system residue.
    static func stopPrivileged() async -> Result<Void, Error> {
        let shellCmd = """
        launchctl bootout system/\(label) 2>/dev/null || true; \
        rm -f '\(plistPath)' '\(socketPath)' /var/run/flowtapd.pid; \
        pkill -x flowtapd 2>/dev/null || true
        """
        return await runAdminShellScript(shellCmd)
    }

    private static func runAdminShellScript(_ shellCmd: String) async -> Result<Void, Error> {
        let escapedForAppleScript = shellCmd
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let appleScript = "do shell script \"\(escapedForAppleScript)\" with administrator privileges"

        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
                proc.arguments = ["-e", appleScript]
                let errPipe = Pipe()
                proc.standardError = errPipe
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    if proc.terminationStatus == 0 {
                        continuation.resume(returning: .success(()))
                    } else {
                        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                        let errStr = String(data: errData, encoding: .utf8)?
                            .trimmingCharacters(in: .whitespacesAndNewlines) ?? "授权已取消或执行失败"
                        continuation.resume(returning: .failure(NSError(
                            domain: "FlowTap",
                            code: Int(proc.terminationStatus),
                            userInfo: [NSLocalizedDescriptionKey: errStr]
                        )))
                    }
                } catch {
                    continuation.resume(returning: .failure(error))
                }
            }
        }
    }

    private static func xmlEscape(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
    }
}
