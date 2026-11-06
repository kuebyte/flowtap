import AppKit
import Foundation

struct RunningMacApp: Identifiable, Hashable {
    let id: String
    let name: String
    let bundlePath: String
    let bundleIdentifier: String
    let pid: pid_t
}

@MainActor
enum RunningAppsDiscovery {
    /// Lists active user-facing macOS applications from NSWorkspace for 1-click rule creation.
    static func currentApps() -> [RunningMacApp] {
        var seen = Set<String>()
        var results: [RunningMacApp] = []

        for app in NSWorkspace.shared.runningApplications {
            guard app.activationPolicy == .regular || app.activationPolicy == .accessory else { continue }
            guard let name = app.localizedName, !name.isEmpty else { continue }
            guard let url = app.bundleURL else { continue }
            let path = url.path
            if path.contains("FlowTap.app") { continue }
            let key = path.lowercased()
            guard !seen.contains(key) else { continue }
            seen.insert(key)

            results.append(
                RunningMacApp(
                    id: app.bundleIdentifier ?? path,
                    name: name,
                    bundlePath: path,
                    bundleIdentifier: app.bundleIdentifier ?? "",
                    pid: app.processIdentifier
                )
            )
        }
        return results.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }
}
