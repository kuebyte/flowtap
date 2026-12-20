import Foundation
import UserNotifications

/// 管理 macOS 原生“救命通知”（熔断拦截提醒与直连泄露预警），内置按服务节流避免刷屏。
@MainActor
final class NotificationManager: NSObject, UNUserNotificationCenterDelegate {
    static let shared = NotificationManager()

    var onNotificationTapped: ((FlowPathFilter) -> Void)?

    private var authorized = false
    private var lastBlockedAt: [String: Date] = [:]
    private var lastDirectLeakAt: [String: Date] = [:]

    private let blockedCooldown: TimeInterval = 60
    private let directLeakCooldown: TimeInterval = 90

    private var isBundledApp: Bool {
        Bundle.main.bundleURL.pathExtension.lowercased() == "app"
    }

    func prepare() {
        guard isBundledApp else { return }
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
            Task { @MainActor in
                self.authorized = granted
            }
        }
    }

    /// 网关成功拦下违规出口请求时弹出正反馈通知。
    func notifyBlocked(providerID: String, providerName: String, domain: String, reason: String) {
        guard isBundledApp else { return }
        let key = providerID.isEmpty ? domain : providerID
        let now = Date()
        if let prev = lastBlockedAt[key], now.timeIntervalSince(prev) < blockedCooldown {
            return
        }
        lastBlockedAt[key] = now

        let content = UNMutableNotificationContent()
        content.title = "已拦截 \(providerName) 风险请求，防止 IP 泄露"
        content.subtitle = domain
        content.body = reason.isEmpty ? "出口未通过安全校验，已按断网保护策略拦截。" : reason
        content.sound = .default
        content.userInfo = ["filter": FlowPathFilter.blocked.rawValue]

        post(id: "flowtap-blocked-\(key)-\(Int(now.timeIntervalSince1970))", content: content)
    }

    /// 监控态发现某进程直连 AI 接口时弹出预警通知。
    func notifyDirectLeak(providerID: String, providerName: String, processName: String, domain: String, countryName: String) {
        guard isBundledApp else { return }
        let key = providerID.isEmpty ? domain : providerID
        let now = Date()
        if let prev = lastDirectLeakAt[key], now.timeIntervalSince(prev) < directLeakCooldown {
            return
        }
        lastDirectLeakAt[key] = now

        let content = UNMutableNotificationContent()
        content.title = "检测到 \(providerName) 直连风险"
        content.subtitle = "\(processName) → \(domain)"
        content.body = "当前正通过\(countryName)直连访问，建议立即开启 FlowTap 防封锁。"
        content.sound = .default
        content.userInfo = ["filter": FlowPathFilter.direct.rawValue]

        post(id: "flowtap-leak-\(key)-\(Int(now.timeIntervalSince1970))", content: content)
    }

    private func post(id: String, content: UNMutableNotificationContent) {
        let center = UNUserNotificationCenter.current()
        let req = UNNotificationRequest(identifier: id, content: content, trigger: nil)
        center.add(req) { _ in }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let rawFilter = response.notification.request.content.userInfo["filter"] as? String
        Task { @MainActor in
            let filter = rawFilter.flatMap(FlowPathFilter.init(rawValue:)) ?? .all
            self.onNotificationTapped?(filter)
        }
        completionHandler()
    }
}
