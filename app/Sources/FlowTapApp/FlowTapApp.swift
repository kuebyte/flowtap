import AppKit
import SwiftUI

@main
@MainActor
final class FlowTapMain {
    static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        app.run()
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private let store = AppStore()
    private var statusItem: NSStatusItem?
    private var popover: NSPopover?
    private var dashboardWindow: NSWindow?
    private var eventMonitor: Any?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Prevent duplicate running instances
        let existing = NSRunningApplication.runningApplications(withBundleIdentifier: Bundle.main.bundleIdentifier ?? "com.flowtap.app")
            .filter { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier }
        if !existing.isEmpty {
            existing.first?.activate(options: [.activateAllWindows])
            NSApp.terminate(nil)
            return
        }

        setupMainMenu()
        setupStatusBar()
        setupPopover()

        NotificationManager.shared.prepare()
        NotificationManager.shared.onNotificationTapped = { [weak self] filter in
            self?.openDashboardWindow(tab: .flows, filter: filter)
        }

        store.onMenuBarStateDidChange = { [weak self] in
            self?.refreshStatusBarLabel()
        }
        store.onAppearanceDidChange = { [weak self] pref in
            self?.applyAppearance(pref)
        }
        store.onOpenMainWindow = { [weak self] in
            self?.openDashboardWindow(tab: .overview, filter: nil)
        }

        applyAppearance(store.appearance)
        refreshStatusBarLabel()

        // Open main window once on initial launch so the user immediately sees the UI,
        // while keeping FlowTap anchored in the macOS Menu Bar.
        openDashboardWindow(tab: .overview, filter: nil)
    }

    func applicationWillTerminate(_ notification: Notification) {
        store.shutdown()
        if let monitor = eventMonitor {
            NSEvent.removeMonitor(monitor)
        }
    }

    // MARK: - Menu Bar Status Item (Pure Letter Code + Crisp Colored Dot, Zero Flags!)

    private func setupStatusBar() {
        let item = NSStatusBar.system.statusItem(withLength: fixedStatusItemLength(for: store.menuBarFormat))
        if let button = item.button {
            button.target = self
            button.action = #selector(togglePopover(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
            button.imagePosition = .imageLeading
            button.alignment = .center
        }
        self.statusItem = item
    }

    private func fixedStatusItemLength(for format: MenuBarFormat) -> CGFloat {
        switch format {
        case .dotCode: return 46
        case .codeCount: return 58
        case .prefixCode: return 64
        }
    }

    private func refreshStatusBarLabel() {
        guard let item = statusItem, let button = item.button else { return }

        // Keep fixed pixel width per format so toggling monitoring / leak states NEVER shifts the menu bar or popover.
        let targetLen = fixedStatusItemLength(for: store.menuBarFormat)
        if item.length != targetLen {
            item.length = targetLen
        }

        let sum = store.currentSummary
        let g = store.guardStatus
        let rawCC = (g?.enabled == true && !(g?.upstreamExit.countryCode.isEmpty ?? true))
            ? (g?.upstreamExit.countryCode ?? "US")
            : (sum.heroCountryCode.isEmpty ? "US" : sum.heroCountryCode)
        let cc = String(rawCC.prefix(2)).uppercased()
        let leakCount = sum.directCount
        let isTripped = g?.enabled == true && g?.state == "tripped"
        let hasConflict = g?.enabled == true && !(g?.systemProxyConflict?.isEmpty ?? true)
        let hasAlert = leakCount > 0 || isTripped
        let paused = !store.isMonitoring

        let font = NSFont.monospacedSystemFont(ofSize: 12, weight: .medium)
        let redNS = NSColor(srgbRed: 1.0, green: 0.271, blue: 0.227, alpha: 1.0)
        let amberNS = NSColor(srgbRed: 1.0, green: 0.624, blue: 0.039, alpha: 1.0)
        let greenNS = NSColor(srgbRed: 0.188, green: 0.820, blue: 0.345, alpha: 1.0)
        let pausedDotNS = NSColor.tertiaryLabelColor
        let pausedTextNS = NSColor.secondaryLabelColor

        switch store.menuBarFormat {
        case .dotCode:
            // 4 态圆点：红（熔断/直连泄露）、黄（系统代理冲突）、绿（正常防护/监听）、灰（已暂停）。
            let dotColor = paused ? pausedDotNS : (hasAlert ? redNS : (hasConflict ? amberNS : greenNS))
            button.image = makeStatusDotImage(color: dotColor)
            let attrs: [NSAttributedString.Key: Any] = paused
                ? [.font: font, .foregroundColor: pausedTextNS]
                : (hasAlert ? [.font: font, .foregroundColor: redNS] : (hasConflict ? [.font: font, .foregroundColor: amberNS] : [.font: font]))
            button.attributedTitle = NSAttributedString(string: " \(cc)", attributes: attrs)

        case .codeCount:
            button.image = nil
            let countLabel = paused ? "-" : (leakCount > 9 ? "9+" : "\(leakCount)")
            let text = "\(cc) · \(countLabel)"
            let attrs: [NSAttributedString.Key: Any] = paused
                ? [.font: font, .foregroundColor: pausedTextNS]
                : (hasAlert ? [.font: font, .foregroundColor: redNS] : [.font: font])
            button.attributedTitle = NSAttributedString(string: text, attributes: attrs)

        case .prefixCode:
            button.image = nil
            let text = paused ? "FT · --" : "FT · \(cc)"
            let attrs: [NSAttributedString.Key: Any] = paused
                ? [.font: font, .foregroundColor: pausedTextNS]
                : (hasAlert ? [.font: font, .foregroundColor: redNS] : [.font: font])
            button.attributedTitle = NSAttributedString(string: text, attributes: attrs)
        }
    }

    private func makeStatusDotImage(color: NSColor) -> NSImage {
        let size = NSSize(width: 7, height: 7)
        let img = NSImage(size: size, flipped: false) { rect in
            color.setFill()
            NSBezierPath(ovalIn: rect.insetBy(dx: 0.5, dy: 0.5)).fill()
            return true
        }
        img.isTemplate = false
        return img
    }

    // MARK: - Menu Bar Popover

    private func setupPopover() {
        let pop = NSPopover()
        pop.behavior = .transient
        pop.animates = true
        let rootView = MenuBarPopoverView(
            store: store,
            onOpenWindow: { [weak self] tab, filter in
                self?.closePopover()
                self?.openDashboardWindow(tab: tab, filter: filter)
            },
            onQuit: {
                NSApp.terminate(nil)
            }
        )
        let hosting = NSHostingController(rootView: rootView)
        hosting.sizingOptions = .preferredContentSize
        pop.contentViewController = hosting
        self.popover = pop
    }

    @objc private func togglePopover(_ sender: AnyObject?) {
        guard let pop = popover, let button = statusItem?.button else { return }
        if pop.isShown {
            closePopover()
        } else {
            NSApp.activate(ignoringOtherApps: true)
            pop.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            pop.contentViewController?.view.window?.makeKey()
            installOutsideClickMonitor()
        }
    }

    private func closePopover() {
        popover?.performClose(nil)
        if let monitor = eventMonitor {
            NSEvent.removeMonitor(monitor)
            eventMonitor = nil
        }
    }

    private func installOutsideClickMonitor() {
        if eventMonitor != nil { return }
        eventMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.closePopover()
            }
        }
    }

    // MARK: - Standalone Dashboard Window

    private func openDashboardWindow(tab: DashboardTab, filter: FlowPathFilter?) {
        store.activeTab = tab
        if let filter {
            store.flowFilter = filter
        }

        if let win = dashboardWindow {
            win.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }

        let contentView = DashboardWindowView(store: store)
        let hosting = NSHostingController(rootView: contentView)

        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 960, height: 600),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        win.title = "FlowTap"
        win.titleVisibility = .hidden
        win.titlebarAppearsTransparent = true
        win.isMovableByWindowBackground = true
        win.minSize = NSSize(width: 840, height: 500)
        win.isReleasedWhenClosed = false
        win.contentViewController = hosting
        win.appearance = store.appearance.nsAppearance
        win.delegate = self
        win.center()
        win.makeKeyAndOrderFront(nil)

        NSApp.activate(ignoringOtherApps: true)
        self.dashboardWindow = win
    }

    private func applyAppearance(_ pref: AppearancePreference) {
        let nsApp = pref.nsAppearance
        dashboardWindow?.appearance = nsApp
        popover?.appearance = nsApp
        popover?.contentViewController?.view.window?.appearance = nsApp
    }

    // MARK: - Native Shortcuts (⌘O open main window, ⌘W close window, ⌘Q quit)

    private func setupMainMenu() {
        let mainMenu = NSMenu()
        let appMenuItem = NSMenuItem()
        mainMenu.addItem(appMenuItem)

        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "打开主窗口", action: #selector(menuOpenWindow), keyEquivalent: "o")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出 FlowTap", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu

        let editMenuItem = NSMenuItem()
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "复制", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu

        NSApp.mainMenu = mainMenu
    }

    @objc private func menuOpenWindow() {
        openDashboardWindow(tab: store.activeTab, filter: nil)
    }
}
