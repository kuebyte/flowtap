import SwiftUI

struct DashboardWindowView: View {
    @Bindable var store: AppStore
    @Environment(\.colorScheme) private var systemScheme

    private var effectiveScheme: ColorScheme {
        store.appearance.colorScheme ?? systemScheme
    }

    private var palette: FlowTapPalette {
        FlowTapPalette.resolve(style: store.uiStyle, scheme: effectiveScheme)
    }

    var body: some View {
        HStack(spacing: 0) {
            // Left Native Sidebar (Top space reserves room for real macOS traffic lights!)
            VStack(alignment: .leading, spacing: 0) {
                VStack(alignment: .leading, spacing: 4) {
                    sidebarItem(.exit)
                    sidebarItem(.flows, trailing: "\(store.currentSummary.totalFlows)")
                    sidebarItem(.rules, trailing: "\(store.totalRulesCount)")
                    sidebarItem(
                        .proxy,
                        trailing: guardSidebarBadge.text,
                        dimmedTrailing: guardSidebarBadge.dimmed
                    )
                }
                .padding(.top, 46)
                .padding(.horizontal, 12)

                Spacer()

                // Quiet Bottom Status + 1-Click Engine Control + Quick Light/Dark Toggle
                VStack(alignment: .leading, spacing: 10) {
                    Rectangle()
                        .fill(palette.hairline)
                        .frame(height: 1)

                    if let errMsg = store.daemonErrorMessage, !errMsg.isEmpty {
                        Text(errMsg)
                            .font(.system(size: 11))
                            .foregroundStyle(palette.red)
                            .lineLimit(3)
                            .padding(.horizontal, 4)
                    }

                    if !store.daemonConnected || !DaemonLauncher.isLaunchDaemonInstalled {
                        Button {
                            store.startDaemonPrivileged()
                        } label: {
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(store.isStartingDaemon ? palette.amber : palette.blue)
                                    .frame(width: 6, height: 6)
                                Text(store.isStartingDaemon ? "正在授权安装…" : (store.daemonConnected ? "升级为自动常驻" : "启用自动抓包"))
                                    .font(.system(size: 11.5, weight: .medium))
                                    .foregroundStyle(palette.primaryText)
                                Spacer()
                            }
                            .padding(.horizontal, 9)
                            .padding(.vertical, 7)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(palette.subtleBg)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .strokeBorder(palette.triggerBorder, lineWidth: 1)
                            )
                        }
                        .buttonStyle(.plain)
                        .help("仅授权一次安装 macOS 后台服务，之后开机自启且更新免密自动重载")
                    }

                    HStack {
                        HStack(spacing: 7) {
                            Circle()
                                .fill(!store.daemonConnected ? palette.mutedText : (!store.isMonitoring ? palette.mutedText : palette.green))
                                .frame(width: 6, height: 6)
                            Text(!store.daemonConnected ? "预览数据" : (!store.isMonitoring ? "已暂停" : "实时监听"))
                                .font(.system(size: 12))
                                .foregroundStyle(palette.mutedText)
                        }

                        Spacer()

                        if store.daemonConnected {
                            Button {
                                store.stopDaemonPrivileged()
                            } label: {
                                Image(systemName: "stop.fill")
                                    .font(.system(size: 9))
                                    .foregroundStyle(palette.mutedText)
                                    .frame(width: 24, height: 24)
                                    .background(
                                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                                            .fill(palette.subtleBg)
                                    )
                            }
                            .buttonStyle(.plain)
                            .help("停止后台抓包引擎 flowtapd")
                        }

                        Button {
                            store.appearance = (effectiveScheme == .dark) ? .light : .dark
                        } label: {
                            Image(systemName: effectiveScheme == .dark ? "sun.max" : "moon")
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.mutedText)
                                .frame(width: 24, height: 24)
                                .background(
                                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                                        .fill(palette.subtleBg)
                                )
                        }
                        .buttonStyle(.plain)
                        .help(effectiveScheme == .dark ? "切换到浅色" : "切换到深色")
                    }
                    .padding(.horizontal, 4)
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 14)
            }
            .frame(width: 176)
            .background(palette.sidebarBg)

            Rectangle()
                .fill(palette.hairline)
                .frame(width: 1)

            // Main Content Stage
            Group {
                switch store.activeTab {
                case .exit:
                    ExitOverviewView(store: store, palette: palette)
                case .flows:
                    LiveFlowsView(store: store, palette: palette)
                case .rules:
                    RulesConfigView(store: store, palette: palette)
                case .proxy:
                    ProxyGuardView(store: store, palette: palette)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(palette.windowBg)
        }
        .background(palette.windowBg)
        .ignoresSafeArea(.container, edges: .top)
        .preferredColorScheme(store.appearance.colorScheme)
    }

    private var guardSidebarBadge: (text: String?, dimmed: Bool) {
        guard let g = store.guardStatus, g.enabled else {
            return ("关", true)
        }
        switch g.state {
        case "ready":
            let cc = g.upstreamExit.countryCode
            return (cc.isEmpty ? "锁" : cc, false)
        case "tripped":
            return ("断", false)
        case "probing":
            return ("…", true)
        default:
            return ("待配", true)
        }
    }

    @ViewBuilder
    private func sidebarItem(_ tab: DashboardTab, trailing: String? = nil, dimmedTrailing: Bool = false) -> some View {
        let active = (store.activeTab == tab)
        Button {
            store.activeTab = tab
        } label: {
            HStack {
                Text(tab.title)
                    .font(.system(size: 12.5, weight: active ? .medium : .regular))
                    .foregroundStyle(active ? palette.primaryText : palette.secondaryText)
                Spacer()
                if let trailing {
                    Text(trailing)
                        .font(.system(size: 11.5, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(palette.mutedText.opacity(dimmedTrailing ? 0.65 : 0.9))
                }
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 8)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(active ? palette.selectedRowBg : Color.clear)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}
