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
                    sidebarItem(.proxy, trailing: "P2", dimmedTrailing: true)
                }
                .padding(.top, 46)
                .padding(.horizontal, 12)

                Spacer()

                // Quiet Bottom Status + Quick Light/Dark Toggle
                VStack(alignment: .leading, spacing: 10) {
                    Rectangle()
                        .fill(palette.hairline)
                        .frame(height: 1)

                    HStack {
                        HStack(spacing: 7) {
                            Circle()
                                .fill(!store.isMonitoring ? palette.mutedText : palette.green)
                                .frame(width: 6, height: 6)
                            Text(!store.isMonitoring ? "已暂停" : (store.daemonConnected ? "监听中" : "界面预览"))
                                .font(.system(size: 12))
                                .foregroundStyle(palette.mutedText)
                        }

                        Spacer()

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
                    ProxyPlaceholderView(palette: palette)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(palette.windowBg)
        }
        .background(palette.windowBg)
        .ignoresSafeArea(.container, edges: .top)
        .preferredColorScheme(store.appearance.colorScheme)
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
