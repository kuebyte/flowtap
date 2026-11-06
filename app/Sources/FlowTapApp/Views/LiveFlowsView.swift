import SwiftUI

struct LiveFlowsView: View {
    @Bindable var store: AppStore
    let palette: FlowTapPalette

    @State private var isDropdownOpen = false
    @State private var triggerFrame: CGRect = .zero
    @State private var hoveredID: String?

    var body: some View {
        let rows = store.filteredFlows
        let heroCC = store.currentSummary.heroCountryCode
        let options = store.scopeOptions(palette: palette)
        let inspected = rows.first(where: { $0.id == store.selectedFlowID }) ?? rows.first

        VStack(spacing: 0) {
                // Single Clean Toolbar
                HStack(spacing: 10) {
                    UnifiedScopeDropdownButton(
                        options: options,
                        selectedID: store.selectedScopeID,
                        palette: palette,
                        isOpen: $isDropdownOpen,
                        compact: true,
                        coordinateSpaceName: "flowsDropdownSpace",
                        triggerFrame: $triggerFrame
                    )

                    UnifiedSegmentControl(
                        items: [
                            (FlowPathFilter.all, "全部", nil),
                            (FlowPathFilter.proxy, "代理", nil),
                            (FlowPathFilter.direct, "仅直连", palette.red)
                        ],
                        selection: $store.flowFilter,
                        palette: palette
                    )

                    Spacer(minLength: 8)

                    HStack(spacing: 6) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 11))
                            .foregroundStyle(palette.mutedText)
                        TextField("搜索域名 / 出口 IP", text: $store.searchText)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12))
                            .foregroundStyle(palette.primaryText)
                            .frame(width: 148)
                        if !store.searchText.isEmpty {
                            Button {
                                store.searchText = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.system(size: 11))
                                    .foregroundStyle(palette.mutedText)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 9)
                    .padding(.vertical, 5.5)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(palette.subtleBg)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(palette.hairline, lineWidth: 1)
                    )

                    Button {
                        store.exportFilteredFlowsCSV()
                    } label: {
                        Text("导出")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.primaryText)
                            .padding(.horizontal, 11)
                            .padding(.vertical, 5.5)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(palette.subtleBg)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .strokeBorder(palette.hairline, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 20)
                .padding(.top, 16)
                .padding(.bottom, 12)

                Rectangle()
                    .fill(palette.hairline)
                    .frame(height: 1)

                // Column Headers
                HStack(spacing: 12) {
                    Text("时间").frame(width: 64, alignment: .leading)
                    Text("进程").frame(width: 66, alignment: .leading)
                    Text("访问目标").frame(minWidth: 150, maxWidth: .infinity, alignment: .leading)
                    Text("出口 IP").frame(width: 196, alignment: .leading)
                    Text("路径").frame(width: 44, alignment: .leading)
                    Text("流量").frame(width: 64, alignment: .trailing)
                }
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(palette.mutedText)
                .padding(.horizontal, 20)
                .padding(.vertical, 9)

                Rectangle()
                    .fill(palette.hairline)
                    .frame(height: 1)

                // Airy Single-Line Rows
                ScrollView {
                    LazyVStack(spacing: 0) {
                        if rows.isEmpty {
                            Text("当前筛选下暂无连接记录")
                                .font(.system(size: 12.5))
                                .foregroundStyle(palette.mutedText)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 48)
                        } else {
                            ForEach(Array(rows.enumerated()), id: \.element.id) { idx, flow in
                                if idx > 0 {
                                    Rectangle()
                                        .fill(palette.hairline)
                                        .frame(height: 1)
                                }
                                flowRow(flow: flow, heroCC: heroCC, isSelected: inspected?.id == flow.id)
                            }
                        }
                    }
                }

                Rectangle()
                    .fill(palette.hairline)
                    .frame(height: 1)

                // Bottom Inspector Bar (Shows target IP, PID, cmdline, node cleanly)
                HStack(spacing: 12) {
                    if let item = inspected {
                        Text("目标 \(item.targetEndpoint) · PID \(item.pid) · \(item.commandLine)")
                            .font(.system(size: 11.5, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(palette.mutedText)
                            .lineLimit(1)
                            .truncationMode(.middle)

                        Spacer(minLength: 8)

                        Text("节点：\(item.exitNode)")
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.mutedText)
                    } else {
                        Text("无选中记录")
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.mutedText)
                        Spacer()
                    }
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 10)
                .background(palette.subtleBg)
            }

        .coordinateSpace(name: "flowsDropdownSpace")
        .overlay(alignment: .topLeading) {
            UnifiedScopeDropdownOverlay(
                options: options,
                selectedID: store.selectedScopeID,
                palette: palette,
                triggerFrame: triggerFrame,
                menuWidth: 248,
                isOpen: $isDropdownOpen
            ) { picked in
                store.selectedScopeID = picked
            }
        }
    }

    @ViewBuilder
    private func flowRow(flow: FlowRecord, heroCC: String, isSelected: Bool) -> some View {
        let isDirect = (flow.pathKind == .direct)
        let isSplit = !isDirect && (flow.exitCountryCode != heroCC)
        let isHovered = (hoveredID == flow.id)

        HStack(spacing: 12) {
            Text(flow.formattedTime)
                .font(.system(size: 12, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(palette.mutedText)
                .frame(width: 64, alignment: .leading)

            Text(flow.processName)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(palette.primaryText)
                .lineLimit(1)
                .frame(width: 66, alignment: .leading)

            Text(flow.targetDomain)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(palette.primaryText)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(minWidth: 150, maxWidth: .infinity, alignment: .leading)

            HStack(spacing: 7) {
                Flag43View(countryCode: flow.exitCountryCode, height: 13)
                Text(flow.exitIP)
                    .font(.system(size: 12, weight: isDirect ? .semibold : .regular, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(isDirect ? palette.red : (isSplit ? palette.amber : palette.primaryText))
                    .lineLimit(1)
                Text(flow.exitCountryName)
                    .font(.system(size: 12))
                    .foregroundStyle(isDirect ? palette.red : palette.mutedText)
                    .lineLimit(1)
            }
            .frame(width: 196, alignment: .leading)

            Text(flow.pathKind.label)
                .font(.system(size: 12, weight: isDirect ? .medium : .regular))
                .foregroundStyle(isDirect ? palette.red : palette.mutedText)
                .frame(width: 44, alignment: .leading)

            Text(flow.formattedBytes)
                .font(.system(size: 12, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(palette.mutedText)
                .frame(width: 64, alignment: .trailing)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 11)
        .background(isSelected ? palette.selectedRowBg : (isHovered ? palette.hoverRowBg : Color.clear))
        .contentShape(Rectangle())
        .onTapGesture {
            store.selectedFlowID = flow.id
        }
        .onHover { inside in
            hoveredID = inside ? flow.id : (hoveredID == flow.id ? nil : hoveredID)
        }
    }
}
