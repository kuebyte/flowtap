import SwiftUI

struct LiveFlowsView: View {
    @Bindable var store: AppStore
    let palette: FlowTapPalette

    @State private var isDropdownOpen = false
    @State private var triggerFrame: CGRect = .zero
    @State private var isIgnoreListOpen = false
    @State private var ignoreBtnFrame: CGRect = .zero
    @State private var hoveredID: String?
    @State private var expandedGroupIDs: Set<String> = []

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
                            (FlowPathFilter.direct, "仅直连", palette.red),
                            (FlowPathFilter.blocked, "已拦截", palette.blue)
                        ],
                        selection: $store.flowFilter,
                        palette: palette
                    )

                    UnifiedSegmentControl(
                        items: FlowViewMode.allCases.map { ($0, $0.title, nil) },
                        selection: $store.flowViewMode,
                        palette: palette
                    )

                    Spacer(minLength: 6)

                    HStack(spacing: 6) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 11))
                            .foregroundStyle(palette.mutedText)
                        TextField("搜索域名 / 出口 IP", text: $store.searchText)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12))
                            .foregroundStyle(palette.primaryText)
                            .frame(width: 132)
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

                    if !store.ignoredDomains.isEmpty {
                        Button {
                            withAnimation(.easeOut(duration: 0.14)) {
                                isDropdownOpen = false
                                isIgnoreListOpen.toggle()
                            }
                        } label: {
                            HStack(spacing: 5) {
                                Text("忽略名单")
                                Text("\(store.ignoredDomains.count)")
                                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundStyle(palette.amber)
                            }
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.primaryText)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5.5)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(isIgnoreListOpen ? palette.selectedRowBg : palette.subtleBg)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .strokeBorder(palette.hairline, lineWidth: 1)
                            )
                        }
                        .buttonStyle(.plain)
                        .background(
                            GeometryReader { geo in
                                Color.clear
                                    .onAppear { ignoreBtnFrame = geo.frame(in: .named("flowsDropdownSpace")) }
                                    .onChange(of: geo.frame(in: .named("flowsDropdownSpace"))) { _, f in ignoreBtnFrame = f }
                            }
                        )
                    }

                    if let sinceText = store.formattedFlowSinceTime {
                        HStack(spacing: 5) {
                            Button {
                                store.startFreshTimerFromNow()
                            } label: {
                                HStack(spacing: 5) {
                                    Circle()
                                        .fill(palette.blue)
                                        .frame(width: 5, height: 5)
                                    Text("\(sinceText) 起")
                                        .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                                        .monospacedDigit()
                                        .foregroundStyle(palette.primaryText)
                                }
                            }
                            .buttonStyle(.plain)
                            .help("已过滤 \(store.hiddenOlderFlowsCount) 条旧记录；点击重设为现在")

                            Button {
                                store.resetFlowTimerFilter()
                            } label: {
                                Image(systemName: "xmark")
                                    .font(.system(size: 9, weight: .semibold))
                                    .foregroundStyle(palette.mutedText)
                                    .frame(width: 14, height: 14)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .help("恢复显示全部 \(store.hiddenOlderFlowsCount) 条旧记录")
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5.5)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(palette.blue.opacity(0.11))
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .strokeBorder(palette.blue.opacity(0.28), lineWidth: 1)
                        )
                    } else {
                        Button {
                            store.startFreshTimerFromNow()
                        } label: {
                            Text("重新计时")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.primaryText)
                                .padding(.horizontal, 10)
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
                        .help("过滤掉当前之前的所有旧记录，从此刻开始重新统计")
                    }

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

                if store.flowViewMode == .summary {
                    summaryContentView(rows: rows)
                } else {
                // Column Headers (Balanced widths: Provider + wider Process + flexible Target)
                HStack(spacing: 12) {
                    Text("时间").frame(width: 60, alignment: .leading)
                    Text("服务").frame(width: 64, alignment: .leading)
                    Text("进程").frame(width: 124, alignment: .leading)
                    Text("访问目标").frame(minWidth: 160, maxWidth: .infinity, alignment: .leading)
                    Text("出口 IP").frame(width: 184, alignment: .leading)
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
                            VStack(spacing: 10) {
                                Text(store.flowSinceDate != nil
                                     ? "已从 \(store.formattedFlowSinceTime ?? "") 重新计时，等待新流量"
                                     : "当前筛选下暂无连接记录")
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(palette.mutedText)

                                if store.hiddenOlderFlowsCount > 0 {
                                    Button {
                                        store.resetFlowTimerFilter()
                                    } label: {
                                        Text("恢复 \(store.hiddenOlderFlowsCount) 条旧记录")
                                            .font(.system(size: 12, weight: .medium))
                                            .foregroundStyle(palette.blue)
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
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
                }

                // Instant Undo Toast right above Inspector Bar when a domain was just ignored
                if let undo = store.recentIgnoreUndo {
                    Rectangle()
                        .fill(palette.hairline)
                        .frame(height: 1)

                    HStack(spacing: 10) {
                        Circle()
                            .fill(palette.amber)
                            .frame(width: 6, height: 6)
                        Text("已忽略 \(undo.pattern)")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.primaryText)
                            .lineLimit(1)
                            .truncationMode(.middle)

                        Spacer()

                        Button {
                            withAnimation(.easeOut(duration: 0.15)) {
                                store.undoRecentIgnore()
                            }
                        } label: {
                            Text("撤销")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.blue)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 20)
                    .padding(.vertical, 8)
                    .background(palette.cardBg)
                    .transition(.opacity)
                }

                if store.flowViewMode == .detail {
                Rectangle()
                    .fill(palette.hairline)
                    .frame(height: 1)

                // Bottom Inspector Bar (Clear Proxy vs Target wording, clean PID without comma, 1-click Ignore)
                HStack(spacing: 12) {
                    if let item = inspected {
                        let endpointPrefix: String = {
                            switch item.pathKind {
                            case .proxy: return "经由代理"
                            case .tun: return "虚拟地址"
                            case .direct: return "目标"
                            case .blocked: return "已拦截"
                            }
                        }()

                        let inspectorText = item.pathKind == .blocked
                            ? "已拦截 \(item.targetDomain) · 原因：\(item.blockReason ?? item.commandLine)"
                            : "\(endpointPrefix) \(item.targetEndpoint) · PID \(String(item.pid)) · \(item.commandLine)"
                        Text(inspectorText)
                            .font(.system(size: 11.5, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(item.pathKind == .blocked ? palette.red : palette.mutedText)
                            .lineLimit(1)
                            .truncationMode(.middle)

                        Spacer(minLength: 8)

                        Button {
                            store.startFreshTimerFrom(flow: item)
                        } label: {
                            Text("从此条起")
                                .font(.system(size: 11.5, weight: .medium))
                                .foregroundStyle(palette.secondaryText)
                                .fixedSize()
                                .padding(.horizontal, 8)
                                .padding(.vertical, 2.5)
                                .background(
                                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                                        .fill(palette.triggerBg)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                                        .strokeBorder(palette.hairline, lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)
                        .help("过滤掉 \(item.formattedTime) 之前的旧记录，从这一条开始重新计时")

                        Button {
                            store.addIgnoredDomain(item.targetDomain)
                        } label: {
                            Text("忽略")
                                .font(.system(size: 11.5, weight: .medium))
                                .foregroundStyle(palette.secondaryText)
                                .fixedSize()
                                .padding(.horizontal, 8)
                                .padding(.vertical, 2.5)
                                .background(
                                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                                        .fill(palette.triggerBg)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                                        .strokeBorder(palette.hairline, lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)
                        .help("忽略 \(item.targetDomain)，不再上报也不再触发直连提醒")

                        Text("节点：\(item.exitNode)")
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.mutedText)
                            .fixedSize()
                    } else {
                        Text("无选中记录")
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.mutedText)
                        Spacer()
                    }
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 9)
                .background(palette.subtleBg)
                }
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

            if isIgnoreListOpen {
                ZStack(alignment: .topLeading) {
                    Color.black.opacity(0.001)
                        .contentShape(Rectangle())
                        .onTapGesture {
                            withAnimation(.easeOut(duration: 0.12)) {
                                isIgnoreListOpen = false
                            }
                        }

                    ignoreListMenu
                        .offset(
                            x: max(16, ignoreBtnFrame.maxX - 280),
                            y: ignoreBtnFrame.maxY + 6
                        )
                        .transition(.opacity.combined(with: .scale(scale: 0.97, anchor: .topTrailing)))
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                .zIndex(998)
            }
        }
    }

    private var ignoreListMenu: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("忽略名单（\(store.ignoredDomains.count)）")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(palette.primaryText)
                Spacer()
                if !store.ignoredDomains.isEmpty {
                    Button("全部恢复") {
                        withAnimation(.easeOut(duration: 0.14)) {
                            store.clearAllIgnoredDomains()
                            isIgnoreListOpen = false
                        }
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(palette.blue)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)

            Rectangle().fill(palette.hairline).frame(height: 1)

            if store.ignoredDomains.isEmpty {
                Text("暂无忽略域名")
                    .font(.system(size: 12))
                    .foregroundStyle(palette.mutedText)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 18)
            } else {
                ScrollView {
                    VStack(spacing: 2) {
                        ForEach(store.ignoredDomains) { rule in
                            HStack(spacing: 8) {
                                Text(rule.pattern)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(palette.primaryText)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer(minLength: 8)
                                Button("恢复") {
                                    withAnimation(.easeOut(duration: 0.14)) {
                                        store.removeIgnoredDomain(rule.id)
                                        if store.ignoredDomains.isEmpty {
                                            isIgnoreListOpen = false
                                        }
                                    }
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 11.5, weight: .medium))
                                .foregroundStyle(palette.blue)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.subtleBg))
                        }
                    }
                    .padding(8)
                }
                .frame(maxHeight: 220)
            }
        }
        .frame(width: 280)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(palette.menuBg))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(palette.menuBorder, lineWidth: 1))
        .shadow(color: Color.black.opacity(palette.isDark ? 0.52 : 0.14), radius: 18, x: 0, y: 10)
    }

    // MARK: - Grouped Summary View (By Process / Target / Exit IP / Path)

    @ViewBuilder
    private func summaryContentView(rows: [FlowRecord]) -> some View {
        let groups = store.groupedFlows
        let totalBytes = rows.reduce(UInt64(0)) { $0 + $1.bytesTransferred }

        VStack(spacing: 0) {
            // Dimension Selector Bar
            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    ForEach(FlowGroupDimension.allCases) { dim in
                        let active = (store.flowGroupDimension == dim)
                        Button {
                            withAnimation(.easeOut(duration: 0.14)) {
                                store.flowGroupDimension = dim
                                expandedGroupIDs.removeAll()
                            }
                        } label: {
                            Text(dim.title)
                                .font(.system(size: 11.5, weight: active ? .medium : .regular))
                                .foregroundStyle(active ? palette.primaryText : palette.mutedText)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4.5)
                                .background(
                                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                                        .fill(active ? palette.selectedRowBg : palette.subtleBg)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                                        .strokeBorder(active ? palette.triggerBorder : Color.clear, lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)
                    }
                }

                Spacer()

                Text("共 \(groups.count) 组 · \(rows.count) 条 · \(AppStore.formatByteCount(totalBytes))")
                    .font(.system(size: 11.5, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(palette.mutedText)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 9)
            .background(palette.subtleBg.opacity(0.5))

            Rectangle().fill(palette.hairline).frame(height: 1)

            ScrollView {
                LazyVStack(spacing: 10) {
                    if groups.isEmpty {
                        VStack(spacing: 10) {
                            Text(store.flowSinceDate != nil
                                 ? "已从 \(store.formattedFlowSinceTime ?? "") 重新计时，等待新流量"
                                 : "当前筛选下暂无可汇总的连接记录")
                                .font(.system(size: 12.5))
                                .foregroundStyle(palette.mutedText)

                            if store.hiddenOlderFlowsCount > 0 {
                                Button("恢复 \(store.hiddenOlderFlowsCount) 条旧记录") {
                                    store.resetFlowTimerFilter()
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.blue)
                            }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 48)
                    } else {
                        ForEach(groups) { group in
                            summaryGroupCard(group)
                        }
                    }
                }
                .padding(16)
            }
        }
    }

    @ViewBuilder
    private func summaryGroupCard(_ group: FlowGroupSummary) -> some View {
        let isExpanded = expandedGroupIDs.contains(group.id)
        let barColor: Color = group.hasDirect ? palette.red : (group.hasSplit ? palette.amber : palette.blue)

        VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(.easeOut(duration: 0.16)) {
                    if isExpanded {
                        expandedGroupIDs.remove(group.id)
                    } else {
                        expandedGroupIDs.insert(group.id)
                    }
                }
            } label: {
                VStack(alignment: .leading, spacing: 9) {
                    HStack(spacing: 10) {
                        Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(palette.mutedText)
                            .frame(width: 12)

                        if store.flowGroupDimension == .exitIP {
                            Flag43View(countryCode: group.primaryCountryCode, height: 15)
                        }

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 8) {
                                Text(group.title)
                                    .font(.system(size: 13, weight: .semibold, design: store.flowGroupDimension == .exitIP ? .monospaced : .default))
                                    .foregroundStyle(palette.primaryText)
                                    .lineLimit(1)

                                if group.hasDirect {
                                    Text("含直连")
                                        .font(.system(size: 10.5, weight: .medium))
                                        .foregroundStyle(palette.red)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1.5)
                                        .background(Capsule().fill(palette.red.opacity(0.14)))
                                } else if group.uniqueExitCount > 1 {
                                    Text("\(group.uniqueExitCount) 出口分叉")
                                        .font(.system(size: 10.5, weight: .medium))
                                        .foregroundStyle(palette.amber)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1.5)
                                        .background(Capsule().fill(palette.amber.opacity(0.14)))
                                }
                            }

                            Text(group.subtitle)
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.mutedText)
                                .lineLimit(1)
                        }

                        Spacer(minLength: 10)

                        if store.flowGroupDimension != .exitIP {
                            HStack(spacing: 6) {
                                Flag43View(countryCode: group.primaryCountryCode, height: 12)
                                Text(group.primaryExitIP)
                                    .font(.system(size: 11.5, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundStyle(group.hasDirect ? palette.red : (group.hasSplit ? palette.amber : palette.secondaryText))
                            }
                        }

                        Text("\(group.flowCount) 次 · \(group.percentage)%")
                            .font(.system(size: 12, weight: .medium, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(palette.primaryText)
                            .frame(width: 92, alignment: .trailing)

                        Text(group.formattedBytes)
                            .font(.system(size: 12, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(palette.mutedText)
                            .frame(width: 68, alignment: .trailing)

                        Text(group.latestTime)
                            .font(.system(size: 11.5, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(palette.mutedText)
                            .frame(width: 58, alignment: .trailing)
                    }

                    GeometryReader { geo in
                        ZStack(alignment: .leading) {
                            Capsule().fill(palette.subtleBg)
                            Capsule()
                                .fill(barColor)
                                .frame(width: max(6, geo.size.width * CGFloat(group.percentage) / 100.0))
                        }
                    }
                    .frame(height: 4)
                    .padding(.leading, 22)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded {
                Rectangle().fill(palette.hairline).frame(height: 1)

                VStack(spacing: 0) {
                    ForEach(Array(group.subItems.enumerated()), id: \.element.id) { idx, sub in
                        if idx > 0 {
                            Rectangle().fill(palette.hairline.opacity(0.6)).frame(height: 1)
                        }
                        HStack(spacing: 10) {
                            Text(sub.label)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(palette.secondaryText)
                                .lineLimit(1)
                                .truncationMode(.middle)

                            Spacer(minLength: 8)

                            HStack(spacing: 6) {
                                Flag43View(countryCode: sub.exitCountryCode, height: 11)
                                Text("\(sub.exitIP) \(sub.exitCountryName)")
                                    .font(.system(size: 11.5, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundStyle(sub.isAlert ? palette.red : (sub.isSplit ? palette.amber : palette.primaryText))
                            }

                            Text(sub.pathKind.label)
                                .font(.system(size: 11, weight: sub.isAlert ? .medium : .regular))
                                .foregroundStyle(sub.isAlert ? palette.red : palette.mutedText)
                                .frame(width: 34, alignment: .leading)

                            Text("\(sub.count) 次")
                                .font(.system(size: 11.5, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(palette.mutedText)
                                .frame(width: 44, alignment: .trailing)

                            Text(sub.formattedBytes)
                                .font(.system(size: 11.5, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(palette.mutedText)
                                .frame(width: 62, alignment: .trailing)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 8)
                    }

                    if group.drillSearch != nil || group.drillPathFilter != nil {
                        Rectangle().fill(palette.hairline.opacity(0.6)).frame(height: 1)
                        HStack {
                            Spacer()
                            Button {
                                if let q = group.drillSearch {
                                    store.searchText = q
                                }
                                if let pf = group.drillPathFilter {
                                    store.flowFilter = pf
                                }
                                store.flowViewMode = .detail
                            } label: {
                                Text("查看对应明细 →")
                                    .font(.system(size: 11.5, weight: .medium))
                                    .foregroundStyle(palette.blue)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 7)
                    }
                }
                .background(palette.subtleBg.opacity(0.45))
            }
        }
        .background(RoundedRectangle(cornerRadius: 11, style: .continuous).fill(palette.cardBg))
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(group.hasDirect ? palette.red.opacity(0.30) : (group.hasSplit ? palette.amber.opacity(0.30) : palette.cardBorder), lineWidth: 1)
        )
    }

    @ViewBuilder
    private func flowRow(flow: FlowRecord, heroCC: String, isSelected: Bool) -> some View {
        let isDirect = (flow.pathKind == .direct)
        let isBlocked = (flow.pathKind == .blocked)
        let isSplit = !isDirect && !isBlocked && (flow.exitCountryCode != heroCC)
        let isHovered = (hoveredID == flow.id)

        HStack(spacing: 12) {
            Text(flow.formattedTime)
                .font(.system(size: 12, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(palette.mutedText)
                .frame(width: 60, alignment: .leading)

            Text(store.providerName(for: flow.appRuleID))
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(palette.secondaryText)
                .lineLimit(1)
                .frame(width: 64, alignment: .leading)

            Text(flow.processName)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(isBlocked ? palette.blue : palette.primaryText)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(width: 124, alignment: .leading)

            Text(flow.targetDomain)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(palette.primaryText)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(minWidth: 160, maxWidth: .infinity, alignment: .leading)

            HStack(spacing: 7) {
                if !flow.exitCountryCode.isEmpty {
                    Flag43View(countryCode: flow.exitCountryCode, height: 13)
                }
                Text(flow.exitIP)
                    .font(.system(size: 12, weight: (isDirect || isBlocked) ? .semibold : .regular, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(isDirect ? palette.red : (isBlocked ? palette.blue : (isSplit ? palette.amber : palette.primaryText)))
                    .lineLimit(1)
                if !flow.exitCountryName.isEmpty {
                    Text(flow.exitCountryName)
                        .font(.system(size: 12))
                        .foregroundStyle(isDirect ? palette.red : palette.mutedText)
                        .lineLimit(1)
                }
            }
            .frame(width: 184, alignment: .leading)

            Text(flow.pathKind.label)
                .font(.system(size: 12, weight: (isDirect || isBlocked) ? .medium : .regular))
                .foregroundStyle(isDirect ? palette.red : (isBlocked ? palette.blue : palette.mutedText))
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
        .contextMenu {
            Button("从此条开始计时（过滤更早记录）") {
                store.startFreshTimerFrom(flow: flow)
            }
            Button("忽略此域名（\(flow.targetDomain)）") {
                store.addIgnoredDomain(flow.targetDomain)
            }
            if !flow.processName.isEmpty {
                Button("忽略此进程（\(flow.processName)）") {
                    store.addIgnoredProcess(flow.processName)
                }
            }
        }
        .onHover { inside in
            hoveredID = inside ? flow.id : (hoveredID == flow.id ? nil : hoveredID)
        }
    }
}
