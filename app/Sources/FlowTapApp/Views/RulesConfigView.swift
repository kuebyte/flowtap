import SwiftUI

struct RulesConfigView: View {
    @Bindable var store: AppStore
    let palette: FlowTapPalette

    @State private var showAddAppSheet = false
    @State private var showAddDomainField = false
    @State private var newDomainInput = ""
    @State private var showAddIgnoredField = false
    @State private var newIgnoredInput = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 26) {
                // Section 1: Monitored Apps / Processes
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("监听应用 / 进程")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(palette.primaryText)
                        Spacer()
                        Button {
                            showAddAppSheet = true
                        } label: {
                            Text("+ 添加")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.blue)
                        }
                        .buttonStyle(.plain)
                    }

                    VStack(spacing: 0) {
                        ForEach(Array(store.appRules.enumerated()), id: \.element.id) { idx, rule in
                            if idx > 0 {
                                Rectangle().fill(palette.hairline).frame(height: 1)
                            }
                            HStack(spacing: 12) {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(rule.name)
                                        .font(.system(size: 12.5, weight: .medium))
                                        .foregroundStyle(rule.enabled ? palette.primaryText : palette.mutedText)
                                    Text(rule.subtitle)
                                        .font(.system(size: 11.5, design: .monospaced))
                                        .foregroundStyle(palette.mutedText)
                                        .lineLimit(1)
                                }

                                Spacer()

                                Button {
                                    store.toggleAppScopeMode(rule.id)
                                } label: {
                                    Text(rule.isDomainScoped ? "仅关联域名" : "全部流量")
                                        .font(.system(size: 11, weight: .medium))
                                        .foregroundStyle(rule.isDomainScoped ? palette.blue : palette.mutedText)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(
                                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                                .fill(rule.isDomainScoped ? palette.blue.opacity(0.12) : palette.subtleBg)
                                        )
                                }
                                .buttonStyle(.plain)
                                .help("点击切换：仅记录命中监听域名的流量 / 记录该应用全部流量")

                                Button {
                                    store.toggleAppRule(rule.id)
                                } label: {
                                    Text(rule.enabled ? "已启用" : "已停用")
                                        .font(.system(size: 12, weight: .medium))
                                        .foregroundStyle(rule.enabled ? palette.green : palette.mutedText)
                                }
                                .buttonStyle(.plain)

                                Button {
                                    store.removeAppRule(rule.id)
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 10, weight: .medium))
                                        .foregroundStyle(palette.mutedText)
                                        .frame(width: 22, height: 22)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 12)
                        }
                    }
                    .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(palette.cardBg))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(palette.cardBorder, lineWidth: 1))
                }

                // Section 2: Monitored Domains
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("监听域名")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(palette.primaryText)
                        Spacer()
                        Button {
                            withAnimation(.easeOut(duration: 0.14)) {
                                showAddDomainField.toggle()
                            }
                        } label: {
                            Text(showAddDomainField ? "完成" : "+ 添加域名")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.blue)
                        }
                        .buttonStyle(.plain)
                    }

                    VStack(alignment: .leading, spacing: 12) {
                        if showAddDomainField {
                            HStack(spacing: 8) {
                                TextField("输入域名，如 *.openai.com 或 api.example.com", text: $newDomainInput)
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(palette.primaryText)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 7)
                                    .background(RoundedRectangle(cornerRadius: 8).fill(palette.subtleBg))
                                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(palette.hairline, lineWidth: 1))
                                    .onSubmit { commitDomain() }

                                Button("加入") {
                                    commitDomain()
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.blue)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 7)
                                .background(RoundedRectangle(cornerRadius: 8).fill(palette.blue.opacity(0.14)))
                            }
                        }

                        FlowWrapLayout(horizontalSpacing: 14, verticalSpacing: 10) {
                            ForEach(store.domainRules) { rule in
                                HStack(spacing: 6) {
                                    Text(rule.pattern)
                                        .font(.system(size: 12, design: .monospaced))
                                        .foregroundStyle(palette.secondaryText)
                                    Button {
                                        store.removeDomainRule(rule.id)
                                    } label: {
                                        Image(systemName: "xmark")
                                            .font(.system(size: 9, weight: .semibold))
                                            .foregroundStyle(palette.mutedText)
                                    }
                                    .buttonStyle(.plain)
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.subtleBg))
                            }
                        }
                    }
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(palette.cardBg))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(palette.cardBorder, lineWidth: 1))
                }

                // Section 2.5: Ignored Domains (Suppress non-AI noise & leak alerts)
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("忽略名单")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(palette.primaryText)
                        Text("不上报也不触发直连告警，随时可撤回")
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.mutedText)
                        Spacer()
                        if !store.ignoredDomains.isEmpty {
                            Button("全部恢复") {
                                store.clearAllIgnoredDomains()
                            }
                            .buttonStyle(.plain)
                            .font(.system(size: 12))
                            .foregroundStyle(palette.mutedText)
                        }
                        Button {
                            withAnimation(.easeOut(duration: 0.14)) {
                                showAddIgnoredField.toggle()
                            }
                        } label: {
                            Text(showAddIgnoredField ? "完成" : "+ 添加忽略")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.blue)
                        }
                        .buttonStyle(.plain)
                    }

                    VStack(alignment: .leading, spacing: 12) {
                        if showAddIgnoredField {
                            HStack(spacing: 8) {
                                TextField("输入要忽略的域名，如 statsig.anthropic.com 或 *.example.com", text: $newIgnoredInput)
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(palette.primaryText)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 7)
                                    .background(RoundedRectangle(cornerRadius: 8).fill(palette.subtleBg))
                                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(palette.hairline, lineWidth: 1))
                                    .onSubmit { commitIgnored() }

                                Button("忽略") {
                                    commitIgnored()
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.blue)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 7)
                                .background(RoundedRectangle(cornerRadius: 8).fill(palette.blue.opacity(0.14)))
                            }
                        }

                        if store.ignoredDomains.isEmpty {
                            Text("暂无忽略域名（也可以在「实时流量」选中或右键某条记录一键忽略）")
                                .font(.system(size: 12))
                                .foregroundStyle(palette.mutedText)
                        } else {
                            FlowWrapLayout(horizontalSpacing: 14, verticalSpacing: 10) {
                                ForEach(store.ignoredDomains) { rule in
                                    HStack(spacing: 6) {
                                        Text(rule.pattern)
                                            .font(.system(size: 12, design: .monospaced))
                                            .foregroundStyle(palette.mutedText)
                                        Button {
                                            store.removeIgnoredDomain(rule.id)
                                        } label: {
                                            Image(systemName: "xmark")
                                                .font(.system(size: 9, weight: .semibold))
                                                .foregroundStyle(palette.mutedText)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.subtleBg))
                                }
                            }
                        }
                    }
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(palette.cardBg))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(palette.cardBorder, lineWidth: 1))
                }

                // Section 3: Appearance & Menu Bar Preferences (Unified, Clean)
                VStack(alignment: .leading, spacing: 10) {
                    Text("外观与状态栏")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(palette.primaryText)

                    VStack(spacing: 0) {
                        prefRow("界面风格") {
                            UnifiedSegmentControl(
                                items: UIStyle.allCases.map { ($0, $0.title, nil) },
                                selection: $store.uiStyle,
                                palette: palette
                            )
                        }
                        Rectangle().fill(palette.hairline).frame(height: 1)
                        prefRow("深浅主题") {
                            UnifiedSegmentControl(
                                items: AppearancePreference.allCases.map { ($0, $0.title, nil) },
                                selection: $store.appearance,
                                palette: palette
                            )
                        }
                        Rectangle().fill(palette.hairline).frame(height: 1)
                        prefRow("状态栏显示") {
                            UnifiedSegmentControl(
                                items: MenuBarFormat.allCases.map { ($0, $0.previewTitle, nil) },
                                selection: $store.menuBarFormat,
                                palette: palette
                            )
                        }
                    }
                    .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(palette.cardBg))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(palette.cardBorder, lineWidth: 1))
                }
            }
            .padding(24)
        }
        .sheet(isPresented: $showAddAppSheet) {
            AddAppRuleSheet(store: store, palette: palette, isPresented: $showAddAppSheet)
        }
    }

    private func commitDomain() {
        store.addDomainRule(newDomainInput)
        newDomainInput = ""
    }

    private func commitIgnored() {
        store.addIgnoredDomain(newIgnoredInput)
        newIgnoredInput = ""
    }

    @ViewBuilder
    private func prefRow<Content: View>(_ label: String, @ViewBuilder content: () -> Content) -> some View {
        HStack {
            Text(label)
                .font(.system(size: 12.5))
                .foregroundStyle(palette.primaryText)
            Spacer()
            content()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 11)
    }
}

// MARK: - Sheet for Picking Real Running macOS Apps or Custom CLI Keyword

private struct AddAppRuleSheet: View {
    @Bindable var store: AppStore
    let palette: FlowTapPalette
    @Binding var isPresented: Bool

    @State private var runningApps: [RunningMacApp] = []
    @State private var customName = ""
    @State private var customKeyword = ""
    @State private var includeChildren = true
    @State private var filterText = ""

    private var filteredApps: [RunningMacApp] {
        let q = filterText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return runningApps }
        return runningApps.filter {
            $0.name.lowercased().contains(q) || $0.bundlePath.lowercased().contains(q)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Text("添加监听应用或 CLI 进程")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(palette.primaryText)
                Spacer()
                Button("关闭") { isPresented = false }
                    .buttonStyle(.plain)
                    .font(.system(size: 12))
                    .foregroundStyle(palette.mutedText)
            }

            // Custom CLI Process Keyword
            VStack(alignment: .leading, spacing: 8) {
                Text("方式一：CLI / 命令行关键词")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(palette.mutedText)
                HStack(spacing: 8) {
                    TextField("显示名（如 Codex CLI）", text: $customName)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12))
                        .foregroundStyle(palette.primaryText)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(RoundedRectangle(cornerRadius: 8).fill(palette.subtleBg))
                        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(palette.hairline, lineWidth: 1))

                    TextField("进程/命令关键词（如 codex）", text: $customKeyword)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(palette.primaryText)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(RoundedRectangle(cornerRadius: 8).fill(palette.subtleBg))
                        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(palette.hairline, lineWidth: 1))

                    Button("添加") {
                        let name = customName.isEmpty ? customKeyword : customName
                        store.addAppRule(name: name, kind: .commandKeyword, pattern: customKeyword, includeChildren: includeChildren)
                        isPresented = false
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(palette.blue)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(RoundedRectangle(cornerRadius: 8).fill(palette.blue.opacity(0.14)))
                    .disabled(customKeyword.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }

            Rectangle().fill(palette.hairline).frame(height: 1)

            // Real Running macOS Apps from NSWorkspace
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("方式二：从本机正在运行的应用选择")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(palette.mutedText)
                    Spacer()
                    TextField("筛选应用名…", text: $filterText)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12))
                        .foregroundStyle(palette.primaryText)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .frame(width: 150)
                        .background(RoundedRectangle(cornerRadius: 7).fill(palette.subtleBg))
                        .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(palette.hairline, lineWidth: 1))
                }

                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(filteredApps.enumerated()), id: \.element.id) { idx, app in
                            if idx > 0 {
                                Rectangle().fill(palette.hairline).frame(height: 1)
                            }
                            Button {
                                store.addAppRule(name: app.name, kind: .bundlePath, pattern: app.bundlePath, includeChildren: true)
                                isPresented = false
                            } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(app.name)
                                            .font(.system(size: 12.5, weight: .medium))
                                            .foregroundStyle(palette.primaryText)
                                        Text(app.bundlePath)
                                            .font(.system(size: 11, design: .monospaced))
                                            .foregroundStyle(palette.mutedText)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                    }
                                    Spacer()
                                    Text("选择")
                                        .font(.system(size: 11.5, weight: .medium))
                                        .foregroundStyle(palette.blue)
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 9)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .frame(height: 220)
                .background(RoundedRectangle(cornerRadius: 10).fill(palette.cardBg))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(palette.cardBorder, lineWidth: 1))
            }
        }
        .padding(20)
        .frame(width: 480)
        .background(palette.windowBg)
        .onAppear {
            runningApps = RunningAppsDiscovery.currentApps()
        }
    }
}

// MARK: - Lightweight Wrapping Flow Layout for Domain Tags

private struct FlowWrapLayout: Layout {
    var horizontalSpacing: CGFloat = 10
    var verticalSpacing: CGFloat = 8

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? 400
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0

        for sub in subviews {
            let sz = sub.sizeThatFits(.unspecified)
            if x + sz.width > maxWidth && x > 0 {
                x = 0
                y += rowHeight + verticalSpacing
                rowHeight = 0
            }
            x += sz.width + horizontalSpacing
            rowHeight = max(rowHeight, sz.height)
        }
        return CGSize(width: maxWidth, height: y + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX
        var y = bounds.minY
        var rowHeight: CGFloat = 0

        for sub in subviews {
            let sz = sub.sizeThatFits(.unspecified)
            if x + sz.width > bounds.maxX && x > bounds.minX {
                x = bounds.minX
                y += rowHeight + verticalSpacing
                rowHeight = 0
            }
            sub.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(sz))
            x += sz.width + horizontalSpacing
            rowHeight = max(rowHeight, sz.height)
        }
    }
}
