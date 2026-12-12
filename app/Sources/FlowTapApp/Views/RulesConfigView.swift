import SwiftUI

struct RulesConfigView: View {
    @Bindable var store: AppStore
    let palette: FlowTapPalette

    @State private var showAddProviderSheet = false
    @State private var expandedProviderIDs: Set<String> = []
    @State private var addingDomainForID: String? = nil
    @State private var newDomainInput = ""
    @State private var showAddIgnoredField = false
    @State private var newIgnoredInput = ""
    @State private var showAddIgnoredProcField = false
    @State private var newIgnoredProcInput = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 26) {
                // Section 1: AI Providers (Unified Monitoring & Guard Dimension)
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 10) {
                        Text("监听服务")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(palette.primaryText)
                        Text("自动聚合终端、IDE、浏览器等所有客户端对目标域名的访问")
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.mutedText)
                        Spacer()
                        if let ver = store.liveStatus?.rulesetVersion, !ver.isEmpty {
                            Text("v\(ver)")
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(palette.mutedText)
                        }
                        Button {
                            store.updateRulesetNow()
                        } label: {
                            HStack(spacing: 4) {
                                if store.isUpdatingRuleset {
                                    ProgressView()
                                        .controlSize(.mini)
                                        .scaleEffect(0.75)
                                }
                                Text(store.isUpdatingRuleset ? "更新中…" : "更新名单")
                                    .font(.system(size: 11.5, weight: .medium))
                            }
                            .foregroundStyle(palette.secondaryText)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3.5)
                            .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(palette.triggerBg))
                            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(palette.hairline, lineWidth: 1))
                        }
                        .buttonStyle(.plain)
                        .disabled(store.isUpdatingRuleset)
                        Button {
                            showAddProviderSheet = true
                        } label: {
                            Text("+ 添加服务")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.blue)
                        }
                        .buttonStyle(.plain)
                    }

                    if let msg = store.rulesetToast {
                        HStack(spacing: 6) {
                            Circle().fill(palette.green).frame(width: 6, height: 6)
                            Text(msg)
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.secondaryText)
                            Spacer()
                        }
                    } else if let err = store.rulesetError {
                        HStack(spacing: 6) {
                            Circle().fill(palette.red).frame(width: 6, height: 6)
                            Text(err)
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.red)
                            Spacer()
                        }
                    }

                    VStack(spacing: 0) {
                        ForEach(Array(store.providers.enumerated()), id: \.element.id) { idx, provider in
                            if idx > 0 {
                                Rectangle().fill(palette.hairline).frame(height: 1)
                            }
                            providerRow(provider)
                        }
                    }
                    .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(palette.cardBg))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(palette.cardBorder, lineWidth: 1))
                }

                // Section 2: Ignored Domains
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("忽略域名")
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
                                TextField("输入要忽略的域名，如 statsig.anthropic.com", text: $newIgnoredInput)
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(palette.primaryText)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 7)
                                    .background(RoundedRectangle(cornerRadius: 8).fill(palette.subtleBg))
                                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(palette.hairline, lineWidth: 1))
                                    .onSubmit { commitIgnored() }

                                Button("忽略") { commitIgnored() }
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
                            FlowWrapLayout(horizontalSpacing: 10, verticalSpacing: 8) {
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

                // Section 2.5: Ignored Processes (Suppresses noisy VM / Emulator processes)
                ignoredProcessesSection

                // Section 3: Appearance & Menu Bar Preferences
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
        .sheet(isPresented: $showAddProviderSheet) {
            AddProviderSheet(store: store, palette: palette, isPresented: $showAddProviderSheet)
        }
    }

    private var ignoredProcessesSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("忽略进程")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(palette.primaryText)
                Text("模拟器、虚拟机等进程不计入监控与直连告警，支持 * 通配")
                    .font(.system(size: 11.5))
                    .foregroundStyle(palette.mutedText)
                Spacer()
                if !store.ignoredProcesses.isEmpty {
                    Button("全部恢复") {
                        store.clearAllIgnoredProcesses()
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 12))
                    .foregroundStyle(palette.mutedText)
                }
                Button {
                    withAnimation(.easeOut(duration: 0.14)) {
                        showAddIgnoredProcField.toggle()
                    }
                } label: {
                    Text(showAddIgnoredProcField ? "完成" : "+ 添加进程")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(palette.blue)
                }
                .buttonStyle(.plain)
            }

            VStack(alignment: .leading, spacing: 12) {
                if showAddIgnoredProcField {
                    HStack(spacing: 8) {
                        TextField("输入进程名或通配，如 qemu-system-*", text: $newIgnoredProcInput)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(palette.primaryText)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(RoundedRectangle(cornerRadius: 8).fill(palette.subtleBg))
                            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(palette.hairline, lineWidth: 1))
                            .onSubmit { commitIgnoredProcess() }

                        Button("忽略") { commitIgnoredProcess() }
                            .buttonStyle(.plain)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.blue)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(RoundedRectangle(cornerRadius: 8).fill(palette.blue.opacity(0.14)))
                    }
                }

                if store.ignoredProcesses.isEmpty {
                    Text("暂无忽略进程（也可在「实时流量」右键某条记录一键忽略）")
                        .font(.system(size: 12))
                        .foregroundStyle(palette.mutedText)
                } else {
                    FlowWrapLayout(horizontalSpacing: 10, verticalSpacing: 8) {
                        ForEach(store.ignoredProcesses) { rule in
                            HStack(spacing: 6) {
                                Text(rule.pattern)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(palette.mutedText)
                                Button {
                                    store.removeIgnoredProcess(rule.id)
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
    }

    private func commitIgnoredProcess() {
        let cleaned = newIgnoredProcInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return }
        store.addIgnoredProcess(cleaned)
        newIgnoredProcInput = ""
    }

    @ViewBuilder
    private func providerRow(_ provider: AIProvider) -> some View {
        let isExpanded = expandedProviderIDs.contains(provider.id)
        let isAddingDomain = (addingDomainForID == provider.id)

        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Button {
                    withAnimation(.easeOut(duration: 0.16)) {
                        if isExpanded {
                            expandedProviderIDs.remove(provider.id)
                            if addingDomainForID == provider.id {
                                addingDomainForID = nil
                            }
                        } else {
                            expandedProviderIDs.insert(provider.id)
                        }
                    }
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(palette.mutedText)
                            .frame(width: 12)

                        Text(provider.name)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(provider.enabled ? palette.primaryText : palette.mutedText)

                        Text("\(provider.domains.count) 个域名")
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.mutedText)

                        if !isExpanded, !provider.domains.isEmpty {
                            let preview = provider.domains.prefix(3).joined(separator: ", ")
                            Text(provider.domains.count > 3 ? "\(preview) …" : preview)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(palette.mutedText.opacity(0.75))
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }

                        Spacer(minLength: 8)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Button {
                    withAnimation(.easeOut(duration: 0.14)) {
                        if isAddingDomain {
                            addingDomainForID = nil
                        } else {
                            expandedProviderIDs.insert(provider.id)
                            addingDomainForID = provider.id
                            newDomainInput = ""
                        }
                    }
                } label: {
                    Text(isAddingDomain ? "完成" : "+ 域名")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(palette.blue)
                }
                .buttonStyle(.plain)

                Button {
                    store.toggleProviderEnabled(provider.id)
                } label: {
                    Text(provider.enabled ? "已启用" : "已停用")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(provider.enabled ? palette.green : palette.mutedText)
                }
                .buttonStyle(.plain)

                Button {
                    expandedProviderIDs.remove(provider.id)
                    if addingDomainForID == provider.id {
                        addingDomainForID = nil
                    }
                    store.removeProvider(provider.id)
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(palette.mutedText)
                        .frame(width: 22, height: 22)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }

            if isExpanded {
                if isAddingDomain {
                    HStack(spacing: 8) {
                        TextField("添加域名，如 *.example.com", text: $newDomainInput)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(palette.primaryText)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(RoundedRectangle(cornerRadius: 7).fill(palette.subtleBg))
                            .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(palette.hairline, lineWidth: 1))
                            .onSubmit {
                                store.addDomain(to: provider.id, pattern: newDomainInput)
                                newDomainInput = ""
                            }

                        Button("加入") {
                            store.addDomain(to: provider.id, pattern: newDomainInput)
                            newDomainInput = ""
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(palette.blue)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(RoundedRectangle(cornerRadius: 7).fill(palette.blue.opacity(0.14)))
                    }
                }

                FlowWrapLayout(horizontalSpacing: 8, verticalSpacing: 7) {
                    ForEach(provider.domains, id: \.self) { dom in
                        HStack(spacing: 5) {
                            Text(dom)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(provider.enabled ? palette.secondaryText : palette.mutedText)
                            Button {
                                store.removeDomain(from: provider.id, pattern: dom)
                            } label: {
                                Image(systemName: "xmark")
                                    .font(.system(size: 8.5, weight: .semibold))
                                    .foregroundStyle(palette.mutedText)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(palette.subtleBg))
                    }
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, isExpanded ? 15 : 13)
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

// MARK: - Sheet for Adding AI Provider (Presets + Custom)

private struct AddProviderSheet: View {
    @Bindable var store: AppStore
    let palette: FlowTapPalette
    @Binding var isPresented: Bool

    @State private var nameInput = ""
    @State private var domainsInput = ""

    private let presets: [(name: String, domains: [String])] = [
        ("Cursor", ["*.cursor.sh", "*.cursor.com", "*.cursorapi.com"]),
        ("xAI Grok", ["*.x.ai", "*.grok.com"]),
        ("DeepSeek", ["*.deepseek.com"]),
        ("Perplexity", ["*.perplexity.ai"]),
        ("GitHub Copilot", ["*.githubcopilot.com", "copilot-proxy.githubusercontent.com"])
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Text("添加服务")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(palette.primaryText)
                Spacer()
                Button("关闭") { isPresented = false }
                    .buttonStyle(.plain)
                    .font(.system(size: 12))
                    .foregroundStyle(palette.mutedText)
            }

            // Quick Presets
            VStack(alignment: .leading, spacing: 8) {
                Text("快捷预设")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(palette.mutedText)

                FlowWrapLayout(horizontalSpacing: 8, verticalSpacing: 8) {
                    ForEach(presets, id: \.name) { preset in
                        let exists = store.providers.contains { $0.name.lowercased() == preset.name.lowercased() }
                        Button {
                            store.addProvider(name: preset.name, domains: preset.domains)
                            isPresented = false
                        } label: {
                            Text(exists ? "\(preset.name)（已有）" : "+ \(preset.name)")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(exists ? palette.mutedText : palette.blue)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(exists ? palette.subtleBg : palette.blue.opacity(0.13)))
                        }
                        .buttonStyle(.plain)
                        .disabled(exists)
                    }
                }
            }

            Rectangle().fill(palette.hairline).frame(height: 1)

            // Custom Provider
            VStack(alignment: .leading, spacing: 8) {
                Text("自定义服务")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(palette.mutedText)

                TextField("服务名称，如 GitHub 或 Mistral", text: $nameInput)
                    .textFieldStyle(.plain)
                    .font(.system(size: 12.5))
                    .foregroundStyle(palette.primaryText)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(RoundedRectangle(cornerRadius: 8).fill(palette.subtleBg))
                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(palette.hairline, lineWidth: 1))

                TextField("域名列表（逗号分隔），如 *.mistral.ai, api.mistral.ai", text: $domainsInput)
                    .textFieldStyle(.plain)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(palette.primaryText)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(RoundedRectangle(cornerRadius: 8).fill(palette.subtleBg))
                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(palette.hairline, lineWidth: 1))
                    .onSubmit { commitCustom() }

                HStack {
                    Spacer()
                    Button("添加服务") { commitCustom() }
                        .buttonStyle(.plain)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(palette.blue)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(RoundedRectangle(cornerRadius: 8).fill(palette.blue.opacity(0.14)))
                        .disabled(nameInput.trimmingCharacters(in: .whitespaces).isEmpty || domainsInput.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
        .padding(20)
        .frame(width: 440)
        .background(palette.windowBg)
    }

    private func commitCustom() {
        let doms = domainsInput
            .components(separatedBy: CharacterSet(charactersIn: ",，\n "))
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !nameInput.trimmingCharacters(in: .whitespaces).isEmpty, !doms.isEmpty else { return }
        store.addProvider(name: nameInput, domains: doms)
        isPresented = false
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
