import SwiftUI
import AppKit

/// 极简主屏：一屏看清当前保护状态、出口与受保护服务；切换节点或开启保护后台自动生效，底层细节全部收进「高级」。
struct OverviewGuardView: View {
    @Bindable var store: AppStore
    let palette: FlowTapPalette

    @State private var upstreamInput: String = ""
    @State private var fallbackProxyInput: String = ""
    @State private var useFallbackProxy: Bool = false
    @State private var listenPortInput: String = "18900"
    @State private var onlyAllowedHosts: Bool = false
    @State private var hasSyncedFromDaemon = false

    @State private var detectedProxies: [GuardLauncher.DetectedLocalProxy] = []
    @State private var selectedClashNode: String = ""
    @State private var shellEnvEnabled = GuardLauncher.isShellEnvEnabled
    @State private var aiInterfaceInstalled = GuardLauncher.isAIInterfaceInstalled

    @State private var isEditingPort = false
    @State private var showAdvanced = false
    @State private var showIPQualityPopover = false
    @State private var editingProviderID: String? = nil
    @State private var providerUpstreamInput: String = ""

    @State private var copiedGenericScript = false
    @State private var copiedSourceCmd = false
    @State private var inlineError: String? = nil

    private var guardStatus: GuardStatus? {
        store.guardStatus
    }

    private var currentPort: Int {
        if let p = Int(listenPortInput.trimmingCharacters(in: .whitespaces)), p > 0, p <= 65535 {
            return p
        }
        return guardStatus?.parsedPort ?? 18900
    }

    private var isExactIPLocked: Bool {
        !(guardStatus?.effectiveAllowedIPs.isEmpty ?? true)
    }

    var body: some View {
        let g = guardStatus
        let sum = store.currentSummary

        VStack(spacing: 0) {
            // 极简顶部栏：标题 + 状态点 + 刷新图标 + 主开关
            HStack(spacing: 10) {
                Text("总览")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(palette.primaryText)

                statusIndicator

                Spacer()

                Button {
                    store.triggerProbeRefresh()
                    if g?.enabled == true {
                        store.probeGuardNow()
                    }
                    store.refreshClashInfo()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(palette.mutedText)
                        .frame(width: 26, height: 26)
                        .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.subtleBg))
                }
                .buttonStyle(.plain)
                .help("重新探测出口")

                FlowTapToggle(
                    isOn: Binding(
                        get: { g?.enabled ?? false },
                        set: { on in toggleMaster(on) }
                    ),
                    palette: palette
                )
            }
            .padding(.horizontal, 24)
            .padding(.top, 22)
            .padding(.bottom, 16)

            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    if store.rollbackCountdown > 0 {
                        safeRollbackBar
                    }

                    if let conflict = g?.systemProxyConflict, !conflict.isEmpty, g?.enabled == true {
                        conflictBar(reason: conflict)
                    } else if let toast = store.clashActionToast, !toast.isEmpty {
                        quietNoticeBar(text: toast, isError: store.clashActionIsError) {
                            store.clashActionToast = nil
                        }
                    } else if let err = inlineError, !err.isEmpty {
                        quietNoticeBar(text: err, isError: true) {
                            inlineError = nil
                        }
                    }

                    heroExitCard(sum: sum)
                    servicesSection
                    advancedDisclosure
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 24)
            }
        }
        .onAppear {
            syncFromStatus(force: true)
            shellEnvEnabled = GuardLauncher.isShellEnvEnabled
            aiInterfaceInstalled = GuardLauncher.isAIInterfaceInstalled
            store.refreshClashInfo()
            Task {
                detectedProxies = await GuardLauncher.detectLocalProxies()
            }
        }
        .onChange(of: store.guardStatus) { oldVal, _ in
            syncFromStatus(force: false, previous: oldVal)
            shellEnvEnabled = GuardLauncher.isShellEnvEnabled
        }
        .onChange(of: store.clashInfo) { _, newInfo in
            syncSelectedClashNode(from: newInfo)
        }
    }

    // MARK: - 顶部轻状态点

    @ViewBuilder
    private var statusIndicator: some View {
        let state: (label: String, color: Color) = {
            guard let g = guardStatus, g.enabled else {
                if store.currentSummary.directCount > 0 {
                    return ("有直连风险", palette.red)
                }
                return ("未开启", palette.mutedText)
            }
            if let conflict = g.systemProxyConflict, !conflict.isEmpty {
                return ("代理冲突", palette.amber)
            }
            switch g.state {
            case "ready":
                if isExactIPLocked {
                    return ("已锁 IP", palette.green)
                }
                if let cc = g.allowedCountries.first, !cc.isEmpty {
                    return ("已保护 · \(CountryCatalog.chineseName(for: cc))", palette.green)
                }
                return ("保护中", palette.green)
            case "tripped":
                return ("已拦截", palette.red)
            case "probing":
                return ("校验中", palette.amber)
            default:
                return ("待配置", palette.amber)
            }
        }()

        HStack(spacing: 6) {
            Circle()
                .fill(state.color)
                .frame(width: 6, height: 6)
            Text(state.label)
                .font(.system(size: 12))
                .foregroundStyle(state.color == palette.mutedText ? palette.mutedText : palette.secondaryText)
        }
    }

    // MARK: - 唯一主焦点：出口与锁卡片

    private func heroExitCard(sum: ScopeExitSummary) -> some View {
        let g = guardStatus
        let isTripped = g?.enabled == true && g?.state == "tripped"
        let hasGuardIP = !(g?.upstreamExit.ip.isEmpty ?? true)
        let displayIP = (g?.enabled == true && hasGuardIP) ? (g?.upstreamExit.ip ?? "—") : sum.heroIP
        let displayCC = (g?.enabled == true && hasGuardIP) ? (g?.upstreamExit.countryCode ?? "US") : sum.heroCountryCode
        let displayCountry = CountryCatalog.chineseName(for: displayCC)
        let latency = (g?.enabled == true && (g?.upstreamExit.latencyMs ?? 0) > 0) ? (g?.upstreamExit.latencyMs ?? 0) : sum.latencyMs

        let subtitle: String = {
            var parts: [String] = []
            if !displayCountry.isEmpty && displayCountry != "暂无流量" {
                parts.append(displayCountry)
            }
            if g?.enabled == true, let city = g?.upstreamExit.city, !city.isEmpty {
                parts.append(city)
            }
            if latency > 0 {
                parts.append("\(latency) ms")
            }
            return parts.isEmpty ? "等待检测出口" : parts.joined(separator: " · ")
        }()

        return VStack(alignment: .leading, spacing: 18) {
            HStack(alignment: .center, spacing: 14) {
                Flag43View(countryCode: displayCC.isEmpty ? "US" : displayCC, height: 30)

                VStack(alignment: .leading, spacing: 4) {
                    HStack(alignment: .center, spacing: 8) {
                        Text(displayIP)
                            .font(.system(size: 22, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(palette.primaryText)

                        ipQualityBadge(for: displayIP)
                    }

                    Text(subtitle)
                        .font(.system(size: 12))
                        .foregroundStyle(palette.mutedText)
                }

                Spacer()

                VStack(alignment: .trailing, spacing: 8) {
                    exitPickerControl
                    lockModeControl
                }
            }

            if let alert = activeTripAlert(for: g) {
                HStack(spacing: 8) {
                    Circle().fill(palette.red).frame(width: 6, height: 6)
                    Text(alert)
                        .font(.system(size: 12))
                        .foregroundStyle(palette.red)
                        .lineLimit(1)
                    Spacer()
                    if isTripped, let curIP = g?.upstreamExit.ip, !curIP.isEmpty {
                        Button(isExactIPLocked ? "锁定当前 IP" : "锁定当前地区") {
                            if isExactIPLocked {
                                applyGuard(enabled: true, allowedIPs: [curIP])
                            } else if let cc = g?.upstreamExit.countryCode, !cc.isEmpty {
                                applyGuard(enabled: true, countries: [cc], allowedIPs: [])
                            }
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(palette.blue)
                    }
                }
                .padding(.horizontal, 11)
                .padding(.vertical, 8)
                .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(palette.red.opacity(0.10)))
            }

            if isEditingPort {
                Rectangle().fill(palette.hairline).frame(height: 1)
                manualPortEditor
            }

            Rectangle().fill(palette.hairline).frame(height: 1)

            // 极简 3 指标，点击直达对应审计列表
            HStack(spacing: 0) {
                statCell(
                    label: "一致率",
                    value: "\(sum.consistencyPercent)%",
                    color: sum.consistencyPercent == 100 ? palette.primaryText : palette.amber
                )

                Button {
                    store.flowFilter = .direct
                    store.activeTab = .flows
                } label: {
                    statCell(
                        label: "直连",
                        value: "\(sum.directCount)",
                        color: sum.directCount > 0 ? palette.red : palette.primaryText
                    )
                }
                .buttonStyle(.plain)

                Button {
                    store.flowFilter = .blocked
                    store.activeTab = .flows
                } label: {
                    statCell(
                        label: "已拦截",
                        value: "\(store.totalBlockedFlowCount)",
                        color: store.totalBlockedFlowCount > 0 ? palette.blue : palette.primaryText
                    )
                }
                .buttonStyle(.plain)
            }
        }
        .padding(18)
        .background(
            ZStack(alignment: .topLeading) {
                RoundedRectangle(cornerRadius: 14, style: .continuous).fill(palette.heroBg)
                RoundedRectangle(cornerRadius: 14, style: .continuous).fill(
                    RadialGradient(
                        colors: [isTripped ? palette.red.opacity(0.09) : palette.heroGlow, Color.clear],
                        center: .topLeading,
                        startRadius: 4,
                        endRadius: 300
                    )
                )
            }
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(isTripped ? palette.red.opacity(0.35) : palette.heroBorder, lineWidth: 1)
        )
    }

    // MARK: - IP 质量小标签与详情弹层

    private func riskColor(for level: String) -> Color {
        switch level {
        case "low": return palette.green
        case "medium": return palette.amber
        case "high": return palette.red
        default: return palette.mutedText
        }
    }

    private func providerRiskColor(for status: String) -> Color {
        switch status {
        case "ok": return palette.green
        case "challenge": return palette.amber
        case "blocked": return palette.red
        default: return palette.mutedText
        }
    }

    @ViewBuilder
    private func ipQualityBadge(for displayIP: String) -> some View {
        let validIP = !displayIP.isEmpty && displayIP != "—" && displayIP != "--"
        if validIP {
            let report: IPQualityReport? = {
                guard let q = store.ipQuality else { return nil }
                return (q.ip.isEmpty || q.ip == displayIP) ? q : nil
            }()
            let tint = report.map { riskColor(for: $0.riskLevel) } ?? palette.mutedText
            let label: String = {
                if let r = report {
                    return r.summaryBadge
                }
                return store.isCheckingIPQuality ? "体检中…" : "IP 体检"
            }()

            Button {
                showIPQualityPopover.toggle()
                if report == nil && !store.isCheckingIPQuality {
                    store.checkIPQuality(force: false)
                }
            } label: {
                HStack(spacing: 5) {
                    Circle()
                        .fill(tint)
                        .frame(width: 6, height: 6)
                    Text(label)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(report != nil ? tint : palette.secondaryText)
                        .lineLimit(1)
                    Image(systemName: "chevron.down")
                        .font(.system(size: 8.5, weight: .semibold))
                        .foregroundStyle((report != nil ? tint : palette.mutedText).opacity(0.7))
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 3.5)
                .background(
                    Capsule(style: .continuous)
                        .fill(tint.opacity(report != nil ? 0.11 : 0.08))
                )
                .overlay(
                    Capsule(style: .continuous)
                        .stroke(tint.opacity(report != nil ? 0.24 : 0.14), lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .help("查看出口 IP 类型、风险分与三大 AI 平台风控实测")
            .popover(isPresented: $showIPQualityPopover, arrowEdge: .bottom) {
                ipQualityPopoverContent(displayIP: displayIP, report: report)
            }
        }
    }

    private func ipQualityPopoverContent(displayIP: String, report: IPQualityReport?) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            // 顶部：IP + 综合风险 + 重测按钮
            HStack(alignment: .center, spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(report?.ip.isEmpty == false ? (report?.ip ?? displayIP) : displayIP)
                        .font(.system(size: 13.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(palette.primaryText)

                    if let r = report {
                        let c = riskColor(for: r.riskLevel)
                        HStack(spacing: 6) {
                            Text(r.summaryBadge)
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(c)
                            if r.riskScore >= 0 {
                                Text("风险分 \(r.riskScore)/100")
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(palette.mutedText)
                            }
                        }
                    } else {
                        Text(store.isCheckingIPQuality ? "正在检测出口质量与 AI 平台风控…" : "点击右侧开始检测")
                            .font(.system(size: 11))
                            .foregroundStyle(palette.mutedText)
                    }
                }

                Spacer()

                Button {
                    store.checkIPQuality(force: true)
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 10.5, weight: .medium))
                        Text(store.isCheckingIPQuality ? "检测中" : "重测")
                            .font(.system(size: 11.5, weight: .medium))
                    }
                    .foregroundStyle(palette.blue)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(palette.blue.opacity(0.11))
                    )
                }
                .buttonStyle(.plain)
                .disabled(store.isCheckingIPQuality)
            }

            if let r = report {
                if let err = r.error, !err.isEmpty {
                    Text(err)
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.red)
                } else {
                    Rectangle().fill(palette.hairline).frame(height: 1)

                    // 核心属性（类型 / 归属 / 原生度）
                    VStack(spacing: 7) {
                        ipQualityFactRow(label: "IP 类型") {
                            HStack(spacing: 5) {
                                Text(r.ipTypeLabel)
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(palette.primaryText)
                                if r.isProxy {
                                    Text("代理标记")
                                        .font(.system(size: 10, weight: .medium))
                                        .foregroundStyle(palette.red)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1.5)
                                        .background(Capsule().fill(palette.red.opacity(0.12)))
                                } else if r.isHosting {
                                    Text("机房段")
                                        .font(.system(size: 10, weight: .medium))
                                        .foregroundStyle(palette.amber)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1.5)
                                        .background(Capsule().fill(palette.amber.opacity(0.12)))
                                }
                            }
                        }

                        ipQualityFactRow(label: "归属机构") {
                            let orgText: String = {
                                let parts = [r.asn ?? "", r.org ?? r.isp ?? ""].filter { !$0.isEmpty }
                                return parts.isEmpty ? "未知" : parts.joined(separator: " · ")
                            }()
                            Text(orgText)
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.secondaryText)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }

                        ipQualityFactRow(label: "原生度") {
                            HStack(spacing: 5) {
                                Text(r.nativeLabel)
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(r.isNative ? palette.green : palette.amber)
                                if let colo = r.cloudflareColo, !colo.isEmpty, let loc = r.cloudflareLoc, !loc.isEmpty {
                                    Text("CF \(colo) (\(loc))")
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(palette.mutedText)
                                }
                            }
                        }
                    }

                    if !r.providers.isEmpty {
                        Rectangle().fill(palette.hairline).frame(height: 1)

                        VStack(alignment: .leading, spacing: 7) {
                            Text("AI 平台实测")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(palette.mutedText)

                            ForEach(r.providers) { p in
                                let pc = providerRiskColor(for: p.status)
                                HStack(alignment: .center, spacing: 8) {
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(p.name)
                                            .font(.system(size: 12, weight: .medium))
                                            .foregroundStyle(palette.primaryText)
                                        if let detail = p.detail, !detail.isEmpty {
                                            Text(detail)
                                                .font(.system(size: 10.5))
                                                .foregroundStyle(palette.mutedText)
                                                .lineLimit(1)
                                        }
                                    }

                                    Spacer()

                                    HStack(spacing: 5) {
                                        Circle()
                                            .fill(pc)
                                            .frame(width: 6, height: 6)
                                        Text(p.summary)
                                            .font(.system(size: 11.5, weight: .medium))
                                            .foregroundStyle(pc)
                                        if let ms = p.latencyMs, ms > 0 {
                                            Text("\(ms)ms")
                                                .font(.system(size: 10.5, design: .monospaced))
                                                .foregroundStyle(palette.mutedText)
                                        }
                                    }
                                }
                            }
                        }
                    }

                    Rectangle().fill(palette.hairline).frame(height: 1)

                    // 底部透明说明（数据源 + 时间）
                    HStack(spacing: 6) {
                        if let srcs = r.sources, !srcs.isEmpty {
                            Text("数据源：\(srcs.joined(separator: " · "))")
                                .font(.system(size: 10))
                                .foregroundStyle(palette.mutedText)
                                .lineLimit(1)
                        }
                        Spacer()
                        Text((r.cached ? "缓存 " : "实测 ") + Self.qualityTimeFormatter.string(from: r.checkedAt))
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(palette.mutedText)
                    }
                }
            } else if store.isCheckingIPQuality {
                HStack(spacing: 8) {
                    ProgressView()
                        .controlSize(.small)
                    Text("并发检测 IP 风险与三家 AI 风控状态…")
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.secondaryText)
                }
                .padding(.vertical, 6)
            }
        }
        .padding(14)
        .frame(width: 332)
    }

    private func ipQualityFactRow<Content: View>(label: String, @ViewBuilder value: () -> Content) -> some View {
        HStack(alignment: .center, spacing: 10) {
            Text(label)
                .font(.system(size: 11.5))
                .foregroundStyle(palette.mutedText)
                .frame(width: 54, alignment: .leading)
            Spacer(minLength: 4)
            value()
        }
    }

    private static let qualityTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        return f
    }()

    /// 出口选择器：有 Clash 节点时直接选节点并即时热重载生效；也支持手动切本地端口。
    @ViewBuilder
    private var exitPickerControl: some View {
        let nodes = store.clashInfo?.nodes ?? []
        if !nodes.isEmpty {
            Menu {
                ForEach(nodes) { node in
                    Button {
                        selectedClashNode = node.name
                        store.applyClashLink(targetNode: node.name)
                    } label: {
                        let delay = node.delayMs > 0 ? "  \(node.delayMs)ms" : ""
                        let prefix = (node.name == selectedClashNode && store.clashInfo?.linked == true) ? "✓ " : ""
                        Text("\(prefix)\(node.name)\(delay)")
                    }
                }
                Divider()
                Button("手动填写端口…") {
                    withAnimation(.easeOut(duration: 0.14)) {
                        isEditingPort.toggle()
                    }
                }
            } label: {
                HStack(spacing: 6) {
                    if store.isApplyingClashAction {
                        ProgressView()
                            .controlSize(.mini)
                            .scaleEffect(0.7)
                    }
                    Text(selectedClashNode.isEmpty ? "选择出口" : selectedClashNode)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(palette.primaryText)
                        .lineLimit(1)
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.system(size: 9))
                        .foregroundStyle(palette.mutedText)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.triggerBg))
                .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(palette.hairline, lineWidth: 1))
            }
            .menuStyle(.borderlessButton)
        } else {
            Button(upstreamInput.isEmpty ? "选择出口" : upstreamInput) {
                withAnimation(.easeOut(duration: 0.14)) {
                    isEditingPort.toggle()
                }
            }
            .buttonStyle(.plain)
            .font(.system(size: 11.5, weight: .medium, design: .monospaced))
            .foregroundStyle(palette.secondaryText)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.triggerBg))
            .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(palette.hairline, lineWidth: 1))
        }
    }

    private var lockModeControl: some View {
        let g = guardStatus
        return HStack(spacing: 2) {
            pillButton("锁国家", active: !isExactIPLocked) {
                let cc = g?.upstreamExit.countryCode ?? g?.allowedCountries.first ?? "US"
                applyGuard(enabled: g?.enabled ?? true, countries: cc.isEmpty ? ["US"] : [cc], allowedIPs: [])
            }
            pillButton("锁 IP", active: isExactIPLocked) {
                let ip = g?.upstreamExit.ip ?? ""
                guard !ip.isEmpty else {
                    inlineError = "请先等待出口探测完成"
                    return
                }
                let cc = g?.upstreamExit.countryCode ?? ""
                applyGuard(enabled: g?.enabled ?? true, countries: cc.isEmpty ? (g?.allowedCountries ?? []) : [cc], allowedIPs: [ip])
            }
        }
        .padding(2)
        .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.subtleBg))
        .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(palette.hairline, lineWidth: 1))
    }

    private var manualPortEditor: some View {
        HStack(spacing: 8) {
            TextField("代理地址，如 127.0.0.1:17890", text: $upstreamInput)
                .textFieldStyle(.plain)
                .font(.system(size: 12, design: .monospaced))
                .foregroundStyle(palette.primaryText)
                .padding(.horizontal, 9)
                .padding(.vertical, 5.5)
                .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.triggerBg))
                .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(palette.triggerBorder, lineWidth: 1))
                .onSubmit { saveManualPort() }

            Button("应用") { saveManualPort() }
                .buttonStyle(.plain)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.white)
                .padding(.horizontal, 11)
                .padding(.vertical, 5.5)
                .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.blue))
        }
    }

    // MARK: - 受保护服务（极简 3 行）

    private var servicesSection: some View {
        let enabledProviders = store.providers.filter(\.enabled)

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("受保护服务")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(palette.secondaryText)
                Spacer()
                Button("管理") {
                    store.activeTab = .rules
                }
                .buttonStyle(.plain)
                .font(.system(size: 12))
                .foregroundStyle(palette.mutedText)
            }

            VStack(spacing: 0) {
                ForEach(Array(enabledProviders.enumerated()), id: \.element.id) { idx, prov in
                    if idx > 0 {
                        Rectangle().fill(palette.hairline).frame(height: 1)
                    }
                    serviceRow(prov)
                }
            }
            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(palette.cardBg))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(palette.cardBorder, lineWidth: 1))
        }
    }

    @ViewBuilder
    private func serviceRow(_ prov: AIProvider) -> some View {
        let safety = store.providerSafetySummary(for: prov.id)
        let customUp = prov.trimmedUpstream
        let isEditing = (editingProviderID == prov.id)

        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 12) {
                Text(prov.name)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(palette.primaryText)

                if !customUp.isEmpty {
                    Text(customUp)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(palette.mutedText)
                }

                Spacer()

                if safety.directCount > 0 {
                    Button {
                        store.selectedScopeID = prov.id
                        store.flowFilter = .direct
                        store.activeTab = .flows
                    } label: {
                        Text("\(safety.directCount) 次直连")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.red)
                    }
                    .buttonStyle(.plain)
                } else if safety.blockedCount > 0 {
                    Button {
                        store.selectedScopeID = prov.id
                        store.flowFilter = .blocked
                        store.activeTab = .flows
                    } label: {
                        Text("拦截 \(safety.blockedCount)")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.blue)
                    }
                    .buttonStyle(.plain)
                } else {
                    Text(prov.guardEnabled ? "正常" : "未保护")
                        .font(.system(size: 12))
                        .foregroundStyle(palette.mutedText)
                }

                FlowTapToggle(
                    isOn: Binding(
                        get: { prov.guardEnabled },
                        set: { _ in store.toggleProviderGuard(prov.id) }
                    ),
                    palette: palette
                )
            }

            if isEditing {
                HStack(spacing: 8) {
                    TextField("留空跟随默认出口，或填 127.0.0.1:17891", text: $providerUpstreamInput)
                        .textFieldStyle(.plain)
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(palette.primaryText)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(palette.triggerBg))
                        .onSubmit {
                            store.setProviderUpstream(prov.id, upstream: providerUpstreamInput)
                            editingProviderID = nil
                        }
                    Button("保存") {
                        store.setProviderUpstream(prov.id, upstream: providerUpstreamInput)
                        editingProviderID = nil
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(palette.blue)

                    Button("取消") {
                        editingProviderID = nil
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5))
                    .foregroundStyle(palette.mutedText)
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .contextMenu {
            Button("指定独立端口…") {
                editingProviderID = prov.id
                providerUpstreamInput = customUp
            }
            if !customUp.isEmpty {
                Button("恢复默认出口") {
                    store.setProviderUpstream(prov.id, upstream: "")
                }
            }
        }
    }

    // MARK: - 异常/回滚轻提示条（正常时完全隐藏）

    private var safeRollbackBar: some View {
        HStack(spacing: 10) {
            Circle().fill(palette.blue).frame(width: 6, height: 6)
            VStack(alignment: .leading, spacing: 2) {
                Text("网络已切换 · \(store.rollbackCountdown)s 后未确认将自动恢复")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(palette.primaryText)
                if let sc = store.selfCheckResult {
                    Text("\(sc.generalOk ? "常规网络正常" : "常规网络异常") · \(sc.aiOk ? "AI 出口正常" : "AI 出口异常")")
                        .font(.system(size: 11))
                        .foregroundStyle((sc.generalOk && sc.aiOk) ? palette.green : palette.amber)
                }
            }
            Spacer()
            Button("保持") { store.confirmKeepNetworkChanges() }
                .buttonStyle(.plain)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(.white)
                .padding(.horizontal, 10)
                .padding(.vertical, 4.5)
                .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(palette.blue))
            Button("恢复") { store.rollbackNow() }
                .buttonStyle(.plain)
                .font(.system(size: 11.5))
                .foregroundStyle(palette.red)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(palette.blue.opacity(0.09)))
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(palette.blue.opacity(0.28), lineWidth: 1))
    }

    private func conflictBar(reason: String) -> some View {
        HStack(spacing: 10) {
            Circle().fill(palette.amber).frame(width: 6, height: 6)
            Text(reason)
                .font(.system(size: 12))
                .foregroundStyle(palette.primaryText)
                .lineLimit(1)
            Spacer()
            if store.clashInfo?.installed == true && store.clashInfo?.linked != true {
                Button("改用 Clash 联动") {
                    store.applyClashLink(targetNode: selectedClashNode)
                }
                .buttonStyle(.plain)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(palette.blue)
            }
            Button("修复") {
                applyGuard(enabled: true, sysProxy: true, withSafetyRollback: true)
            }
            .buttonStyle(.plain)
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(palette.primaryText)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(palette.amber.opacity(0.10)))
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(palette.amber.opacity(0.28), lineWidth: 1))
    }

    private func quietNoticeBar(text: String, isError: Bool, onDismiss: @escaping () -> Void) -> some View {
        HStack(spacing: 8) {
            Circle().fill(isError ? palette.red : palette.green).frame(width: 6, height: 6)
            Text(text)
                .font(.system(size: 12))
                .foregroundStyle(isError ? palette.red : palette.secondaryText)
                .lineLimit(1)
            Spacer()
            Button(action: onDismiss) {
                Image(systemName: "xmark")
                    .font(.system(size: 9.5, weight: .semibold))
                    .foregroundStyle(palette.mutedText)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 8.5)
        .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(palette.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(palette.cardBorder, lineWidth: 1))
    }

    // MARK: - 高级（默认折叠，所有技术细节放这里）

    private var advancedDisclosure: some View {
        let g = guardStatus
        let clash = store.clashInfo

        return VStack(alignment: .leading, spacing: 10) {
            Button {
                withAnimation(.easeOut(duration: 0.15)) {
                    showAdvanced.toggle()
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: showAdvanced ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                    Text("高级")
                        .font(.system(size: 12, weight: .medium))
                    Spacer()
                }
                .foregroundStyle(palette.mutedText)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if showAdvanced {
                VStack(spacing: 0) {
                    // 透明接管（AI-Only 轻 TUN）
                    advancedRow(title: "透明接管", subtitle: "自动接管不走代理的终端与 IDE 工具") {
                        FlowTapToggle(
                            isOn: Binding(
                                get: { g?.aiTunEnabled == true },
                                set: { on in applyGuard(enabled: on ? true : (g?.enabled ?? false), aiTunEnabled: on) }
                            ),
                            palette: palette
                        )
                    }

                    Rectangle().fill(palette.hairline).frame(height: 1)

                    // Clash 联动维护
                    if let clash, clash.installed {
                        advancedRow(
                            title: "Clash 联动",
                            subtitle: clash.linked ? "已接管 Clash AI 规则并自动热重载" : "尚未写入 Clash 规则"
                        ) {
                            HStack(spacing: 10) {
                                if clash.linked {
                                    Button("解除联动") {
                                        store.removeClashLink()
                                    }
                                    .buttonStyle(.plain)
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(palette.red)
                                } else {
                                    Button("立即联动") {
                                        store.applyClashLink(targetNode: selectedClashNode)
                                    }
                                    .buttonStyle(.plain)
                                    .font(.system(size: 11.5, weight: .medium))
                                    .foregroundStyle(palette.blue)
                                }
                            }
                        }

                        Rectangle().fill(palette.hairline).frame(height: 1)
                    }

                    // 独立系统代理 PAC（无 Clash 时的备用）
                    advancedRow(title: "系统代理（PAC）", subtitle: "不使用 Clash 联动时开启") {
                        FlowTapToggle(
                            isOn: Binding(
                                get: { g?.systemProxy == true },
                                set: { on in
                                    applyGuard(enabled: on ? true : (g?.enabled ?? false), sysProxy: on, withSafetyRollback: on)
                                }
                            ),
                            palette: palette
                        )
                    }

                    Rectangle().fill(palette.hairline).frame(height: 1)

                    // 非 AI 流量备用代理
                    VStack(alignment: .leading, spacing: 8) {
                        advancedRow(title: "其余流量", subtitle: useFallbackProxy ? "交给日常代理" : "保持直连") {
                            HStack(spacing: 2) {
                                pillButton("直连", active: !useFallbackProxy) {
                                    useFallbackProxy = false
                                    applyGuard(enabled: g?.enabled ?? false, fallbackOverride: "")
                                }
                                pillButton("备用代理", active: useFallbackProxy) {
                                    useFallbackProxy = true
                                    if fallbackProxyInput.trimmingCharacters(in: .whitespaces).isEmpty {
                                        fallbackProxyInput = detectedProxies.first(where: { !$0.address.hasSuffix(":17890") })?.address ?? "127.0.0.1:7897"
                                    }
                                    applyGuard(enabled: g?.enabled ?? false, fallbackOverride: fallbackProxyInput)
                                }
                            }
                            .padding(2)
                            .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.subtleBg))
                        }

                        if useFallbackProxy {
                            HStack(spacing: 8) {
                                TextField("127.0.0.1:7897", text: $fallbackProxyInput)
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 11.5, design: .monospaced))
                                    .padding(.horizontal, 9)
                                    .padding(.vertical, 5)
                                    .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(palette.triggerBg))
                                Button("应用") {
                                    applyGuard(enabled: g?.enabled ?? true, fallbackOverride: fallbackProxyInput)
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 11.5, weight: .medium))
                                .foregroundStyle(palette.blue)
                            }
                            .padding(.horizontal, 14)
                            .padding(.bottom, 12)
                        }
                    }

                    Rectangle().fill(palette.hairline).frame(height: 1)

                    // 终端环境 ~/.zshrc
                    advancedRow(title: "终端代理（~/.zshrc）", subtitle: copiedSourceCmd ? "已复制 source ~/.zshrc" : "为终端注入代理环境变量") {
                        FlowTapToggle(
                            isOn: Binding(
                                get: { shellEnvEnabled },
                                set: { on in toggleShellEnv(on) }
                            ),
                            palette: palette
                        )
                    }

                    Rectangle().fill(palette.hairline).frame(height: 1)

                    // 退出策略
                    advancedRow(title: "退出后保持阻断", subtitle: "关闭 App 后仍阻断未授权 AI 请求") {
                        FlowTapToggle(
                            isOn: Binding(
                                get: { g?.keepBlockingOnQuit == true },
                                set: { on in applyGuard(enabled: g?.enabled ?? false, keepBlockingOnQuit: on) }
                            ),
                            palette: palette
                        )
                    }

                    Rectangle().fill(palette.hairline).frame(height: 1)

                    // 工具项：端口 / 扩展脚本 / CLI / 回滚
                    HStack(spacing: 10) {
                        Text("端口")
                            .font(.system(size: 12))
                            .foregroundStyle(palette.mutedText)
                        TextField("18900", text: $listenPortInput)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12, design: .monospaced))
                            .frame(width: 58)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 4)
                            .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(palette.subtleBg))
                            .onSubmit { applyGuard(enabled: g?.enabled ?? false) }

                        Spacer()

                        if let script = clash?.genericScript, !script.isEmpty {
                            Button(copiedGenericScript ? "已复制脚本" : "复制 Clash 脚本") {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(script, forType: .string)
                                copiedGenericScript = true
                                Task {
                                    try? await Task.sleep(for: .seconds(1.5))
                                    copiedGenericScript = false
                                }
                            }
                            .buttonStyle(.plain)
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.secondaryText)
                        }

                        Button(aiInterfaceInstalled ? "CLI 已安装" : "安装 CLI") {
                            if case .success = GuardLauncher.installAIControlInterface() {
                                aiInterfaceInstalled = GuardLauncher.isAIInterfaceInstalled
                            }
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 11.5))
                        .foregroundStyle(aiInterfaceInstalled ? palette.green : palette.blue)

                        Button("回滚配置") {
                            store.rollbackNow()
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.mutedText)
                    }
                    .padding(14)
                }
                .background(RoundedRectangle(cornerRadius: 11, style: .continuous).fill(palette.cardBg))
                .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).strokeBorder(palette.cardBorder, lineWidth: 1))
            }
        }
    }

    // MARK: - 原子小组件与行为

    private func statCell(label: String, value: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.system(size: 11.5))
                .foregroundStyle(palette.mutedText)
            Text(value)
                .font(.system(size: 16, weight: .semibold, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(color)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func pillButton(_ title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 11, weight: active ? .medium : .regular))
                .foregroundStyle(active ? palette.primaryText : palette.mutedText)
                .padding(.horizontal, 8)
                .padding(.vertical, 3.5)
                .background(RoundedRectangle(cornerRadius: 5, style: .continuous).fill(active ? palette.cardBg : Color.clear))
        }
        .buttonStyle(.plain)
    }

    private func advancedRow<Content: View>(title: String, subtitle: String, @ViewBuilder trailing: () -> Content) -> some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(palette.primaryText)
                Text(subtitle)
                    .font(.system(size: 11))
                    .foregroundStyle(palette.mutedText)
            }
            Spacer()
            trailing()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
    }

    private func activeTripAlert(for g: GuardStatus?) -> String? {
        if let err = store.guardErrorMessage, !err.isEmpty { return err }
        if let lErr = g?.listenError, !lErr.isEmpty { return lErr }
        if g?.enabled == true && g?.state == "tripped", let reason = g?.trippedReason, !reason.isEmpty {
            return reason
        }
        return nil
    }

    private func toggleMaster(_ on: Bool) {
        if on {
            // 若检测到 Clash Verge 且已有可用节点，开启主开关直接自动联动并热重载 Clash + 透明接管。
            if let clash = store.clashInfo, clash.installed && clash.running {
                let target = selectedClashNode.isEmpty ? (clash.selectedNode ?? clash.nodes.first?.name ?? "") : selectedClashNode
                if !target.isEmpty {
                    selectedClashNode = target
                    store.applyClashLink(targetNode: target)
                    return
                }
            }
            if upstreamInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
               let first = detectedProxies.first {
                upstreamInput = first.address
            }
            let g = guardStatus
            var countries = g?.allowedCountries ?? []
            if countries.isEmpty {
                let cc = g?.upstreamExit.countryCode ?? ""
                countries = [cc.isEmpty ? "US" : cc]
            }
            applyGuard(enabled: true, countries: countries, aiTunEnabled: true)
        } else {
            applyGuard(enabled: false, sysProxy: false, aiTunEnabled: false)
            if shellEnvEnabled {
                _ = GuardLauncher.setShellEnvEnabled(false, listenPort: currentPort)
                shellEnvEnabled = false
            }
        }
    }

    private func saveManualPort() {
        let trimmed = upstreamInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        applyGuard(enabled: true)
        withAnimation(.easeOut(duration: 0.14)) {
            isEditingPort = false
        }
    }

    private func toggleShellEnv(_ on: Bool) {
        switch GuardLauncher.setShellEnvEnabled(on, listenPort: currentPort) {
        case .success:
            shellEnvEnabled = on
            if on {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString("source ~/.zshrc", forType: .string)
                copiedSourceCmd = true
                Task {
                    try? await Task.sleep(for: .seconds(2))
                    copiedSourceCmd = false
                }
            }
        case .failure(let err):
            inlineError = err.localizedDescription
        }
    }

    private func applyGuard(
        enabled: Bool,
        countries: [String]? = nil,
        allowedIPs: [String]? = nil,
        sysProxy: Bool? = nil,
        fallbackOverride: String? = nil,
        aiTunEnabled: Bool? = nil,
        keepBlockingOnQuit: Bool? = nil,
        withSafetyRollback: Bool = false
    ) {
        let g = guardStatus
        let effFallback: String = {
            if let fallbackOverride { return fallbackOverride.trimmingCharacters(in: .whitespacesAndNewlines) }
            return useFallbackProxy ? fallbackProxyInput.trimmingCharacters(in: .whitespacesAndNewlines) : ""
        }()

        let cfg = GuardConfig(
            enabled: enabled,
            listenPort: currentPort,
            upstreamAddr: upstreamInput.trimmingCharacters(in: .whitespacesAndNewlines),
            fallbackProxy: effFallback,
            allowedCountries: countries ?? (g?.allowedCountries ?? []),
            allowedIps: allowedIPs ?? (g?.effectiveAllowedIPs ?? []),
            failClosed: true,
            strictFailClosed: true,
            keepBlockingOnQuit: keepBlockingOnQuit ?? (g?.keepBlockingOnQuit ?? false),
            onlyAllowedHosts: onlyAllowedHosts,
            systemProxy: sysProxy ?? (g?.systemProxy ?? false),
            integrationMode: g?.integrationMode ?? "auto",
            aiTunEnabled: aiTunEnabled ?? (g?.aiTunEnabled ?? false),
            clashTargetNode: selectedClashNode.isEmpty ? (g?.clashTargetNode ?? "") : selectedClashNode
        )
        store.updateGuardConfig(cfg)
        if withSafetyRollback {
            store.startSafeRollbackGuard(reason: "已切换网络接管")
        }
    }

    private func syncFromStatus(force: Bool, previous: GuardStatus? = nil) {
        guard let g = guardStatus else { return }
        if force || !hasSyncedFromDaemon {
            upstreamInput = g.upstreamAddr
            let fb = (g.fallbackProxy ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            fallbackProxyInput = fb
            useFallbackProxy = !fb.isEmpty
            listenPortInput = "\(g.parsedPort)"
            onlyAllowedHosts = g.onlyAllowedHosts
            if let cn = g.clashTargetNode, !cn.isEmpty {
                selectedClashNode = cn
            }
            hasSyncedFromDaemon = true
            return
        }
        guard let prev = previous else { return }
        if prev.upstreamAddr != g.upstreamAddr { upstreamInput = g.upstreamAddr }
        let prevFB = (prev.fallbackProxy ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let newFB = (g.fallbackProxy ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if prevFB != newFB {
            fallbackProxyInput = newFB
            useFallbackProxy = !newFB.isEmpty
        }
        if prev.parsedPort != g.parsedPort { listenPortInput = "\(g.parsedPort)" }
        if prev.onlyAllowedHosts != g.onlyAllowedHosts { onlyAllowedHosts = g.onlyAllowedHosts }
    }

    private func syncSelectedClashNode(from info: ClashInspectResult?) {
        guard let info else { return }
        if let linked = info.linkedNode, !linked.isEmpty {
            selectedClashNode = linked
            return
        }
        if selectedClashNode.isEmpty {
            selectedClashNode = info.selectedNode ?? info.nodes.first?.name ?? ""
        }
    }
}
