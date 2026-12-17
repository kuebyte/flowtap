import SwiftUI
import AppKit

struct ProxyGuardView: View {
    @Bindable var store: AppStore
    let palette: FlowTapPalette

    @State private var upstreamInput: String = ""
    @State private var fallbackProxyInput: String = ""
    @State private var useFallbackProxy: Bool = false
    @State private var listenPortInput: String = "18900"
    @State private var onlyAllowedHosts: Bool = false
    @State private var hasSyncedFromDaemon = false

    @State private var detectedProxies: [GuardLauncher.DetectedLocalProxy] = []
    @State private var shellEnvEnabled = GuardLauncher.isShellEnvEnabled
    @State private var cliInstalled = GuardLauncher.isCLIInstalled
    @State private var aiInterfaceInstalled = GuardLauncher.isAIInterfaceInstalled

    @State private var editingProviderID: String? = nil
    @State private var providerUpstreamInput: String = ""

    @State private var showAdvanced = false
    @State private var isEditingProxy = false
    @State private var doctorResult: GuardLauncher.DoctorResult? = nil
    @State private var isApplyingRecommendation = false
    @State private var lastDoctorFingerprint: String = ""
    @State private var copiedClashSnippet = false
    @State private var copiedSourceCmd = false
    @State private var copiedAIPrompt = false
    @State private var noticeText: String? = nil
    @State private var noticeShowSourceCopy = false
    @State private var noticeIsError = false

    private let clashSnippet = """
    listeners:
      - name: flowtap-proxy
        type: mixed
        port: 17890
        listen: 127.0.0.1
        proxy: 你的目标节点名
    """

    private var guardStatus: GuardStatus? {
        store.guardStatus
    }

    private var currentPort: Int {
        if let p = Int(listenPortInput.trimmingCharacters(in: .whitespaces)), p > 0, p <= 65535 {
            return p
        }
        return guardStatus?.parsedPort ?? 18900
    }

    private var isCountryLocked: Bool {
        !(guardStatus?.allowedCountries.isEmpty ?? true)
    }

    private var upstreamCountryCode: String {
        guardStatus?.upstreamExit.countryCode.uppercased() ?? ""
    }

    var body: some View {
        VStack(spacing: 0) {
            // Minimal Header
            HStack(spacing: 10) {
                Text("代理防护")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(palette.primaryText)

                statusBadge

                Spacer()

                HStack(spacing: 8) {
                    Text(guardStatus?.enabled == true ? "已开启" : "未开启")
                        .font(.system(size: 12))
                        .foregroundStyle(palette.mutedText)
                    FlowTapToggle(
                        isOn: Binding(
                            get: { guardStatus?.enabled ?? false },
                            set: { on in toggleMaster(on) }
                        ),
                        palette: palette
                    )
                }
            }
            .padding(.horizontal, 24)
            .padding(.top, 22)
            .padding(.bottom, 16)

            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    if actionableDoctorFinding != nil {
                        doctorSuggestionBanner
                    }
                    proxyCard
                    providersGuardCard
                    accessModeCard
                    advancedSection
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 26)
            }
        }
        .onAppear {
            syncFromStatus(force: true)
            shellEnvEnabled = GuardLauncher.isShellEnvEnabled
            cliInstalled = GuardLauncher.isCLIInstalled
            aiInterfaceInstalled = GuardLauncher.isAIInterfaceInstalled
            Task {
                detectedProxies = await GuardLauncher.detectLocalProxies()
                await refreshDoctor(force: true)
            }
        }
        .onChange(of: store.guardStatus) { oldVal, newVal in
            syncFromStatus(force: false, previous: oldVal)
            shellEnvEnabled = GuardLauncher.isShellEnvEnabled
            cliInstalled = GuardLauncher.isCLIInstalled
            aiInterfaceInstalled = GuardLauncher.isAIInterfaceInstalled
            let fp = doctorFingerprint(for: newVal)
            if fp != lastDoctorFingerprint {
                Task { await refreshDoctor(force: false) }
            }
        }
    }

    // MARK: - Top Status Pill

    @ViewBuilder
    private var statusBadge: some View {
        let info: (text: String, color: Color) = {
            guard let g = guardStatus, g.enabled else {
                return ("未开启", palette.mutedText)
            }
            switch g.state {
            case "ready":
                if let cc = g.allowedCountries.first, !cc.isEmpty {
                    return ("已锁定 · \(CountryCatalog.chineseName(for: cc))", palette.green)
                }
                return ("运行中", palette.green)
            case "tripped":
                return ("已断网防漏", palette.red)
            case "probing":
                return ("校验中…", palette.amber)
            default:
                return ("请选择代理", palette.amber)
            }
        }()

        Text(info.text)
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(info.color)
            .padding(.horizontal, 8)
            .padding(.vertical, 2.5)
            .background(Capsule().fill(info.color.opacity(0.14)))
    }

    // MARK: - Recommendation Auto-Fix Banner (Driven by `flowtap doctor`)

    private static let actionableFindingCodes: Set<String> = [
        "guard_disabled",
        "missing_upstream",
        "upstream_unhealthy",
        "fallback_uses_dedicated_port",
        "fallback_equals_upstream",
        "prefer_dedicated_upstream",
        "vpn_with_fallback_proxy",
        "country_lock_disabled",
        "fail_closed_disabled",
        "system_proxy_off",
        "shell_env_off",
        "shell_env_legacy",
        "shell_env_port_mismatch"
    ]

    private var actionableDoctorFinding: GuardLauncher.DoctorFinding? {
        guard let findings = doctorResult?.findings else { return nil }
        let relevant = findings.filter {
            ($0.severity == "error" || $0.severity == "warning")
                && Self.actionableFindingCodes.contains($0.code)
        }
        return relevant.first(where: { $0.severity == "error" }) ?? relevant.first
    }

    private var showProxyEditor: Bool {
        if isEditingProxy { return true }
        guard let g = guardStatus else { return true }
        if !g.enabled || g.upstreamAddr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return true
        }
        if g.state == "tripped" {
            return true
        }
        return false
    }

    @ViewBuilder
    private var doctorSuggestionBanner: some View {
        if let finding = actionableDoctorFinding, let rec = doctorResult?.recommendation {
            let isError = (finding.severity == "error")
            let tint = isError ? palette.red : palette.amber
            let canAutoFix = !rec.upstream.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty

            HStack(alignment: .center, spacing: 12) {
                Circle()
                    .fill(tint)
                    .frame(width: 7, height: 7)

                VStack(alignment: .leading, spacing: 2.5) {
                    Text(finding.summary)
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(palette.primaryText)
                    Text(rec.reason)
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.secondaryText)
                        .lineLimit(2)
                }

                Spacer(minLength: 8)

                if canAutoFix {
                    Button {
                        applyRecommendedSetup()
                    } label: {
                        HStack(spacing: 5) {
                            if isApplyingRecommendation {
                                ProgressView()
                                    .controlSize(.mini)
                                    .scaleEffect(0.75)
                            }
                            Text(isApplyingRecommendation ? "配置中…" : "一键按推荐配置")
                                .font(.system(size: 11.5, weight: .medium))
                        }
                        .foregroundStyle(.white)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 6)
                        .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.blue))
                    }
                    .buttonStyle(.plain)
                    .disabled(isApplyingRecommendation)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 11)
            .background(RoundedRectangle(cornerRadius: 11, style: .continuous).fill(tint.opacity(0.10)))
            .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).strokeBorder(tint.opacity(0.28), lineWidth: 1))
        }
    }

    // MARK: - Block 1: AI 出口（默认收起成简洁结果卡，点「更改」展开编辑）

    private var proxyCard: some View {
        let g = guardStatus
        let isTripped = g?.enabled == true && g?.state == "tripped"

        return VStack(alignment: .leading, spacing: 10) {
            Text("AI 出口")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(palette.primaryText)

            VStack(alignment: .leading, spacing: 14) {
                proxyStatusHeader

                if let alert = activeAlertMessage(for: g) {
                    HStack(spacing: 8) {
                        Circle()
                            .fill(palette.red)
                            .frame(width: 6, height: 6)
                        Text(alert)
                            .font(.system(size: 12))
                            .foregroundStyle(palette.red)
                            .lineLimit(2)
                        Spacer(minLength: 6)
                        if isTripped && !upstreamCountryCode.isEmpty {
                            Button("改为锁定\(CountryCatalog.chineseName(for: upstreamCountryCode))") {
                                applyGuard(enabled: true, countries: [upstreamCountryCode], sysProxy: g?.systemProxy ?? false)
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

                if showProxyEditor {
                    Rectangle().fill(palette.hairline).frame(height: 1)
                    proxyEditorDrawer
                }
            }
            .padding(16)
            .background(
                ZStack(alignment: .topLeading) {
                    RoundedRectangle(cornerRadius: 14, style: .continuous).fill(palette.heroBg)
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .fill(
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
    }

    private var proxyStatusHeader: some View {
        let g = guardStatus
        let exit = g?.upstreamExit
        let hasIP = !(exit?.ip.isEmpty ?? true)
        let isTripped = g?.enabled == true && g?.state == "tripped"
        let hasUpstream = !(g?.upstreamAddr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let canCollapse = (g?.enabled == true) && hasUpstream && !isTripped

        return HStack(spacing: 13) {
            if hasIP, let cc = exit?.countryCode, !cc.isEmpty {
                Flag43View(countryCode: cc, height: 28)
            } else {
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(palette.subtleBg)
                        .frame(width: 39, height: 28)
                    Image(systemName: isTripped ? "exclamationmark.shield.fill" : "lock.shield")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(isTripped ? palette.red : palette.mutedText)
                }
            }

            VStack(alignment: .leading, spacing: 3) {
                if hasIP, let exit {
                    HStack(spacing: 8) {
                        Text(exit.ip)
                            .font(.system(size: 17.5, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(palette.primaryText)
                        Text(CountryCatalog.chineseName(for: exit.countryCode))
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(isTripped ? palette.red : palette.secondaryText)
                        if isCountryLocked && !isTripped {
                            Text("已锁定")
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundStyle(palette.green)
                                .padding(.horizontal, 6.5)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(palette.green.opacity(0.14)))
                        }
                    }

                    let parts: [String] = [
                        exit.city,
                        exit.asn,
                        hasUpstream ? "经 \(g?.upstreamAddr ?? "")" : "",
                        exit.latencyMs > 0 ? "\(exit.latencyMs) ms" : ""
                    ].filter { !$0.isEmpty }
                    if !parts.isEmpty {
                        Text(parts.joined(separator: " · "))
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.mutedText)
                            .lineLimit(1)
                    }
                } else {
                    Text(g?.enabled == true ? (g?.state == "probing" ? "正在验证出口代理…" : "等待连接出口代理") : "选择下方代理端口即可开启 AI 出口防护")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(palette.primaryText)
                    Text("仅受保护的 AI 服务走此出口，断线或地区漂移自动断网防漏")
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.mutedText)
                }
            }

            Spacer(minLength: 8)

            HStack(spacing: 7) {
                if g?.enabled == true && hasUpstream {
                    Button {
                        store.probeGuardNow()
                    } label: {
                        Text(store.guardToast ?? "重新校验")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(palette.secondaryText)
                            .padding(.horizontal, 9)
                            .padding(.vertical, 5)
                            .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.subtleBg))
                            .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(palette.hairline, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                }

                if canCollapse {
                    Button {
                        withAnimation(.easeOut(duration: 0.16)) {
                            isEditingProxy.toggle()
                        }
                        if isEditingProxy {
                            Task { detectedProxies = await GuardLauncher.detectLocalProxies() }
                        }
                    } label: {
                        Text(isEditingProxy ? "完成" : "更改")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(isEditingProxy ? palette.blue : palette.secondaryText)
                            .padding(.horizontal, 9)
                            .padding(.vertical, 5)
                            .background(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .fill(isEditingProxy ? palette.blue.opacity(0.14) : palette.subtleBg)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .strokeBorder(isEditingProxy ? palette.blue.opacity(0.35) : palette.hairline, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private var proxyEditorDrawer: some View {
        let g = guardStatus
        let trimmedInput = upstreamInput.trimmingCharacters(in: .whitespacesAndNewlines)

        return VStack(alignment: .leading, spacing: 12) {
            if !detectedProxies.isEmpty {
                VStack(alignment: .leading, spacing: 7) {
                    Text("选择本机出口代理（点选立即生效）")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(palette.mutedText)

                    VStack(spacing: 6) {
                        ForEach(detectedProxies) { item in
                            let selected = trimmedInput == item.address && g?.enabled == true
                            Button {
                                upstreamInput = item.address
                                let keepCountries = (item.address == g?.upstreamAddr) ? (g?.allowedCountries ?? []) : []
                                applyGuard(enabled: true, countries: keepCountries, sysProxy: g?.systemProxy ?? true)
                            } label: {
                                HStack(spacing: 9) {
                                    Image(systemName: selected ? "largecircle.fill.circle" : "circle")
                                        .font(.system(size: 13))
                                        .foregroundStyle(selected ? palette.green : palette.mutedText)

                                    Text(item.address)
                                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                                        .foregroundStyle(palette.primaryText)

                                    Text(item.label)
                                        .font(.system(size: 11.5))
                                        .foregroundStyle(palette.secondaryText)

                                    if item.recommended {
                                        Text("推荐")
                                            .font(.system(size: 10, weight: .semibold))
                                            .foregroundStyle(palette.green)
                                            .padding(.horizontal, 5.5)
                                            .padding(.vertical, 1.5)
                                            .background(Capsule().fill(palette.green.opacity(0.15)))
                                    }

                                    Spacer(minLength: 6)

                                    Text(item.note)
                                        .font(.system(size: 11))
                                        .foregroundStyle(palette.mutedText)
                                        .lineLimit(1)
                                }
                                .padding(.horizontal, 11)
                                .padding(.vertical, 8)
                                .background(
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .fill(selected ? palette.selectedRowBg : palette.subtleBg)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .strokeBorder(selected ? palette.green.opacity(0.35) : palette.hairline, lineWidth: 1)
                                )
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }

            HStack(spacing: 8) {
                TextField("其他代理地址，例如 socks5://127.0.0.1:1080", text: $upstreamInput)
                    .textFieldStyle(.plain)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(palette.primaryText)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(palette.subtleBg))
                    .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(palette.hairline, lineWidth: 1))
                    .onSubmit { saveUpstreamAndEnable() }

                Button {
                    saveUpstreamAndEnable()
                } label: {
                    Text(g?.enabled == true ? "应用" : "开启防护")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(palette.blue)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(palette.blue.opacity(0.14)))
                }
                .buttonStyle(.plain)
                .disabled(trimmedInput.isEmpty)
                .opacity(trimmedInput.isEmpty ? 0.45 : 1)
            }

            Rectangle().fill(palette.hairline).frame(height: 1)

            Button {
                toggleCurrentCountryLock()
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: isCountryLocked ? "checkmark.square.fill" : "square")
                        .font(.system(size: 14))
                        .foregroundStyle(isCountryLocked ? palette.green : palette.mutedText)
                    Text(countryLockLabel)
                        .font(.system(size: 12))
                        .foregroundStyle(palette.secondaryText)
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(upstreamCountryCode.isEmpty && !isCountryLocked)
            .opacity((upstreamCountryCode.isEmpty && !isCountryLocked) ? 0.5 : 1)
        }
    }

    // MARK: - Block 2: 按 AI 商家防护（零进程清单）

    private var providersGuardCard: some View {
        let enabledProviders = store.providers.filter(\.enabled)

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("按服务防护")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(palette.primaryText)
                Text("命中目标域名强制走指定代理，其余网页原样透传当前网络")
                    .font(.system(size: 11.5))
                    .foregroundStyle(palette.mutedText)
                Spacer()
                Button {
                    store.activeTab = .rules
                } label: {
                    Text("管理服务 →")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(palette.blue)
                }
                .buttonStyle(.plain)
            }

            VStack(spacing: 0) {
                if enabledProviders.isEmpty {
                    Text("请先在「监听目标」启用至少一个服务")
                        .font(.system(size: 12))
                        .foregroundStyle(palette.mutedText)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(16)
                } else {
                    ForEach(Array(enabledProviders.enumerated()), id: \.element.id) { idx, provider in
                        if idx > 0 {
                            Rectangle().fill(palette.hairline).frame(height: 1)
                        }
                        providerGuardRow(provider)
                    }
                }
            }
            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(palette.cardBg))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(palette.cardBorder, lineWidth: 1))
        }
    }

    @ViewBuilder
    private func providerGuardRow(_ provider: AIProvider) -> some View {
        let isEditing = (editingProviderID == provider.id)
        let customUp = provider.trimmedUpstream
        let exitInfo = guardStatus?.providerExits?[provider.id]

        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(provider.name)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(provider.guardEnabled ? palette.primaryText : palette.mutedText)

                        if provider.guardEnabled, let exit = exitInfo, !exit.ip.isEmpty {
                            Text("\(exit.ip) · \(CountryCatalog.chineseName(for: exit.countryCode))")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(palette.green)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(palette.green.opacity(0.12)))
                        }
                    }

                    Text(providerRouteSubtitle(provider: provider, customUp: customUp))
                        .font(.system(size: 11.5, design: customUp.isEmpty ? .default : .monospaced))
                        .foregroundStyle(palette.mutedText)
                        .lineLimit(1)
                }

                Spacer()

                if provider.guardEnabled {
                    Button {
                        withAnimation(.easeOut(duration: 0.14)) {
                            if isEditing {
                                editingProviderID = nil
                            } else {
                                editingProviderID = provider.id
                                providerUpstreamInput = customUp
                            }
                        }
                    } label: {
                        Text(isEditing ? "取消" : (customUp.isEmpty ? "单独换端口" : "修改端口"))
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(palette.secondaryText)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(palette.subtleBg))
                    }
                    .buttonStyle(.plain)
                }

                FlowTapToggle(
                    isOn: Binding(
                        get: { provider.guardEnabled },
                        set: { _ in store.toggleProviderGuard(provider.id) }
                    ),
                    palette: palette
                )
            }

            if isEditing {
                HStack(spacing: 8) {
                    TextField("留空复用默认代理；或填独立端口如 127.0.0.1:17891", text: $providerUpstreamInput)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(palette.primaryText)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.subtleBg))
                        .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(palette.hairline, lineWidth: 1))
                        .onSubmit {
                            store.setProviderUpstream(provider.id, upstream: providerUpstreamInput)
                            editingProviderID = nil
                        }

                    Button("保存") {
                        store.setProviderUpstream(provider.id, upstream: providerUpstreamInput)
                        editingProviderID = nil
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(palette.blue)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.blue.opacity(0.14)))

                    if !customUp.isEmpty {
                        Button("恢复默认") {
                            store.setProviderUpstream(provider.id, upstream: "")
                            editingProviderID = nil
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.mutedText)
                    }
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    private func providerRouteSubtitle(provider: AIProvider, customUp: String) -> String {
        if !provider.guardEnabled {
            return "未开启防护 · 沿用当前系统网络"
        }
        if !customUp.isEmpty {
            return "独立代理：\(customUp)"
        }
        let locked = guardStatus?.allowedCountries.first.map { " · 锁定\(CountryCatalog.chineseName(for: $0))" } ?? ""
        return "使用上方默认代理\(locked) · \(provider.domains.prefix(3).joined(separator: ", "))"
    }

    // MARK: - Block 3: 流量接入（免配进程）

    private var accessModeCard: some View {
        let g = guardStatus
        let sysActive = g?.systemProxyActive == true

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("流量接入")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(palette.primaryText)
                Text("全局自动识别上方服务，无需逐个配置进程")
                    .font(.system(size: 11.5))
                    .foregroundStyle(palette.mutedText)
                Spacer()
            }

            VStack(spacing: 0) {
                // Row 1: macOS System Proxy (Zero password prompt via root flowtapd!)
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 7) {
                            Text("接管系统代理")
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(palette.primaryText)
                            if sysActive {
                                Text("已接管")
                                    .font(.system(size: 10.5, weight: .medium))
                                    .foregroundStyle(palette.green)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 1.5)
                                    .background(Capsule().fill(palette.green.opacity(0.14)))
                            }
                        }
                        Text(activeFallbackProxy.isEmpty
                             ? "通过 PAC 按需分流，仅受保护服务走 FlowTap，其余网站直连；退出自动恢复"
                             : "通过 PAC 按需分流，受保护服务走 FlowTap，其余流量交给 \(activeFallbackProxy)，局域网直连")
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.mutedText)
                    }

                    Spacer()

                    FlowTapToggle(
                        isOn: Binding(
                            get: { g?.systemProxy == true },
                            set: { on in toggleSystemProxy(on) }
                        ),
                        palette: palette
                    )
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)

                Rectangle().fill(palette.hairline).frame(height: 1)

                // Row 2: Global Terminal Proxy Env (~/.zshrc)
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 7) {
                            Text("接管终端环境")
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(palette.primaryText)
                            if shellEnvEnabled {
                                Text("已写入")
                                    .font(.system(size: 10.5, weight: .medium))
                                    .foregroundStyle(palette.green)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 1.5)
                                    .background(Capsule().fill(palette.green.opacity(0.14)))
                            }
                        }
                        Text(activeFallbackProxy.isEmpty
                             ? "写入 ~/.zshrc，终端 CLI 与脚本自动按服务分流，其余请求保持直连"
                             : "写入 ~/.zshrc，终端 CLI 按服务走防护出口，其余请求自动转交 \(activeFallbackProxy)")
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.mutedText)
                    }

                    Spacer()

                    FlowTapToggle(
                        isOn: Binding(
                            get: { shellEnvEnabled },
                            set: { on in toggleShellEnv(on) }
                        ),
                        palette: palette
                    )
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)

                Rectangle().fill(palette.hairline).frame(height: 1)

                nonAITrafficRow

                if let notice = noticeText {
                    Rectangle().fill(palette.hairline).frame(height: 1)
                    HStack(spacing: 8) {
                        Circle()
                            .fill(noticeIsError ? palette.red : palette.green)
                            .frame(width: 6, height: 6)
                        Text(notice)
                            .font(.system(size: 11.5))
                            .foregroundStyle(noticeIsError ? palette.red : palette.secondaryText)
                            .lineLimit(2)
                        Spacer(minLength: 6)
                        if noticeShowSourceCopy {
                            Button(copiedSourceCmd ? "已复制" : "复制 source ~/.zshrc") {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString("source ~/.zshrc", forType: .string)
                                copiedSourceCmd = true
                                Task {
                                    try? await Task.sleep(for: .seconds(1.5))
                                    copiedSourceCmd = false
                                }
                            }
                            .buttonStyle(.plain)
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(palette.blue)
                        }
                        Button {
                            noticeText = nil
                        } label: {
                            Image(systemName: "xmark")
                                .font(.system(size: 9.5, weight: .semibold))
                                .foregroundStyle(palette.mutedText)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 9)
                }
            }
            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(palette.cardBg))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(palette.cardBorder, lineWidth: 1))
        }
    }

    // MARK: - Collapsed Advanced Section

    private var advancedSection: some View {
        let g = guardStatus

        return VStack(alignment: .leading, spacing: 10) {
            Button {
                withAnimation(.easeOut(duration: 0.16)) {
                    showAdvanced.toggle()
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: showAdvanced ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                    Text("高级设置")
                        .font(.system(size: 12, weight: .medium))
                    if !showAdvanced {
                        Text("分流统计 · 本地端口 · AI 配置接口 · 内核沙盒")
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.mutedText.opacity(0.8))
                    }
                    Spacer()
                }
                .foregroundStyle(palette.mutedText)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if showAdvanced {
                VStack(alignment: .leading, spacing: 0) {
                    // Stats + Internal Port
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("本地分流统计")
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(palette.primaryText)
                            Text("防护转发 \(g?.forwardedCount ?? 0) 次 · 普通流量透传 \(g?.passthroughCount ?? 0) 次 · 熔断拦截 \(g?.blockedCount ?? 0) 次")
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(palette.mutedText)
                            if let bt = g?.lastBlockedTarget, !bt.isEmpty, let br = g?.lastBlockedReason, !br.isEmpty {
                                Text("最近拦截：\(bt) · \(br)")
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(palette.red)
                                    .lineLimit(1)
                            }
                        }
                        Spacer()
                        HStack(spacing: 6) {
                            Text("内部端口")
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.mutedText)
                            TextField("18900", text: $listenPortInput)
                                .textFieldStyle(.plain)
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(palette.primaryText)
                                .frame(width: 64)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4.5)
                                .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(palette.subtleBg))
                                .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(palette.hairline, lineWidth: 1))
                                .onSubmit {
                                    applyGuard(enabled: g?.enabled ?? false, countries: g?.allowedCountries ?? [], sysProxy: g?.systemProxy ?? false)
                                }
                        }
                    }
                    .padding(14)

                    Rectangle().fill(palette.hairline).frame(height: 1)

                    // Strict Mode Toggle (Block non-AI instead of passthrough)
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2.5) {
                            Text("严格模式：拦截其他未配置域名")
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(palette.primaryText)
                            Text("默认关闭（其他网页原样透传）；仅在需要彻底封锁其他域名时开启")
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.mutedText)
                        }
                        Spacer()
                        FlowTapToggle(
                            isOn: Binding(
                                get: { onlyAllowedHosts },
                                set: { val in
                                    onlyAllowedHosts = val
                                    applyGuard(enabled: g?.enabled ?? false, countries: g?.allowedCountries ?? [], sysProxy: g?.systemProxy ?? false)
                                }
                            ),
                            palette: palette
                        )
                    }
                    .padding(14)

                    Rectangle().fill(palette.hairline).frame(height: 1)

                    aiInterfaceRow

                    Rectangle().fill(palette.hairline).frame(height: 1)

                    // Optional CLI Kernel Hard-Lock (flowtap-lock)
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2.5) {
                            Text("高敏命令内核硬锁（flowtap-lock）")
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(palette.primaryText)
                            Text("使用 `flowtap-lock <命令>` 启动，在内核层阻断直连与本地 DNS")
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.mutedText)
                        }
                        Spacer()
                        Button {
                            switch GuardLauncher.ensureCLIInstalled() {
                            case .success(let p):
                                cliInstalled = true
                                noticeIsError = false
                                noticeShowSourceCopy = false
                                noticeText = "已安装 flowtap-lock 到 \(p)"
                            case .failure(let err):
                                noticeIsError = true
                                noticeShowSourceCopy = false
                                noticeText = err.localizedDescription
                            }
                        } label: {
                            Text(cliInstalled ? "已安装" : "安装命令")
                                .font(.system(size: 11.5, weight: .medium))
                                .foregroundStyle(cliInstalled ? palette.green : palette.blue)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill((cliInstalled ? palette.green : palette.blue).opacity(0.13)))
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(14)

                    Rectangle().fill(palette.hairline).frame(height: 1)

                    // Clash Dedicated Port Tip
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("独立监听端口示例（避免上游规则将受保护域名分流为直连）")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.primaryText)
                            Spacer()
                            Button {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(clashSnippet, forType: .string)
                                copiedClashSnippet = true
                                Task {
                                    try? await Task.sleep(for: .seconds(1.5))
                                    copiedClashSnippet = false
                                }
                            } label: {
                                Text(copiedClashSnippet ? "已复制" : "复制配置")
                                    .font(.system(size: 11.5, weight: .medium))
                                    .foregroundStyle(palette.blue)
                            }
                            .buttonStyle(.plain)
                        }

                        Text(clashSnippet)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(palette.secondaryText)
                            .textSelection(.enabled)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(palette.subtleBg))
                    }
                    .padding(14)
                }
                .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(palette.cardBg))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(palette.cardBorder, lineWidth: 1))
            }
        }
    }

    // MARK: - Helpers & Actions

    private var countryLockLabel: String {
        if let locked = guardStatus?.allowedCountries.first, !locked.isEmpty {
            return "锁定出口国家（\(CountryCatalog.chineseName(for: locked))），断线或变国家自动断网防漏"
        }
        if !upstreamCountryCode.isEmpty {
            return "锁定当前出口国家（\(CountryCatalog.chineseName(for: upstreamCountryCode))），断线或漂移自动断网防漏"
        }
        return "断线自动断网防漏已默认开启（连上代理后可一键锁定国家）"
    }

    private func toggleMaster(_ on: Bool) {
        let defaults = UserDefaults.standard
        if on {
            if upstreamInput.trimmingCharacters(in: .whitespaces).isEmpty {
                if let first = detectedProxies.first {
                    upstreamInput = first.address
                }
            }
            let restoreSys = defaults.bool(forKey: "flowtap.guard.masterSavedSysProxy")
            let restoreShell = defaults.bool(forKey: "flowtap.guard.masterSavedShellEnv")
            let wantSys = (guardStatus?.systemProxy == true) || restoreSys
            applyGuard(enabled: true, countries: guardStatus?.allowedCountries ?? [], sysProxy: wantSys)
            if restoreShell && !GuardLauncher.isShellEnvEnabled {
                if case .success = GuardLauncher.setShellEnvEnabled(true, listenPort: currentPort) {
                    shellEnvEnabled = true
                    cliInstalled = GuardLauncher.isCLIInstalled
                }
            }
            defaults.set(false, forKey: "flowtap.guard.masterSavedSysProxy")
            defaults.set(false, forKey: "flowtap.guard.masterSavedShellEnv")
            noticeIsError = false
            noticeShowSourceCopy = false
            noticeText = "已开启代理防护"
        } else {
            let wasSys = guardStatus?.systemProxy ?? false
            let wasShell = GuardLauncher.isShellEnvEnabled
            defaults.set(wasSys, forKey: "flowtap.guard.masterSavedSysProxy")
            defaults.set(wasShell, forKey: "flowtap.guard.masterSavedShellEnv")
            if wasShell {
                _ = GuardLauncher.setShellEnvEnabled(false, listenPort: currentPort)
                shellEnvEnabled = false
            }
            applyGuard(enabled: false, countries: guardStatus?.allowedCountries ?? [], sysProxy: false)
            noticeIsError = false
            noticeShowSourceCopy = false
            noticeText = "已关闭代理防护，系统代理与终端环境已自动恢复"
        }
    }

    private func saveUpstreamAndEnable() {
        let trimmed = upstreamInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let countries = (trimmed == guardStatus?.upstreamAddr) ? (guardStatus?.allowedCountries ?? []) : []
        applyGuard(enabled: true, countries: countries, sysProxy: guardStatus?.systemProxy ?? false)
    }

    private func toggleCurrentCountryLock() {
        if isCountryLocked {
            applyGuard(enabled: guardStatus?.enabled ?? true, countries: [], sysProxy: guardStatus?.systemProxy ?? false)
        } else if !upstreamCountryCode.isEmpty {
            applyGuard(enabled: guardStatus?.enabled ?? true, countries: [upstreamCountryCode], sysProxy: guardStatus?.systemProxy ?? false)
        }
    }

    private func toggleSystemProxy(_ on: Bool) {
        if on && upstreamInput.trimmingCharacters(in: .whitespaces).isEmpty {
            if let first = detectedProxies.first {
                upstreamInput = first.address
            }
        }
        applyGuard(enabled: on ? true : (guardStatus?.enabled ?? false), countries: guardStatus?.allowedCountries ?? [], sysProxy: on)
        noticeIsError = false
        noticeShowSourceCopy = false
        noticeText = on ? "已开启系统代理按需分流" : "已恢复系统代理"
    }

    private func toggleShellEnv(_ on: Bool) {
        switch GuardLauncher.setShellEnvEnabled(on, listenPort: currentPort) {
        case .success:
            shellEnvEnabled = on
            cliInstalled = GuardLauncher.isCLIInstalled
            if on && guardStatus?.enabled != true {
                if upstreamInput.trimmingCharacters(in: .whitespaces).isEmpty, let first = detectedProxies.first {
                    upstreamInput = first.address
                }
                if !upstreamInput.trimmingCharacters(in: .whitespaces).isEmpty {
                    applyGuard(enabled: true, countries: guardStatus?.allowedCountries ?? [], sysProxy: guardStatus?.systemProxy ?? false)
                }
            }
            noticeIsError = false
            noticeShowSourceCopy = on
            noticeText = on ? "已写入 ~/.zshrc，新开终端即生效" : "已移除 ~/.zshrc 中的代理配置"
            Task { await refreshDoctor(force: true) }
        case .failure(let err):
            noticeIsError = true
            noticeShowSourceCopy = false
            noticeText = err.localizedDescription
        }
    }

    private var activeFallbackProxy: String {
        (guardStatus?.fallbackProxy ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var nonAITrafficRow: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 7) {
                        Text("其余流量")
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundStyle(palette.primaryText)
                        if !activeFallbackProxy.isEmpty {
                            Text(activeFallbackProxy)
                                .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                                .foregroundStyle(palette.blue)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1.5)
                                .background(Capsule().fill(palette.blue.opacity(0.14)))
                        }
                    }
                    Text(useFallbackProxy
                         ? "未纳入防护的流量交给备用代理，离线自动回落直连"
                         : "未纳入防护的网站与终端请求保持直连，不经过代理")
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.mutedText)
                }

                Spacer()

                HStack(spacing: 2) {
                    nonAIModePill(title: "直连", selected: !useFallbackProxy) {
                        switchNonAIMode(useProxy: false)
                    }
                    nonAIModePill(title: "备用代理", selected: useFallbackProxy) {
                        switchNonAIMode(useProxy: true)
                    }
                }
                .padding(2)
                .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.subtleBg))
                .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(palette.hairline, lineWidth: 1))
            }

            if useFallbackProxy {
                let emptyInput = fallbackProxyInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                HStack(spacing: 8) {
                    TextField("输入备用代理地址，如 127.0.0.1:7897", text: $fallbackProxyInput)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(palette.primaryText)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.triggerBg))
                        .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(palette.triggerBorder, lineWidth: 1))
                        .onSubmit {
                            saveFallbackProxy()
                        }

                    Button("应用") {
                        saveFallbackProxy()
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.blue))
                    .disabled(emptyInput)
                    .opacity(emptyInput ? 0.5 : 1)
                }

                if !fallbackCandidateProxies.isEmpty {
                    HStack(spacing: 6) {
                        Text("快捷填入:")
                            .font(.system(size: 11))
                            .foregroundStyle(palette.mutedText)
                        ForEach(fallbackCandidateProxies) { item in
                            let isCurrent = activeFallbackProxy == item.address
                            Button {
                                fallbackProxyInput = item.address
                                saveFallbackProxy()
                            } label: {
                                HStack(spacing: 4) {
                                    Circle()
                                        .fill(isCurrent ? palette.blue : palette.green)
                                        .frame(width: 5, height: 5)
                                    Text("\(item.address) · \(item.label)")
                                        .font(.system(size: 10.5, design: .monospaced))
                                }
                                .foregroundStyle(isCurrent ? palette.blue : palette.secondaryText)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background(
                                    Capsule().fill(isCurrent ? palette.blue.opacity(0.14) : palette.triggerBg)
                                )
                                .overlay(
                                    Capsule().strokeBorder(
                                        isCurrent ? palette.blue.opacity(0.4) : palette.hairline,
                                        lineWidth: 1
                                    )
                                )
                            }
                            .buttonStyle(.plain)
                        }
                        Spacer(minLength: 0)
                    }
                } else {
                    Text("请填入常规分流代理端口（如 127.0.0.1:7897），避免复用上方 AI 专属端口。")
                        .font(.system(size: 11))
                        .foregroundStyle(palette.mutedText)
                }

                Text("适用于需要本地分流代理继续处理日常外网的场景；本机与局域网始终直连。")
                    .font(.system(size: 11))
                    .foregroundStyle(palette.mutedText)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    private func nonAIModePill(title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 11.5, weight: selected ? .medium : .regular))
                .foregroundStyle(selected ? palette.primaryText : palette.mutedText)
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(
                    RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                        .fill(selected ? palette.cardBg : Color.clear)
                )
        }
        .buttonStyle(.plain)
    }

    private var aiInterfaceRow: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2.5) {
                Text("AI 配置接口（flowtap CLI + Skill）")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(palette.primaryText)
                Text("安装 ~/.local/bin/flowtap 与 Agent Skill，支持让 AI 体检、预览并按推荐方案调整配置")
                    .font(.system(size: 11.5))
                    .foregroundStyle(palette.mutedText)
            }
            Spacer()
            HStack(spacing: 8) {
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(GuardLauncher.aiQuickPrompt, forType: .string)
                    copiedAIPrompt = true
                    Task {
                        try? await Task.sleep(for: .seconds(1.5))
                        copiedAIPrompt = false
                    }
                } label: {
                    Text(copiedAIPrompt ? "已复制" : "复制提示词")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(palette.secondaryText)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(palette.triggerBg))
                        .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(palette.hairline, lineWidth: 1))
                }
                .buttonStyle(.plain)

                Button {
                    switch GuardLauncher.installAIControlInterface() {
                    case .success(let msg):
                        cliInstalled = GuardLauncher.isCLIInstalled
                        aiInterfaceInstalled = GuardLauncher.isAIInterfaceInstalled
                        noticeIsError = false
                        noticeShowSourceCopy = false
                        noticeText = msg
                    case .failure(let err):
                        noticeIsError = true
                        noticeShowSourceCopy = false
                        noticeText = err.localizedDescription
                    }
                } label: {
                    Text(aiInterfaceInstalled ? "已安装" : "一键安装")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(aiInterfaceInstalled ? palette.green : palette.blue)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill((aiInterfaceInstalled ? palette.green : palette.blue).opacity(0.13)))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(14)
    }

    private var fallbackCandidateProxies: [GuardLauncher.DetectedLocalProxy] {
        let currentUp = upstreamInput.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return detectedProxies.filter { item in
            let lower = item.address.lowercased()
            if lower.hasSuffix(":17890") { return false }
            if !currentUp.isEmpty && lower == currentUp { return false }
            return true
        }
    }

    private func preferredDailyProxy() -> String? {
        if let clash = fallbackCandidateProxies.first(where: { $0.address.hasSuffix(":7897") || $0.address.hasSuffix(":7890") }) {
            return clash.address
        }
        return fallbackCandidateProxies.first?.address
    }

    private func switchNonAIMode(useProxy: Bool) {
        useFallbackProxy = useProxy
        if !useProxy {
            if !activeFallbackProxy.isEmpty {
                applyGuard(
                    enabled: guardStatus?.enabled ?? false,
                    countries: guardStatus?.allowedCountries ?? [],
                    sysProxy: guardStatus?.systemProxy ?? false,
                    fallbackOverride: ""
                )
                noticeIsError = false
                noticeShowSourceCopy = false
                noticeText = "其余流量已切换为直连"
            }
            return
        }
        if fallbackProxyInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           let suggested = preferredDailyProxy() {
            fallbackProxyInput = suggested
        }
        if !fallbackProxyInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            saveFallbackProxy()
        }
    }

    private func saveFallbackProxy() {
        let trimmed = fallbackProxyInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        useFallbackProxy = true
        applyGuard(
            enabled: guardStatus?.enabled ?? true,
            countries: guardStatus?.allowedCountries ?? [],
            sysProxy: guardStatus?.systemProxy ?? false,
            fallbackOverride: trimmed
        )
        noticeIsError = false
        noticeShowSourceCopy = false
        noticeText = "已将其余流量指向 \(trimmed)"
    }

    private func applyGuard(enabled: Bool, countries: [String], sysProxy: Bool, fallbackOverride: String? = nil) {
        let effectiveFallback: String
        if let fallbackOverride {
            effectiveFallback = fallbackOverride.trimmingCharacters(in: .whitespacesAndNewlines)
        } else if useFallbackProxy {
            effectiveFallback = fallbackProxyInput.trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            effectiveFallback = ""
        }
        let cfg = GuardConfig(
            enabled: enabled,
            listenPort: currentPort,
            upstreamAddr: upstreamInput.trimmingCharacters(in: .whitespacesAndNewlines),
            fallbackProxy: effectiveFallback,
            allowedCountries: countries,
            failClosed: true,
            onlyAllowedHosts: onlyAllowedHosts,
            systemProxy: sysProxy
        )
        store.updateGuardConfig(cfg)
    }

    private func activeAlertMessage(for g: GuardStatus?) -> String? {
        if let err = store.guardErrorMessage, !err.isEmpty { return err }
        if let lErr = g?.listenError, !lErr.isEmpty { return "本地端口监听失败：\(lErr)" }
        if let sErr = g?.systemProxyError, !sErr.isEmpty { return "系统代理设置失败：\(sErr)" }
        if g?.enabled == true && g?.state == "tripped", let reason = g?.trippedReason, !reason.isEmpty {
            return reason
        }
        return nil
    }

    private func doctorFingerprint(for g: GuardStatus?) -> String {
        guard let g else { return "nil" }
        let cc = g.allowedCountries.joined(separator: ",")
        let fb = g.fallbackProxy ?? ""
        let sp = g.systemProxy ?? false
        return "\(g.enabled)|\(g.upstreamAddr)|\(fb)|\(cc)|\(g.failClosed)|\(sp)|\(g.healthy)|\(g.state)|\(GuardLauncher.isShellEnvEnabled)"
    }

    private func refreshDoctor(force: Bool) async {
        let fp = doctorFingerprint(for: guardStatus)
        if !force && fp == lastDoctorFingerprint && doctorResult != nil {
            return
        }
        lastDoctorFingerprint = fp
        let res = await GuardLauncher.runDoctor()
        await MainActor.run {
            doctorResult = res
        }
    }

    private func applyRecommendedSetup() {
        guard !isApplyingRecommendation else { return }
        isApplyingRecommendation = true
        Task {
            let result = await GuardLauncher.runRecommendedSetup()
            let updatedProxies = await GuardLauncher.detectLocalProxies()
            let updatedDoctor = await GuardLauncher.runDoctor()
            await MainActor.run {
                isApplyingRecommendation = false
                detectedProxies = updatedProxies
                doctorResult = updatedDoctor
                lastDoctorFingerprint = doctorFingerprint(for: guardStatus)
                shellEnvEnabled = GuardLauncher.isShellEnvEnabled
                cliInstalled = GuardLauncher.isCLIInstalled
                aiInterfaceInstalled = GuardLauncher.isAIInterfaceInstalled
                switch result {
                case .success(let res):
                    withAnimation(.easeOut(duration: 0.16)) {
                        isEditingProxy = false
                    }
                    noticeIsError = false
                    let shellChanged = (res.shellChanged == true)
                    noticeShowSourceCopy = shellChanged
                    noticeText = shellChanged
                        ? "已按推荐方案完成配置并更新 ~/.zshrc"
                        : "已按推荐方案完成配置"
                case .failure(let err):
                    noticeIsError = true
                    noticeShowSourceCopy = false
                    noticeText = err.localizedDescription
                }
            }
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
            hasSyncedFromDaemon = true
            return
        }
        guard let prev = previous else { return }
        if prev.upstreamAddr != g.upstreamAddr {
            upstreamInput = g.upstreamAddr
        }
        let prevFB = (prev.fallbackProxy ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let newFB = (g.fallbackProxy ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if prevFB != newFB {
            fallbackProxyInput = newFB
            useFallbackProxy = !newFB.isEmpty
        }
        if prev.parsedPort != g.parsedPort {
            listenPortInput = "\(g.parsedPort)"
        }
        if prev.onlyAllowedHosts != g.onlyAllowedHosts {
            onlyAllowedHosts = g.onlyAllowedHosts
        }
    }
}
