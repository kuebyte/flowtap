import SwiftUI

struct ExitOverviewView: View {
    @Bindable var store: AppStore
    let palette: FlowTapPalette

    @State private var isDropdownOpen = false
    @State private var triggerFrame: CGRect = .zero

    var body: some View {
        let sum = store.currentSummary
        let hasLeak = sum.directCount > 0
        let options = store.scopeOptions(palette: palette)

        VStack(spacing: 0) {
                // Header with Globally-Unified Custom App Switcher (Fixed above ScrollView so dropdown never clips!)
                HStack(spacing: 12) {
                    Text("当前出口")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(palette.primaryText)

                    UnifiedScopeDropdownButton(
                        options: options,
                        selectedID: store.selectedScopeID,
                        palette: palette,
                        isOpen: $isDropdownOpen,
                        coordinateSpaceName: "exitDropdownSpace",
                        triggerFrame: $triggerFrame
                    )

                    Spacer()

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
                            .help("恢复显示全部旧记录")
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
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
                                .padding(.horizontal, 11)
                                .padding(.vertical, 6)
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
                        .help("过滤掉当前之前的所有旧流量，从此刻重新统计一致性与直连次数")
                    }

                    Button {
                        store.triggerProbeRefresh()
                    } label: {
                        Text(store.probeToast ?? "重新探测")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.primaryText)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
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
                .padding(.horizontal, 24)
                .padding(.top, 22)
                .padding(.bottom, 16)

                ScrollView {
                    VStack(alignment: .leading, spacing: 24) {
                        // Hero Exit Card
                        VStack(alignment: .leading, spacing: 20) {
                            HStack(alignment: .center, spacing: 16) {
                                Flag43View(countryCode: sum.heroCountryCode, height: 32)

                                VStack(alignment: .leading, spacing: 4) {
                                    HStack(spacing: 10) {
                                        Text(sum.heroIP)
                                            .font(.system(size: 24, weight: .semibold, design: .monospaced))
                                            .monospacedDigit()
                                            .foregroundStyle(palette.primaryText)

                                        let tagColor = sum.heroIsAlert ? palette.red : (sum.heroIsWarning ? palette.amber : palette.green)
                                        Text(sum.heroTag)
                                            .font(.system(size: 11.5, weight: .medium))
                                            .foregroundStyle(tagColor)
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 2.5)
                                            .background(Capsule().fill(tagColor.opacity(0.15)))
                                    }

                                    Text(sum.heroSubtitle)
                                        .font(.system(size: 12.5))
                                        .foregroundStyle(palette.mutedText)
                                }

                                Spacer()

                                VStack(alignment: .trailing, spacing: 4) {
                                    if sum.latencyMs > 0 {
                                        Text("\(sum.latencyMs) ms")
                                            .font(.system(size: 12.5, weight: .medium, design: .monospaced))
                                            .monospacedDigit()
                                            .foregroundStyle(palette.green)
                                    }
                                    Text(sum.heroNode)
                                        .font(.system(size: 12))
                                        .foregroundStyle(palette.mutedText)
                                }
                            }

                            Rectangle()
                                .fill(palette.hairline)
                                .frame(height: 1)

                            // Clean 3-Metric Summary Strip
                            HStack(spacing: 0) {
                                kpiBlock(
                                    title: "出口一致性",
                                    value: "\(sum.consistencyPercent)%",
                                    valueColor: sum.consistencyPercent == 100 ? palette.green : palette.primaryText
                                )
                                kpiBlock(
                                    title: "出现出口数",
                                    value: "\(sum.uniqueExitCount) 个",
                                    valueColor: palette.primaryText
                                )
                                kpiBlock(
                                    title: "直连次数",
                                    value: "\(sum.directCount) 次",
                                    valueColor: hasLeak ? palette.red : palette.green
                                )
                            }
                        }
                        .padding(20)
                        .background(
                            ZStack(alignment: .topLeading) {
                                RoundedRectangle(cornerRadius: 16, style: .continuous)
                                    .fill(palette.heroBg)
                                RoundedRectangle(cornerRadius: 16, style: .continuous)
                                    .fill(
                                        RadialGradient(
                                            colors: [palette.heroGlow, Color.clear],
                                            center: .topLeading,
                                            startRadius: 4,
                                            endRadius: 340
                                        )
                                    )
                            }
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .strokeBorder(palette.heroBorder, lineWidth: 1)
                        )

                        // Observed Exit Breakdown Cards
                        VStack(alignment: .leading, spacing: 12) {
                            HStack {
                                Text(store.selectedScopeID == "all" ? "出口分布（全部服务）" : "出口分布 · \(sum.scopeTitle)")
                                    .font(.system(size: 12.5, weight: .semibold))
                                    .foregroundStyle(palette.primaryText)

                                Spacer()

                                Button {
                                    store.activeTab = .flows
                                } label: {
                                    Text("查看对应流量 →")
                                        .font(.system(size: 12, weight: .medium))
                                        .foregroundStyle(palette.blue)
                                }
                                .buttonStyle(.plain)
                            }

                            if sum.distribution.isEmpty {
                                Text("当前目标尚无外连记录")
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(palette.mutedText)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 32)
                                    .background(
                                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                                            .fill(palette.cardBg)
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                                            .strokeBorder(palette.cardBorder, lineWidth: 1)
                                    )
                            } else {
                                VStack(spacing: 10) {
                                    ForEach(sum.distribution) { item in
                                        distributionCard(item: item, isSingle: sum.distribution.count == 1)
                                    }
                                }
                            }
                        }
                    }
                    .padding(.horizontal, 24)
                    .padding(.bottom, 24)
                }
            }

        .coordinateSpace(name: "exitDropdownSpace")
        .overlay(alignment: .topLeading) {
            UnifiedScopeDropdownOverlay(
                options: options,
                selectedID: store.selectedScopeID,
                palette: palette,
                triggerFrame: triggerFrame,
                menuWidth: 256,
                isOpen: $isDropdownOpen
            ) { picked in
                store.selectedScopeID = picked
            }
        }
    }

    @ViewBuilder
    private func kpiBlock(title: String, value: String, valueColor: Color) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(.system(size: 12))
                .foregroundStyle(palette.mutedText)
            Text(value)
                .font(.system(size: 18, weight: .semibold, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(valueColor)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder
    private func distributionCard(item: ExitDistributionItem, isSingle: Bool) -> some View {
        let barColor: Color = {
            if item.pathKind == .direct { return palette.red }
            if item.isSplit { return palette.amber }
            return isSingle ? palette.green : palette.blue
        }()

        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Flag43View(countryCode: item.countryCode, height: 18)

                HStack(alignment: .firstTextBaseline, spacing: 9) {
                    Text(item.ip)
                        .font(.system(size: 13.5, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(palette.primaryText)

                    Text(item.countryName)
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(palette.primaryText)

                    Text(item.nodeLabel)
                        .font(.system(size: 12))
                        .foregroundStyle(palette.mutedText)
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                HStack(spacing: 10) {
                    if let badge = item.badgeText {
                        let c = (item.pathKind == .direct) ? palette.red : palette.amber
                        Text(badge)
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(c)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(c.opacity(0.15)))
                    }

                    Text("\(item.count) 次 · \(item.percentage)%")
                        .font(.system(size: 12, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(palette.mutedText)
                }
            }

            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(palette.subtleBg)
                    Capsule()
                        .fill(barColor)
                        .frame(width: max(6, geo.size.width * CGFloat(item.percentage) / 100.0))
                }
            }
            .frame(height: 6)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(palette.cardBg)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(palette.cardBorder, lineWidth: 1)
        )
    }
}
