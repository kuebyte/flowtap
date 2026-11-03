import SwiftUI
import AppKit

// MARK: - FlagKit 4:3 Image Cache & View

@MainActor
final class FlagImageLoader {
    static let shared = FlagImageLoader()
    private var cache: [String: NSImage] = [:]

    func image(for countryCode: String) -> NSImage? {
        let code = countryCode.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard !code.isEmpty else { return nil }
        if let cached = cache[code] {
            return cached
        }
        for url in candidateURLs(for: code) {
            if let img = NSImage(contentsOf: url) {
                cache[code] = img
                return img
            }
        }
        return nil
    }

    private func candidateURLs(for code: String) -> [URL] {
        var urls: [URL] = []
        if let resURL = Bundle.main.resourceURL {
            urls.append(resURL.appendingPathComponent("Flags/\(code).png"))
        }
        // Fallback for `swift run` development inside app/
        let cwd = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        urls.append(cwd.appendingPathComponent("Resources/Flags/\(code).png"))
        urls.append(cwd.appendingPathComponent("app/Resources/Flags/\(code).png"))
        let execDir = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
        urls.append(execDir.appendingPathComponent("../Resources/Flags/\(code).png"))
        return urls
    }
}

/// Classic 4:3 FlagKit rounded-rectangle flag with subtle gloss & hairline inner border.
struct Flag43View: View {
    let countryCode: String
    var height: CGFloat = 14

    private var width: CGFloat { (height * 1.38).rounded() }
    private var radius: CGFloat { max(2, (height * 0.18).rounded()) }

    var body: some View {
        ZStack {
            if let nsImg = FlagImageLoader.shared.image(for: countryCode) {
                Image(nsImage: nsImg)
                    .resizable()
                    .interpolation(.high)
                    .aspectRatio(contentMode: .fill)
                    .frame(width: width, height: height)
                    .clipped()
            } else {
                Rectangle()
                    .fill(Color.gray.opacity(0.22))
                    .overlay(
                        Text(countryCode.prefix(2).uppercased())
                            .font(.system(size: max(8, height * 0.55), weight: .semibold, design: .monospaced))
                            .foregroundStyle(.secondary)
                    )
            }

            // Soft top-to-bottom subtle finish
            LinearGradient(
                colors: [Color.white.opacity(0.14), Color.black.opacity(0.09)],
                startPoint: .top,
                endPoint: .bottom
            )
            .allowsHitTesting(false)
        }
        .frame(width: width, height: height)
        .clipShape(RoundedRectangle(cornerRadius: radius, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: radius, style: .continuous)
                .strokeBorder(Color.gray.opacity(0.36), lineWidth: 0.75)
        )
        .shadow(color: Color.black.opacity(0.14), radius: 1.5, x: 0, y: 1)
    }
}

// MARK: - Compact Apple-Style Toggle Switch

struct FlowTapToggle: View {
    @Binding var isOn: Bool
    let palette: FlowTapPalette

    var body: some View {
        Button {
            withAnimation(.easeInOut(duration: 0.16)) {
                isOn.toggle()
            }
        } label: {
            ZStack(alignment: isOn ? .trailing : .leading) {
                Capsule(style: .continuous)
                    .fill(isOn ? palette.green.opacity(0.92) : palette.subtleBg)
                    .overlay(
                        Capsule(style: .continuous)
                            .strokeBorder(isOn ? Color.clear : palette.triggerBorder, lineWidth: 1)
                    )
                    .frame(width: 30, height: 17)

                Circle()
                    .fill(isOn ? Color.white : palette.mutedText)
                    .frame(width: 13, height: 13)
                    .shadow(color: Color.black.opacity(0.18), radius: 1, x: 0, y: 0.5)
                    .padding(2)
            }
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Globally Unified Custom Scope Dropdown (Zero OS Gray NSMenu!)

struct ScopeDropdownOption: Identifiable, Equatable {
    let id: String
    let label: String
    let shortMeta: String
    let dotColor: Color
    let isAlert: Bool
}

struct UnifiedScopeDropdownButton: View {
    let options: [ScopeDropdownOption]
    let selectedID: String
    let palette: FlowTapPalette
    @Binding var isOpen: Bool
    var compact: Bool = false
    var coordinateSpaceName: String = "flowtapDropdownSpace"
    @Binding var triggerFrame: CGRect

    @State private var isHovered = false

    private var current: ScopeDropdownOption {
        options.first(where: { $0.id == selectedID }) ?? options.first ?? ScopeDropdownOption(
            id: "all", label: "全部监听目标", shortMeta: "", dotColor: palette.green, isAlert: false
        )
    }

    var body: some View {
        Button {
            withAnimation(.easeOut(duration: 0.14)) {
                isOpen.toggle()
            }
        } label: {
            HStack(spacing: 7) {
                Circle()
                    .fill(current.dotColor)
                    .frame(width: 6, height: 6)
                Text(current.label)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(palette.primaryText)
                    .lineLimit(1)
                Image(systemName: "chevron.down")
                    .font(.system(size: 9, weight: .semibold))
                    .foregroundStyle(palette.mutedText)
                    .rotationEffect(.degrees(isOpen ? 180 : 0))
            }
            .padding(.horizontal, compact ? 9 : 11)
            .padding(.vertical, compact ? 5 : 6)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(isHovered ? palette.triggerHoverBg : palette.triggerBg)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(palette.triggerBorder, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        .background(
            GeometryReader { geo in
                Color.clear
                    .onAppear {
                        triggerFrame = geo.frame(in: .named(coordinateSpaceName))
                    }
                    .onChange(of: geo.frame(in: .named(coordinateSpaceName))) { _, newFrame in
                        triggerFrame = newFrame
                    }
            }
        )
    }
}

/// Root-level overlay that guarantees the dropdown menu ALWAYS paints above every view in the window/popover.
struct UnifiedScopeDropdownOverlay: View {
    let options: [ScopeDropdownOption]
    let selectedID: String
    let palette: FlowTapPalette
    let triggerFrame: CGRect
    var menuWidth: CGFloat = 248
    @Binding var isOpen: Bool
    let onSelect: (String) -> Void

    var body: some View {
        if isOpen {
            ZStack(alignment: .topLeading) {
                Color.black.opacity(0.001)
                    .contentShape(Rectangle())
                    .onTapGesture {
                        withAnimation(.easeOut(duration: 0.12)) {
                            isOpen = false
                        }
                    }

                UnifiedScopeDropdownMenu(
                    options: options,
                    selectedID: selectedID,
                    palette: palette,
                    width: menuWidth
                ) { picked in
                    withAnimation(.easeOut(duration: 0.14)) {
                        onSelect(picked)
                        isOpen = false
                    }
                }
                .offset(x: triggerFrame.minX, y: triggerFrame.maxY + 6)
                .transition(.opacity.combined(with: .scale(scale: 0.97, anchor: .topLeading)))
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .zIndex(999)
        }
    }
}

struct UnifiedScopeDropdownMenu: View {
    let options: [ScopeDropdownOption]
    let selectedID: String
    let palette: FlowTapPalette
    var width: CGFloat = 248
    let onSelect: (String) -> Void

    @State private var hoveredID: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            ForEach(Array(options.enumerated()), id: \.element.id) { index, option in
                if index == 1 {
                    Rectangle()
                        .fill(palette.hairline)
                        .frame(height: 1)
                        .padding(.vertical, 3)
                        .padding(.horizontal, 4)
                }

                let isSelected = (option.id == selectedID)
                let isHovered = (hoveredID == option.id)

                Button {
                    onSelect(option.id)
                } label: {
                    HStack(spacing: 8) {
                        Circle()
                            .fill(option.dotColor)
                            .frame(width: 6, height: 6)

                        Text(option.label)
                            .font(.system(size: 12, weight: isSelected ? .medium : .regular))
                            .foregroundStyle(palette.primaryText)
                            .lineLimit(1)

                        Spacer(minLength: 8)

                        Text(option.shortMeta)
                            .font(.system(size: 11, weight: .regular, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(option.isAlert ? palette.red : palette.mutedText)

                        Image(systemName: "checkmark")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(palette.blue)
                            .opacity(isSelected ? 1 : 0)
                            .frame(width: 12)
                    }
                    .padding(.horizontal, 9)
                    .padding(.vertical, 7)
                    .background(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .fill(isSelected ? palette.selectedRowBg : (isHovered ? palette.hoverRowBg : Color.clear))
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .onHover { inside in
                    hoveredID = inside ? option.id : (hoveredID == option.id ? nil : hoveredID)
                }
            }
        }
        .padding(6)
        .frame(width: width)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(palette.menuBg)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(palette.menuBorder, lineWidth: 1)
        )
        .shadow(
            color: Color.black.opacity(palette.isDark ? 0.52 : 0.14),
            radius: 18,
            x: 0,
            y: 10
        )
    }
}

// MARK: - Unified Subtle Segment Pill Control

struct UnifiedSegmentControl<T: Hashable & Identifiable>: View {
    let items: [(item: T, title: String, tint: Color?)]
    @Binding var selection: T
    let palette: FlowTapPalette

    var body: some View {
        HStack(spacing: 2) {
            ForEach(items, id: \.item.id) { entry in
                let isSelected = (selection == entry.item)
                Button {
                    withAnimation(.easeOut(duration: 0.14)) {
                        selection = entry.item
                    }
                } label: {
                    Text(entry.title)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(
                            entry.tint ?? (isSelected ? palette.primaryText : palette.mutedText)
                        )
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .fill(isSelected ? palette.selectedRowBg : Color.clear)
                        )
                }
                .buttonStyle(.plain)
            }
        }
        .padding(2)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(palette.subtleBg)
        )
    }
}
