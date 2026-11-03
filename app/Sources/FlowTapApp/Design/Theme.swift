import SwiftUI
import AppKit

enum UIStyle: String, CaseIterable, Identifiable, Sendable {
    case appleNative = "appleNative"
    case geekMonochrome = "geekMonochrome"

    var id: String { rawValue }
    var title: String {
        switch self {
        case .appleNative: return "苹果原生"
        case .geekMonochrome: return "极客黑灰"
        }
    }
}

enum AppearancePreference: String, CaseIterable, Identifiable, Sendable {
    case system = "system"
    case dark = "dark"
    case light = "light"

    var id: String { rawValue }
    var title: String {
        switch self {
        case .system: return "跟随系统"
        case .dark: return "深色"
        case .light: return "浅色"
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .dark: return .dark
        case .light: return .light
        }
    }

    var nsAppearance: NSAppearance? {
        switch self {
        case .system: return nil
        case .dark: return NSAppearance(named: .darkAqua)
        case .light: return NSAppearance(named: .aqua)
        }
    }
}

enum MenuBarFormat: String, CaseIterable, Identifiable, Sendable {
    case dotCode = "dotCode"
    case codeCount = "codeCount"
    case prefixCode = "prefixCode"

    var id: String { rawValue }
    var previewTitle: String {
        switch self {
        case .dotCode: return "● US"
        case .codeCount: return "US · 0"
        case .prefixCode: return "FT · US"
        }
    }
}

struct FlowTapPalette: Sendable {
    let isDark: Bool
    let style: UIStyle

    let windowBg: Color
    let sidebarBg: Color
    let cardBg: Color
    let cardBorder: Color
    let heroBg: Color
    let heroGlow: Color
    let heroBorder: Color
    let menuBg: Color
    let menuBorder: Color
    let triggerBg: Color
    let triggerHoverBg: Color
    let triggerBorder: Color
    let hairline: Color
    let subtleBg: Color
    let hoverRowBg: Color
    let selectedRowBg: Color
    let primaryText: Color
    let secondaryText: Color
    let mutedText: Color

    // Apple HIG Semantic Colors
    let green = Color(red: 0.188, green: 0.820, blue: 0.345)   // #30D158
    let blue = Color(red: 0.039, green: 0.518, blue: 1.000)    // #0A84FF
    let amber = Color(red: 1.000, green: 0.624, blue: 0.039)   // #FF9F0A
    let red = Color(red: 1.000, green: 0.271, blue: 0.227)     // #FF453A

    static func resolve(style: UIStyle, scheme: ColorScheme) -> FlowTapPalette {
        let dark = (scheme == .dark)
        switch (style, dark) {
        case (.appleNative, true):
            return FlowTapPalette(
                isDark: true,
                style: style,
                windowBg: Color(hex: 0x1E1E20),
                sidebarBg: Color(hex: 0x18181A),
                cardBg: Color.white.opacity(0.035),
                cardBorder: Color.white.opacity(0.08),
                heroBg: Color.white.opacity(0.035),
                heroGlow: Color(hex: 0x0A84FF).opacity(0.11),
                heroBorder: Color.white.opacity(0.09),
                menuBg: Color(hex: 0x252528),
                menuBorder: Color.white.opacity(0.12),
                triggerBg: Color.white.opacity(0.06),
                triggerHoverBg: Color.white.opacity(0.095),
                triggerBorder: Color.white.opacity(0.11),
                hairline: Color.white.opacity(0.08),
                subtleBg: Color.white.opacity(0.05),
                hoverRowBg: Color.white.opacity(0.045),
                selectedRowBg: Color.white.opacity(0.085),
                primaryText: Color(hex: 0xF5F5F7),
                secondaryText: Color(hex: 0xC7C7CC),
                mutedText: Color(hex: 0x8E8E93)
            )
        case (.appleNative, false):
            return FlowTapPalette(
                isDark: false,
                style: style,
                windowBg: Color(hex: 0xFFFFFF),
                sidebarBg: Color(hex: 0xF5F5F7),
                cardBg: Color(hex: 0xF8F8FA),
                cardBorder: Color.black.opacity(0.075),
                heroBg: Color(hex: 0xF8F9FB),
                heroGlow: Color(hex: 0x0A84FF).opacity(0.07),
                heroBorder: Color.black.opacity(0.08),
                menuBg: Color(hex: 0xFFFFFF),
                menuBorder: Color.black.opacity(0.11),
                triggerBg: Color(hex: 0xFFFFFF),
                triggerHoverBg: Color(hex: 0xF5F5F7),
                triggerBorder: Color.black.opacity(0.12),
                hairline: Color.black.opacity(0.08),
                subtleBg: Color.black.opacity(0.042),
                hoverRowBg: Color.black.opacity(0.032),
                selectedRowBg: Color.black.opacity(0.06),
                primaryText: Color(hex: 0x1D1D1F),
                secondaryText: Color(hex: 0x3A3A3C),
                mutedText: Color(hex: 0x6E6E73)
            )
        case (.geekMonochrome, true):
            return FlowTapPalette(
                isDark: true,
                style: style,
                windowBg: Color(hex: 0x111113),
                sidebarBg: Color(hex: 0x0D0D0F),
                cardBg: Color.white.opacity(0.03),
                cardBorder: Color(hex: 0x26262A),
                heroBg: Color(hex: 0x151518),
                heroGlow: Color(hex: 0x0A84FF).opacity(0.08),
                heroBorder: Color(hex: 0x2A2A30),
                menuBg: Color(hex: 0x18181B),
                menuBorder: Color(hex: 0x2E2E34),
                triggerBg: Color(hex: 0x1A1A1E),
                triggerHoverBg: Color(hex: 0x222227),
                triggerBorder: Color(hex: 0x2E2E34),
                hairline: Color(hex: 0x232328),
                subtleBg: Color.white.opacity(0.045),
                hoverRowBg: Color.white.opacity(0.04),
                selectedRowBg: Color.white.opacity(0.08),
                primaryText: Color(hex: 0xEDEDEF),
                secondaryText: Color(hex: 0xBDBDC4),
                mutedText: Color(hex: 0x8A8A93)
            )
        case (.geekMonochrome, false):
            return FlowTapPalette(
                isDark: false,
                style: style,
                windowBg: Color(hex: 0xFAFAFB),
                sidebarBg: Color(hex: 0xF2F2F5),
                cardBg: Color(hex: 0xFFFFFF),
                cardBorder: Color(hex: 0xE2E2E7),
                heroBg: Color(hex: 0xFFFFFF),
                heroGlow: Color(hex: 0x0A84FF).opacity(0.06),
                heroBorder: Color(hex: 0xDCDCE2),
                menuBg: Color(hex: 0xFFFFFF),
                menuBorder: Color(hex: 0xD4D4D8),
                triggerBg: Color(hex: 0xFFFFFF),
                triggerHoverBg: Color(hex: 0xF4F4F6),
                triggerBorder: Color(hex: 0xD4D4D8),
                hairline: Color(hex: 0xE5E5EA),
                subtleBg: Color.black.opacity(0.04),
                hoverRowBg: Color.black.opacity(0.03),
                selectedRowBg: Color.black.opacity(0.06),
                primaryText: Color(hex: 0x111113),
                secondaryText: Color(hex: 0x3A3A40),
                mutedText: Color(hex: 0x6E6E76)
            )
        }
    }
}

extension Color {
    init(hex: UInt32, opacity: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: opacity)
    }
}
