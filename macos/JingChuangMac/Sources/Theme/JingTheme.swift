import SwiftUI
import AppKit

/// 净窗 macOS 品牌视觉色板（延续 Windows / iOS 端深青墨极简质感，原生适配 macOS 深浅色外观）。
enum JingTheme {
    static let ink = Color(red: 0x16 / 255.0, green: 0x2D / 255.0, blue: 0x3A / 255.0)         // #162D3A
    static let accent = Color(red: 0x00 / 255.0, green: 0x6B / 255.0, blue: 0x60 / 255.0)      // #006B60
    static let accentDark = Color(red: 0x00 / 255.0, green: 0x56 / 255.0, blue: 0x4E / 255.0)  // #00564E
    static let mint = Color(red: 0x8C / 255.0, green: 0xE6 / 255.0, blue: 0xC9 / 255.0)        // #8CE6C9
    static let mintSoft = Color(red: 0xDC / 255.0, green: 0xF3 / 255.0, blue: 0xEA / 255.0)    // #DCF3EA
    static let muted = Color(red: 0x53 / 255.0, green: 0x6A / 255.0, blue: 0x77 / 255.0)       // #536A77
    static let warning = Color(red: 0xA1 / 255.0, green: 0x46 / 255.0, blue: 0x18 / 255.0)     // #A14618
    static let warningSoft = Color(red: 0xFB / 255.0, green: 0xF0 / 255.0, blue: 0xEA / 255.0) // #FBF0EA
    static let danger = Color(red: 0x9F / 255.0, green: 0x38 / 255.0, blue: 0x1D / 255.0)      // #9F381D
    static let dangerSoft = Color(red: 0xFD / 255.0, green: 0xF1 / 255.0, blue: 0xEE / 255.0)  // #FDF1EE

    static let headerGradient = LinearGradient(
        colors: [ink, Color(red: 0x0B / 255.0, green: 0x4C / 255.0, blue: 0x4F / 255.0)],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )

    static let windowBackground = Color(nsColor: .windowBackgroundColor)
    static let cardBackground = Color(nsColor: .controlBackgroundColor)
    static let separator = Color(nsColor: .separatorColor)

    static func formatBytes(_ bytes: Int64) -> String {
        let formatter = ByteCountFormatter()
        formatter.allowedUnits = [.useKB, .useMB, .useGB]
        formatter.countStyle = .binary
        return formatter.string(fromByteCount: max(0, bytes))
    }

    static func formatTime(_ date: Date) -> String {
        let fmt = DateFormatter()
        fmt.dateFormat = "HH:mm:ss"
        return fmt.string(from: date)
    }
}

/// 统一 macOS 卡片容器修饰符。
struct JingCardModifier: ViewModifier {
    var highlightBorder: Color?

    func body(content: Content) -> some View {
        content
            .padding(16)
            .background(JingTheme.cardBackground)
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(
                        highlightBorder ?? JingTheme.separator.opacity(0.45),
                        lineWidth: highlightBorder == nil ? 0.8 : 1.5
                    )
            )
    }
}

extension View {
    func jingCard(highlightBorder: Color? = nil) -> some View {
        modifier(JingCardModifier(highlightBorder: highlightBorder))
    }
}
