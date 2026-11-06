import SwiftUI

struct ProxyPlaceholderView: View {
    let palette: FlowTapPalette

    var body: some View {
        VStack(spacing: 12) {
            Text("Phase 2 · 静态住宅 IP 代理")
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(palette.primaryText)

            Text("一期流量监听与出口审计验证稳定后在此接入：\n静态住宅 SOCKS5 / HTTP、前置中转、透明接管与断线 Fail-Closed 阻断。")
                .font(.system(size: 12.5))
                .foregroundStyle(palette.mutedText)
                .multilineTextAlignment(.center)
                .lineSpacing(4)
                .frame(maxWidth: 360)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(32)
    }
}
