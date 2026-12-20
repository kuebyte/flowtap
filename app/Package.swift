// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "FlowTap",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "FlowTap", targets: ["FlowTapApp"])
    ],
    targets: [
        .executableTarget(
            name: "FlowTapApp",
            path: "Sources/FlowTapApp",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("Network"),
                .linkedFramework("UserNotifications")
            ]
        )
    ]
)
