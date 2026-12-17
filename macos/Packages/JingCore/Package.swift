// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "JingCore",
    defaultLocalization: "zh-Hans",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "JingCore",
            targets: ["JingCore"]
        )
    ],
    targets: [
        .target(
            name: "JingCore",
            path: "Sources/JingCore",
            linkerSettings: [
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("Security"),
                .linkedFramework("Network")
            ]
        ),
        .testTarget(
            name: "JingCoreTests",
            dependencies: ["JingCore"],
            path: "Tests/JingCoreTests"
        )
    ]
)
