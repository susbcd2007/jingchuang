// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "JingCore",
    defaultLocalization: "zh-Hans",
    platforms: [
        .iOS(.v17),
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
            path: "Sources/JingCore"
        ),
        .testTarget(
            name: "JingCoreTests",
            dependencies: ["JingCore"],
            path: "Tests/JingCoreTests"
        )
    ]
)
