// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AxionKit",
    platforms: [.macOS(.v15), .iOS(.v18)],
    products: [
        .library(name: "AxionKit", targets: ["AxionKit"]),
    ],
    targets: [
        .target(
            name: "AxionKit",
            path: "Sources/AxionKit"
        ),
        .testTarget(
            name: "AxionKitTests",
            dependencies: ["AxionKit"],
            path: "Tests/AxionKitTests"
        ),
    ]
)
