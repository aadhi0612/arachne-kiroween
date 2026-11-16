// swift-tools-version:5.9
import PackageDescription

// Unpinned (no version data was available), add with .package(url:, exact:): https://github.com/apple/swift-argument-parser.git
// Unpinned (no version data was available), add with .package(url:, exact:): https://github.com/no/such.git
let package = Package(
    name: "demo-app",
    dependencies: [
        .package(url: "https://github.com/vapor/vapor.git", exact: "1.0.0"),
    ],
    targets: [
        .target(name: "DemoApp"),
    ]
)
