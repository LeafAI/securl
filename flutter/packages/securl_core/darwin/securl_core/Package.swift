// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "securl_core",
    platforms: [.iOS("15.0"), .macOS("13.0")],
    products: [.library(name: "securl-core", targets: ["securl_core"])],
    dependencies: [.package(name: "FlutterFramework", path: "../FlutterFramework")],
    targets: [
        // Made by flutter/golib/build.sh
        .binaryTarget(name: "SecurlCore", path: "SecurlCore.xcframework"),
        .target(
            name: "securl_core",
            dependencies: ["SecurlCore", .product(name: "FlutterFramework", package: "FlutterFramework")],
            linkerSettings: [.linkedLibrary("resolv"), .linkedFramework("CoreFoundation"), .linkedFramework("Security")]
        ),
    ]
)
