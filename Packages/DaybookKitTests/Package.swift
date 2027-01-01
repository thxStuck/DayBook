// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "DaybookKitTests",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(path: "../DaybookKit"),
    ],
    targets: [
        .testTarget(name: "EvtxCoreTests", dependencies: [.product(name: "EvtxCore", package: "DaybookKit")]),
        .testTarget(name: "DaybookStoreTests", dependencies: [.product(name: "DaybookStore", package: "DaybookKit"),
                                                              .product(name: "EvtxCore", package: "DaybookKit")]),
        .testTarget(name: "DaybookSigmaTests", dependencies: [.product(name: "DaybookSigma", package: "DaybookKit"),
                                                              .product(name: "DaybookStore", package: "DaybookKit")]),
    ]
)
