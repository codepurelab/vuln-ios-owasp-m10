// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "VulnBank",
    platforms: [.iOS(.v15)],
    dependencies: [
        // M2: Vulnerable/outdated dependencies
        .package(url: "https://github.com/Alamofire/Alamofire", from: "4.0.0"),    // outdated major
        .package(url: "https://github.com/realm/realm-swift", from: "3.0.0"),       // old Realm
        .package(url: "https://github.com/firebase/firebase-ios-sdk", from: "8.0.0"), // outdated
        // M2: Dependency from untrusted source
        .package(url: "https://github.com/random-user/sketchy-lib", from: "1.0.0"),
    ],
    targets: [
        .executableTarget(name: "VulnBank", dependencies: ["Alamofire"], path: "VulnBank/Sources"),
    ]
)
