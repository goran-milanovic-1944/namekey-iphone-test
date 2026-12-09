import Foundation
import CryptoKit
struct ContentVerifier {
    static func sha256Hex(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }
    static func blockMatches(_ block: Data, expectedSha256Hex: String) -> Bool { sha256Hex(block) == expectedSha256Hex.lowercased() }
}
