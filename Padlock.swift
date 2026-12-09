import Foundation
enum PadlockColor { case green, orange, neutralBlue }
struct PadlockResult { let color: PadlockColor; let shownNames: [String]; let reason: String? }
/// Same rule as Android test11n + IDN rule approved 2026-12-09 08:11: green only if registry AND content verified; never false green.
func padlock(name: String, punycode: String, registryOK: Bool, contentOK: Bool) -> PadlockResult {
    let isIDN = punycode.split(separator: ".").contains { $0.hasPrefix("xn--") }
    let names = isIDN ? [name, punycode] : [name]
    if registryOK && contentOK { return PadlockResult(color: .green, shownNames: names, reason: nil) }
    return PadlockResult(color: .orange, shownNames: names, reason: registryOK ? "content_unverified" : "reg_unverified")
}
