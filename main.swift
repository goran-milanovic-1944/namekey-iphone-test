import Foundation
var fails = 0
func check(_ n: String, _ ok: Bool) { print(ok ? "PASS" : "FAIL", n); if !ok { fails += 1 } }
check("keccak empty", hex(keccak256(Data())) == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
check("keccak abc", hex(keccak256(Data("abc".utf8))) == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
check("keccak eth", hex(keccak256(Data("eth".utf8))) == "4f5b812789fc606be1b3b16908db13fc7a9adf7ca72641f84d75b47069d3d7f0")
check("sha256 a", ContentVerifier.sha256Hex(Data("a".utf8)).hasPrefix("ca978112"))
check("block mismatch", !ContentVerifier.blockMatches(Data("b".utf8), expectedSha256Hex: "ca978112"))
let g = padlock(name: "owndot.usa", punycode: "owndot.usa", registryOK: true, contentOK: true)
check("normal green", g.color == .green && g.shownNames.count == 1)
check("registry fail orange", padlock(name: "owndot.usa", punycode: "owndot.usa", registryOK: false, contentOK: true).color == .orange)
check("content fail orange", padlock(name: "owndot.usa", punycode: "owndot.usa", registryOK: true, contentOK: false).color == .orange)
let i = padlock(name: "bücher.example", punycode: "xn--bcher-kva.example", registryOK: true, contentOK: true)
check("idn green shows 2 names", i.color == .green && i.shownNames.count == 2)
check("idn orange if content fails", padlock(name: "bücher.example", punycode: "xn--bcher-kva.example", registryOK: true, contentOK: false).color == .orange)
print(fails == 0 ? "ALL PASS" : "\(fails) FAILED"); exit(fails == 0 ? 0 : 1)
