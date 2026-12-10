import Foundation
// RFC 3492 punycode encoder for IDN labels (lowercase, no nameprep beyond lowercasing).
enum Punycode {
    private static let base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700, initialBias = 72, initialN = 128
    private static func adapt(_ delta: Int, _ numPoints: Int, _ first: Bool) -> Int {
        var d = first ? delta / damp : delta / 2
        d += d / numPoints
        var k = 0
        while d > ((base - tMin) * tMax) / 2 { d /= base - tMin; k += base }
        return k + (base - tMin + 1) * d / (d + skew)
    }
    private static func digit(_ d: Int) -> Character { Character(UnicodeScalar(d < 26 ? d + 97 : d - 26 + 48)!) }
    static func encodeLabel(_ label: String) -> String {
        let input = Array(label.lowercased().unicodeScalars).map { Int($0.value) }
        if input.allSatisfy({ $0 < 128 }) { return label.lowercased() }
        var out = String(String.UnicodeScalarView(input.filter { $0 < 128 }.map { UnicodeScalar($0)! }))
        let b = out.unicodeScalars.count; var h = b
        if b > 0 { out.append("-") }
        var n = initialN, delta = 0, bias = initialBias
        while h < input.count {
            let m = input.filter { $0 >= n }.min()!
            delta += (m - n) * (h + 1); n = m
            for c in input {
                if c < n { delta += 1 }
                if c == n {
                    var q = delta, k = base
                    while true {
                        let t = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias)
                        if q < t { break }
                        out.append(digit(t + (q - t) % (base - t))); q = (q - t) / (base - t); k += base
                    }
                    out.append(digit(q)); bias = adapt(delta, h + 1, h == b); delta = 0; h += 1
                }
            }
            delta += 1; n += 1
        }
        return "xn--" + out
    }
    static func toASCII(_ name: String) -> String { name.split(separator: ".", omittingEmptySubsequences: false).map { encodeLabel(String($0)) }.joined(separator: ".") }
}
