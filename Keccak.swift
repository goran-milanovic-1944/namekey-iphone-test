import Foundation
// Keccak-256 (Ethereum, padding 0x01), port of the JS reference
private let RC: [UInt64] = [0x1,0x8082,0x800000000000808a,0x8000000080008000,0x808b,0x80000001,0x8000000080008081,0x8000000000008009,0x8a,0x88,0x80008009,0x8000000a,0x8000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,0x800a,0x800000008000000a,0x8000000080008081,0x8000000000008080,0x80000001,0x8000000080008008]
private let ROT: [[Int]] = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
private func rol(_ x: UInt64, _ n: Int) -> UInt64 { n == 0 ? x : (x << UInt64(n)) | (x >> UInt64(64 - n)) }
private func keccakF(_ s: inout [UInt64]) {
    for r in 0..<24 {
        var C = [UInt64](repeating: 0, count: 5)
        for x in 0..<5 { C[x] = s[x] ^ s[x+5] ^ s[x+10] ^ s[x+15] ^ s[x+20] }
        for x in 0..<5 { let d = C[(x+4)%5] ^ rol(C[(x+1)%5], 1); for y in 0..<5 { s[x+5*y] ^= d } }
        var B = [UInt64](repeating: 0, count: 25)
        for x in 0..<5 { for y in 0..<5 { B[y + 5*((2*x+3*y)%5)] = rol(s[x+5*y], ROT[x][y]) } }
        for x in 0..<5 { for y in 0..<5 { s[x+5*y] = B[x+5*y] ^ (~B[(x+1)%5+5*y] & B[(x+2)%5+5*y]) } }
        s[0] ^= RC[r]
    }
}
func keccak256(_ data: Data) -> Data {
    let rate = 136
    var p = [UInt8](data)
    let padLen = rate - (p.count % rate)
    let n = p.count
    p += [UInt8](repeating: 0, count: padLen)
    p[n] ^= 0x01; p[p.count-1] ^= 0x80
    var s = [UInt64](repeating: 0, count: 25)
    var o = 0
    while o < p.count {
        for i in 0..<17 { var v: UInt64 = 0; for b in 0..<8 { v |= UInt64(p[o+i*8+b]) << UInt64(8*b) }; s[i] ^= v }
        keccakF(&s); o += rate
    }
    var out = [UInt8]()
    for i in 0..<4 { for b in 0..<8 { out.append(UInt8((s[i] >> UInt64(8*b)) & 0xff)) } }
    return Data(out)
}
func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
