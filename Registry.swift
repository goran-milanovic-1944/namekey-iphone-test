import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
// Read-only CID registry reading (data from registry-notes, 2026-12-10). No transaction, no key.
enum Registry {
    static let address = "0xb685777D41E506BF8C4a456f8AB4bA448505A3c9"
    static let rpcs: [String: [String]] = [
        "polygon": ["https://polygon-bor-rpc.publicnode.com", "https://polygon.drpc.org",
                    "https://polygon-rpc.com", "https://polygon.llamarpc.com"],
        "base": ["https://base-rpc.publicnode.com", "https://base.drpc.org",
                 "https://mainnet.base.org", "https://base.llamarpc.com"]]
    // name must already be lowercase ASCII/punycode (IDN conversion: TODO own punycode)
    static func calldata(_ asciiName: String) -> String { "0xaa5de4bd" + hex(keccak256(Data(asciiName.utf8))) }
    static func base32(_ bytes: [UInt8]) -> String {
        let a = Array("abcdefghijklmnopqrstuvwxyz234567"); var bits = 0, v = 0; var o = ""
        for b in bytes { v = (v << 8) | Int(b); bits += 8; while bits >= 5 { o.append(a[(v >> (bits - 5)) & 31]); bits -= 5 }; v &= (1 << bits) - 1 }
        if bits > 0 { o.append(a[(v << (5 - bits)) & 31]) }
        return o
    }
    // CIDv1 dag-pb sha2-256 from the 32-byte digest hex (with or without 0x)
    static func cid(digestHex: String) -> String? {
        let h = digestHex.hasPrefix("0x") ? String(digestHex.dropFirst(2)) : digestHex
        guard h.count == 64 else { return nil }
        var d = [UInt8](); var i = h.startIndex
        while i < h.endIndex { let j = h.index(i, offsetBy: 2); guard let b = UInt8(h[i..<j], radix: 16) else { return nil }; d.append(b); i = j }
        return "b" + base32([0x01, 0x70, 0x12, 0x20] + d)
    }
    static func ethCall(_ url: String, _ data: String) async -> String? {
        guard let u = URL(string: url) else { return nil }
        var r = URLRequest(url: u); r.httpMethod = "POST"; r.setValue("application/json", forHTTPHeaderField: "content-type")
        let body: [String: Any] = ["jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [["to": address, "data": data], "latest"]]
        r.httpBody = try? JSONSerialization.data(withJSONObject: body)
        guard let (d, _) = try? await URLSession.shared.data(for: r), let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { return nil }
        return j["result"] as? String
    }
    /// Both RPC must agree and be non-zero; otherwise nil (the padlock stays orange).
    static func getCid(chain: String, asciiName: String) async -> (digest: String, cid: String)? {
        let data = calldata(asciiName)
        // every host that answers is asked; the answer is accepted only when at least two
        // independent hosts agree on the same non-zero digest. Unreachable hosts are not
        // votes: a single answer is never enough.
        var answers = [String]()
        for u in rpcs[chain] ?? [] {
            if let r = await ethCall(u, data), r.count == 66, r.dropFirst(2).contains(where: { $0 != "0" }) { answers.append(r) }
        }
        guard let a = answers.first, answers.filter({ $0 == a }).count >= 2, let c = cid(digestHex: a) else { return nil }
        return (a, c)
    }
    /// Root block from the gateway must hash (sha256) to the registry digest. Child blocks: TODO.
    static func rootBlockMatches(cid: String, digestHex: String) async -> Bool {
        guard let u = URL(string: "https://ipfs.namekey.link/ipfs/\(cid)?format=raw") else { return false }
        var r = URLRequest(url: u); r.setValue("application/vnd.ipld.raw", forHTTPHeaderField: "accept")
        guard let (d, resp) = try? await URLSession.shared.data(for: r), (resp as? HTTPURLResponse)?.statusCode == 200 else { return false }
        return ContentVerifier.sha256Hex(d) == digestHex.replacingOccurrences(of: "0x", with: "").lowercased()
    }
}
