import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Issuer check, the same rule as the Android app (Resolver.java 14-124, Reg.java 52-63):
/// a CID is only accepted when the transaction that wrote it was sent by the current FNS
/// owner of the name, went to the CID registry, carries exactly this digest, and two
/// distinct RPCs agree on both the transaction and the owner.
///
/// Two different keys, never interchangeable:
///   CID registry key  = keccak256(utf8(lowercase punycode name))
///   FNS token id      = 1 label : keccak256(utf8(label))
///                       2 labels: keccak256(utf8(tld) || keccak256(utf8(sld)))
/// More than two labels, or any character outside [a-z0-9-], is refused as unsupported_name.
enum IssuerCheck {
    static let fnsRegistry = "0x465ea4967479a96d4490d575b5a6cc2b4a4bee65"
    static let cidRegistry = "0xb685777d41e506bf8c4a456f8ab4ba448505a3c9" // lowercased for comparison
    static let topicSetCid = "0xd8cca90ffea3b2feb6b2cdbb882781d38da0b592743e3911eeb6d2b47b15c9bc"
    static let selOwnerOf = "0x6352211e"
    static let selSetCid = "7e79626a"
    static let selSetCidBatch = "0f00b0f9"
    static let startBlock: [String: Int] = ["polygon": 98_704_000, "base": 67_861_000]
    static let chunk: [String: Int] = ["polygon": 9_999, "base": 49_999]

    enum Verdict: String {
        case verified = "reg_issuer_verified"
        case noOwner = "reg_no_fns_owner"
        case noLog = "reg_no_setcid_log"
        case mismatch = "reg_issuer_unverified"
        case unsupported = "unsupported_name"
    }

    struct Result {
        var verdict: Verdict
        var owner: String? = nil
        var sender: String? = nil
        var txHash: String? = nil
        var block: Int? = nil
    }

    // MARK: - names and keys

    static func labels(_ asciiName: String) -> [String]? {
        let parts = asciiName.lowercased().split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard (1...2).contains(parts.count) else { return nil }
        for p in parts {
            guard (1...63).contains(p.count) else { return nil }
            guard !p.hasPrefix("-"), !p.hasSuffix("-") else { return nil }
            for c in p.unicodeScalars {
                let ok = (c.value >= 97 && c.value <= 122) || (c.value >= 48 && c.value <= 57) || c.value == 45
                if !ok { return nil }
            }
        }
        return parts
    }

    /// FNS token id, hex without 0x. nil means unsupported_name.
    static func tokenId(_ asciiName: String) -> String? {
        guard let parts = labels(asciiName) else { return nil }
        if parts.count == 1 { return hex(keccak256(Data(parts[0].utf8))) }
        var buf = Data(parts[1].utf8)
        buf.append(keccak256(Data(parts[0].utf8)))
        return hex(keccak256(buf))
    }

    /// CID registry key, hex with 0x: keccak256 of the lowercase punycode name.
    static func nameKey(_ asciiName: String) -> String {
        "0x" + hex(keccak256(Data(asciiName.lowercased().utf8)))
    }

    // MARK: - RPC

    static func rpc(_ url: String, _ method: String, _ params: [Any]) async -> Any? {
        guard let u = URL(string: url) else { return nil }
        var r = URLRequest(url: u)
        r.httpMethod = "POST"
        r.setValue("application/json", forHTTPHeaderField: "content-type")
        r.timeoutInterval = 40
        let body: [String: Any] = ["jsonrpc": "2.0", "id": 1, "method": method, "params": params]
        r.httpBody = try? JSONSerialization.data(withJSONObject: body)
        guard let (d, _) = try? await URLSession.shared.data(for: r),
              let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { return nil }
        return j["result"]
    }

    static func blockNumber(_ url: String) async -> Int? {
        guard let s = await rpc(url, "eth_blockNumber", []) as? String else { return nil }
        return Int(s.dropFirst(2), radix: 16)
    }

    static func ownerOf(tokenIdHex: String, url: String) async -> String? {
        let call: [String: Any] = ["to": fnsRegistry, "data": selOwnerOf + tokenIdHex]
        guard let s = await rpc(url, "eth_call", [call, "latest"]) as? String else { return nil }
        let h = ContentVerifier.clean(s)
        guard h.count >= 40 else { return nil }
        let addr = "0x" + String(h.suffix(40))
        return addr == "0x" + String(repeating: "0", count: 40) ? nil : addr
    }

    struct Log { let block: Int; let tx: String; let digest: String }

    static func logsInRange(_ url: String, nameKey: String, from: Int, to: Int) async -> [Log]? {
        let filter: [String: Any] = ["address": Registry.address, "topics": [topicSetCid, nameKey],
                                     "fromBlock": "0x" + String(from, radix: 16),
                                     "toBlock": "0x" + String(to, radix: 16)]
        guard let arr = await rpc(url, "eth_getLogs", [filter]) as? [[String: Any]] else { return nil }
        var out: [Log] = []
        for l in arr {
            guard let bn = l["blockNumber"] as? String, let tx = l["transactionHash"] as? String,
                  let d = l["data"] as? String, let b = Int(bn.dropFirst(2), radix: 16) else { continue }
            out.append(Log(block: b, tx: tx, digest: ContentVerifier.clean(d)))
        }
        return out
    }

    /// Every setCid log for this name, oldest first. A range the RPC refuses is retried in
    /// ten smaller slices; anything still failing makes the whole read fail (never a guess).
    static func setCidLogs(chain: String, nameKey: String, url: String) async -> [Log]? {
        guard let head = await blockNumber(url), let start = startBlock[chain] else { return nil }
        let step = chunk[chain] ?? 9_999
        var out: [Log] = []
        var from = start
        while from <= head {
            let to = min(from + step, head)
            if let got = await logsInRange(url, nameKey: nameKey, from: from, to: to) {
                out.append(contentsOf: got)
            } else {
                let slice = max(1, (to - from) / 10)
                var f = from
                while f <= to {
                    let t = min(f + slice, to)
                    guard let got = await logsInRange(url, nameKey: nameKey, from: f, to: t) else { return nil }
                    out.append(contentsOf: got)
                    f = t + 1
                }
            }
            from = to + 1
        }
        return out.sorted { $0.block < $1.block }
    }

    struct Tx { let from: String; let to: String; let input: String }

    static func transaction(_ hash: String, url: String) async -> Tx? {
        guard let j = await rpc(url, "eth_getTransactionByHash", [hash]) as? [String: Any],
              let f = j["from"] as? String, let t = j["to"] as? String, let i = j["input"] as? String else { return nil }
        return Tx(from: f.lowercased(), to: t.lowercased(), input: i.lowercased())
    }

    // MARK: - ABI decoding of the write

    static func word(_ b: [UInt8], _ i: Int) -> [UInt8]? {
        let o = i * 32
        guard o >= 0, o + 32 <= b.count else { return nil }
        return Array(b[o..<(o + 32)])
    }

    static func uint(_ b: [UInt8], _ i: Int) -> Int? {
        guard let w = word(b, i) else { return nil }
        var v = 0
        for byte in w {
            if v > (1 << 40) { return nil }
            v = v << 8 | Int(byte)
        }
        return v
    }

    /// setCidBatch(string[] names, bytes32[] cids)
    static func decodeBatch(_ args: [UInt8]) -> (names: [String], cids: [String])? {
        guard let offA = uint(args, 0), let offB = uint(args, 1),
              offA % 32 == 0, offB % 32 == 0 else { return nil }
        guard let n = uint(args, offA / 32), let m = uint(args, offB / 32), n == m, n <= 512 else { return nil }
        var names: [String] = []
        for i in 0..<n {
            guard let rel = uint(args, offA / 32 + 1 + i) else { return nil }
            let so = offA + 32 + rel
            guard so % 32 == 0, let len = uint(args, so / 32) else { return nil }
            let start = so + 32
            guard start + len <= args.count else { return nil }
            names.append(String(decoding: args[start..<(start + len)], as: UTF8.self))
        }
        var cids: [String] = []
        for i in 0..<m {
            guard let w = word(args, offB / 32 + 1 + i) else { return nil }
            cids.append(ContentVerifier.hexString(w))
        }
        return (names, cids)
    }

    /// True when this transaction input is a setCid (single or batch) carrying exactly this
    /// name and exactly this digest.
    static func inputCarries(_ input: String, asciiName: String, digestHex: String) -> Bool {
        let h = ContentVerifier.clean(input)
        guard h.count > 8 else { return false }
        let sel = String(h.prefix(8))
        guard let args = ContentVerifier.hexBytes(String(h.dropFirst(8))) else { return false }
        let wantDigest = ContentVerifier.clean(digestHex)
        if sel == selSetCid {
            guard args.count == 64 else { return false }
            let key = ContentVerifier.hexString(Array(args[0..<32]))
            let dig = ContentVerifier.hexString(Array(args[32..<64]))
            return key == ContentVerifier.clean(nameKey(asciiName)) && dig == wantDigest
        }
        if sel == selSetCidBatch {
            guard let (names, cids) = decodeBatch(args), names.count == cids.count else { return false }
            for i in 0..<names.count where names[i].lowercased() == asciiName.lowercased() {
                if cids[i] == wantDigest { return true }
            }
            return false
        }
        return false
    }

    /// The chain that owns the name: the preferred one first, then the other. A revert means
    /// not found on that chain, which is normal: each name is minted on one of the two chains.
    static func ownerChain(_ asciiName: String, prefer: String = "polygon") async -> (chain: String, owner: String)? {
        guard let tid = tokenId(asciiName) else { return nil }
        let order = prefer == "base" ? ["base", "polygon"] : ["polygon", "base"]
        for chain in order {
            for a in Registry.rpcs[chain] ?? [] {
                if let o = await ownerOf(tokenIdHex: tid, url: a) { return (chain, o) }
            }
        }
        return nil
    }

    // MARK: - the check

    static func verifyIssuer(chain: String, asciiName: String, digestHex: String) async -> Result {
        guard let tid = tokenId(asciiName) else { return Result(verdict: .unsupported) }
        let urls = Registry.rpcs[chain] ?? []
        guard urls.count >= 2 else { return Result(verdict: .mismatch) }
        // two hosts that actually answer; an unreachable host is not a second opinion
        var live = [String]()
        for u in urls where live.count < 2 {
            if await blockNumber(u) != nil { live.append(u) }
        }
        guard live.count == 2 else { return Result(verdict: .noOwner) }
        let a = live[0], b = live[1]
        guard let logs = await setCidLogs(chain: chain, nameKey: nameKey(asciiName), url: a),
              let newest = logs.last else { return Result(verdict: .noLog) }
        guard let t1 = await transaction(newest.tx, url: a), let t2 = await transaction(newest.tx, url: b) else {
            return Result(verdict: .mismatch)
        }
        guard t1.from == t2.from, t1.to == t2.to, t1.input == t2.input else { return Result(verdict: .mismatch) }
        guard t1.to == cidRegistry else { return Result(verdict: .mismatch) }
        guard inputCarries(t1.input, asciiName: asciiName, digestHex: digestHex) else {
            return Result(verdict: .mismatch, sender: t1.from, txHash: newest.tx, block: newest.block)
        }
        guard let o1 = await ownerOf(tokenIdHex: tid, url: a) else {
            return Result(verdict: .noOwner, sender: t1.from, txHash: newest.tx, block: newest.block)
        }
        guard let o2 = await ownerOf(tokenIdHex: tid, url: b), o1.lowercased() == o2.lowercased() else {
            return Result(verdict: .mismatch, sender: t1.from, txHash: newest.tx, block: newest.block)
        }
        let ok = o1.lowercased() == t1.from
        return Result(verdict: ok ? .verified : .mismatch, owner: o1, sender: t1.from,
                      txHash: newest.tx, block: newest.block)
    }
}
