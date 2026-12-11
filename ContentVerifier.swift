import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// What one verified DAG turned out to be. Filled only when every block matched.
struct DagSummary: Equatable {
    var blocks = 0
    var links = 0
    var payloadBytes = 0
    var maxDepth = 0
    var rootType: UInt64 = 0
    var declaredSize: UInt64 = 0
    var complete = true   // false when the walk stopped at maxBlocks
}

/// Same rule as the Android app: every block fetched from the HTTPS gateway must hash
/// (SHA-256) to the CID it is addressed by. The root digest comes from the registry; the
/// children are reached by following the dag-pb links. Nothing is trusted because the
/// gateway said so, and the first mismatch returns nil so the padlock stays orange.
enum ContentVerifier {
    // MARK: - hashing

    static func sha256(_ d: Data) -> [UInt8] { Sha256.hash([UInt8](d)) }
    static func sha256Hex(_ d: Data) -> String { hexString(sha256(d)) }
    static func hexString(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
    static func clean(_ h: String) -> String {
        let s = h.lowercased()
        return s.hasPrefix("0x") ? String(s.dropFirst(2)) : s
    }
    static func hexBytes(_ h: String) -> [UInt8]? {
        let s = clean(h)
        guard s.count % 2 == 0 else { return nil }
        var out = [UInt8](); out.reserveCapacity(s.count / 2)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            guard let b = UInt8(s[i..<j], radix: 16) else { return nil }
            out.append(b); i = j
        }
        return out
    }
    static func blockMatches(_ block: Data, expectedSha256Hex: String) -> Bool {
        sha256Hex(block) == clean(expectedSha256Hex)
    }

    // MARK: - protobuf (only what dag-pb and UnixFS use)

    static func readVarint(_ b: [UInt8], _ start: Int) -> (UInt64, Int)? {
        var v: UInt64 = 0, shift: UInt64 = 0, i = start
        while i < b.count {
            let c = b[i]; i += 1
            v |= UInt64(c & 0x7f) << shift
            if c & 0x80 == 0 { return (v, i) }
            shift += 7
            if shift > 63 { return nil }
        }
        return nil
    }

    struct PBField { let num: Int; let wire: Int; let bytes: [UInt8]; let value: UInt64 }

    static func fields(_ b: [UInt8]) -> [PBField]? {
        var i = 0
        var out: [PBField] = []
        while i < b.count {
            guard let (key, i1) = readVarint(b, i) else { return nil }
            i = i1
            let num = Int(key >> 3), wire = Int(key & 7)
            if wire == 0 {
                guard let (v, i2) = readVarint(b, i) else { return nil }
                i = i2
                out.append(PBField(num: num, wire: 0, bytes: [], value: v))
            } else if wire == 2 {
                guard let (n, i2) = readVarint(b, i) else { return nil }
                i = i2
                guard n <= UInt64(b.count - i) else { return nil }
                let s = Array(b[i..<(i + Int(n))])
                i += Int(n)
                out.append(PBField(num: num, wire: 2, bytes: s, value: UInt64(s.count)))
            } else {
                return nil // fixed32/fixed64/groups never appear in dag-pb or UnixFS
            }
        }
        return out
    }

    // MARK: - CID (binary, CIDv1 only: what the registry and the gateway give us)

    struct ParsedCID { let version: UInt64; let codec: UInt64; let multihashCode: UInt64; let digest: [UInt8] }

    static func parseCID(_ b: [UInt8], from start: Int = 0) -> ParsedCID? {
        var i = start
        guard let (ver, i1) = readVarint(b, i) else { return nil }; i = i1
        guard ver == 1 else { return nil }
        guard let (codec, i2) = readVarint(b, i) else { return nil }; i = i2
        guard let (mh, i3) = readVarint(b, i) else { return nil }; i = i3
        guard let (len, i4) = readVarint(b, i) else { return nil }; i = i4
        guard mh == 0x12, len == 32, b.count - i >= 32 else { return nil }
        let d = Array(b[i..<(i + 32)])
        return ParsedCID(version: ver, codec: codec, multihashCode: mh, digest: d)
    }

    // MARK: - dag-pb / UnixFS

    struct PBLink { let cid: ParsedCID; let name: String; let tsize: UInt64 }
    struct PBNode { let data: [UInt8]; let links: [PBLink] }

    static func parseNode(_ b: [UInt8]) -> PBNode? {
        guard let fs = fields(b) else { return nil }
        var data: [UInt8] = []
        var links: [PBLink] = []
        for f in fs {
            if f.num == 1 && f.wire == 2 {
                data = f.bytes
            } else if f.num == 2 && f.wire == 2 {
                guard let lf = fields(f.bytes) else { return nil }
                var hash: [UInt8]? = nil
                var name = ""
                var tsize: UInt64 = 0
                for g in lf {
                    if g.num == 1 && g.wire == 2 { hash = g.bytes }
                    else if g.num == 2 && g.wire == 2 { name = String(decoding: g.bytes, as: UTF8.self) }
                    else if g.num == 3 && g.wire == 0 { tsize = g.value }
                }
                guard let h = hash, let c = parseCID(h) else { return nil }
                links.append(PBLink(cid: c, name: name, tsize: tsize))
            }
        }
        return PBNode(data: data, links: links)
    }

    struct UnixFS { let type: UInt64; let data: [UInt8]; let fileSize: UInt64?; let blockSizes: [UInt64] }

    static func parseUnixFS(_ b: [UInt8]) -> UnixFS? {
        guard let fs = fields(b) else { return nil }
        var type: UInt64 = 0
        var data: [UInt8] = []
        var fileSize: UInt64? = nil
        var blockSizes: [UInt64] = []
        for f in fs {
            switch (f.num, f.wire) {
            case (1, 0): type = f.value
            case (2, 2): data = f.bytes
            case (3, 0): fileSize = f.value
            case (4, 0): blockSizes.append(f.value)
            default: break
            }
        }
        return UnixFS(type: type, data: data, fileSize: fileSize, blockSizes: blockSizes)
    }

    // MARK: - gateway (raw blocks, read-only, HTTPS only)

    static func fetchRawBlock(_ cid: String, timeout: TimeInterval = 30) async -> Data? {
        guard let u = URL(string: "https://ipfs.namekey.link/ipfs/\(cid)?format=raw") else { return nil }
        var r = URLRequest(url: u)
        r.setValue("application/vnd.ipld.raw", forHTTPHeaderField: "accept")
        r.timeoutInterval = timeout
        guard let (d, resp) = try? await URLSession.shared.data(for: r),
              let code = (resp as? HTTPURLResponse)?.statusCode, code == 200 else { return nil }
        return d
    }

    /// CID string for a child block: dag-pb (0x70) keeps the CIDv1 dag-pb prefix; raw (0x55)
    /// leaves are addressed by a CIDv1 raw prefix. UnixFS leaves are raw in modern IPFS, so both
    /// codecs must be understood or a healthy DAG looks broken.
    static func cidString(digest: [UInt8], codec: UInt64) -> String? {
        guard digest.count == 32 else { return nil }
        if codec == 0x70 { return Registry.cid(digestHex: hexString(digest)) }
        guard codec == 0x55 else { return nil }
        let bytes: [UInt8] = [0x01, 0x55, 0x12, 0x20] + digest
        let alphabet = Array("abcdefghijklmnopqrstuvwxyz234567")
        var bits = 0
        var v = 0
        var out = ""
        for b in bytes {
            v = (v << 8) | Int(b)
            bits += 8
            while bits >= 5 {
                out.append(alphabet[(v >> (bits - 5)) & 31])
                bits -= 5
            }
            v &= (1 << bits) - 1
        }
        if bits > 0 { out.append(alphabet[(v << (5 - bits)) & 31]) }
        return "b" + out
    }

    /// One block: fetch it, check its SHA-256 against the digest, parse it as dag-pb.
    static func verifiedNode(digestHex: String, codec: UInt64) async -> PBNode? {
        guard let d = hexBytes(digestHex), let c = cidString(digest: d, codec: codec) else { return nil }
        guard let data = await fetchRawBlock(c) else { return nil }
        guard sha256Hex(data) == d.map({ String(format: "%02x", $0) }).joined() else { return nil }
        return parseNode([UInt8](data))
    }

    /// Verify only the blocks that matter for one file: every directory block along the path,
    /// the file block itself, then every chunk of that file. A site can be 91 MB of assets, so
    /// the whole tree is not walked on every page load; the page that is displayed is.
    static func verifyFile(rootDigestHex: String, path: [String], maxBlocks: Int = 96) async -> DagSummary? {
        guard let rootDigest = hexBytes(rootDigestHex), rootDigest.count == 32, !path.isEmpty else { return nil }
        var s = DagSummary()
        var digestHex = hexString(rootDigest)
        var codec: UInt64 = 0x70
        for (i, label) in path.enumerated() {
            guard let node = await verifiedNode(digestHex: digestHex, codec: codec) else { return nil }
            s.blocks += 1
            s.maxDepth = i
            if i == 0, let u = parseUnixFS(node.data) { s.rootType = u.type }
            guard let link = node.links.first(where: { $0.name == label }) else { return nil }
            digestHex = hexString(link.cid.digest)
            codec = link.cid.codec
        }
        guard let data = await fetchRawBlock(cidString(digest: hexBytes(digestHex) ?? [], codec: codec) ?? "") else { return nil }
        guard sha256Hex(data) == digestHex else { return nil }
        s.blocks += 1
        if codec == 0x55 {
            s.payloadBytes = data.count
            s.declaredSize = UInt64(data.count)
            return s
        }
        guard let node = parseNode([UInt8](data)), let u = parseUnixFS(node.data) else { return nil }
        s.payloadBytes += u.data.count
        s.declaredSize = u.fileSize ?? 0
        if u.type == 2 && !u.blockSizes.isEmpty {
            let total = u.blockSizes.reduce(0, +)
            if total != (u.fileSize ?? 0) || u.blockSizes.count != node.links.count { return nil }
        }
        for l in node.links {
            if s.blocks >= maxBlocks { return nil }
            guard let c = cidString(digest: l.cid.digest, codec: l.cid.codec) else { return nil }
            guard let chunk = await fetchRawBlock(c) else { return nil }
            guard sha256Hex(chunk) == hexString(l.cid.digest) else { return nil }
            s.blocks += 1
            s.links += 1
            s.payloadBytes += chunk.count
        }
        return s
    }

    /// Walk the whole DAG from the root digest: fetch each block, check its SHA-256 against the
    /// CID that names it, then queue its children. dag-pb nodes are parsed for links; raw leaves
    /// are counted as payload. nil on the first problem.
    static func verifyDag(rootDigestHex: String, maxBlocks: Int = 128) async -> DagSummary? {
        guard let rootDigest = hexBytes(rootDigestHex), rootDigest.count == 32 else { return nil }
        guard let rootCid = Registry.cid(digestHex: hexString(rootDigest)) else { return nil }
        var s = DagSummary()
        var queue: [(cid: String, digest: String, depth: Int, codec: UInt64)] = [(rootCid, hexString(rootDigest), 0, 0x70)]
        var seen = Set<String>()
        while !queue.isEmpty {
            let item = queue.removeFirst()
            if seen.contains(item.cid) { continue }
            if seen.count >= maxBlocks { s.complete = false; break }
            seen.insert(item.cid)
            guard let data = await fetchRawBlock(item.cid) else { return nil }
            guard sha256Hex(data) == item.digest else { return nil }
            s.blocks += 1
            if item.depth > s.maxDepth { s.maxDepth = item.depth }
            if item.codec == 0x55 {
                s.payloadBytes += data.count
                continue
            }
            guard item.codec == 0x70, let node = parseNode([UInt8](data)) else { return nil }
            if let u = parseUnixFS(node.data) {
                s.payloadBytes += u.data.count
                if item.depth == 0 {
                    s.rootType = u.type
                    s.declaredSize = u.fileSize ?? 0
                    // a chunked file declares one block size per child link, and they must add up
                    if u.type == 2 && !u.blockSizes.isEmpty {
                        let total = u.blockSizes.reduce(0, +)
                        if total != (u.fileSize ?? 0) || u.blockSizes.count != node.links.count { return nil }
                    }
                }
            }
            for l in node.links {
                guard l.cid.digest.count == 32 else { return nil }
                guard let childCid = cidString(digest: l.cid.digest, codec: l.cid.codec) else { return nil }
                s.links += 1
                queue.append((childCid, hexString(l.cid.digest), item.depth + 1, l.cid.codec))
            }
        }
        return s.blocks > 0 ? s : nil
    }
}
