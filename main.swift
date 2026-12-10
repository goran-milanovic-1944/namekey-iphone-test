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
check("calldata owndot.usa", Registry.calldata("owndot.usa") == "0xaa5de4bd5846c64d72be07e6a141296227f44e2c9d9f7b01d16c8e161cf6349416fbe62c")
check("cid from digest", Registry.cid(digestHex: "0x389e32cca36e15e9eb02a9c10fd3bf9dbcd0f6faf92617c1630f6bbb96c40127") == "bafybeibytyzmzi3ocxu6wavjyeh5hp45xtipn6xzeyl4cyypno5znrabe4")
check("punycode bücher", Punycode.toASCII("bücher.example") == "xn--bcher-kva.example")
check("punycode münchen", Punycode.toASCII("München.de") == "xn--mnchen-3ya.de")
check("punycode 日本語", Punycode.toASCII("日本語.jp") == "xn--wgv71a119e.jp")
check("punycode ascii unchanged", Punycode.toASCII("OwnDot.usa") == "owndot.usa")

// --- offline parsers: hand-built dag-pb blocks, no network ---
var uf: [UInt8] = [0x08, 0x02, 0x12, 0x05] + Array("hello".utf8) + [0x18, 0x05]   // UnixFS File, "hello", 5 bytes
let plainNode: [UInt8] = [0x0a, UInt8(uf.count)] + uf
let pn = ContentVerifier.parseNode(plainNode)
check("dag-pb node parses", pn != nil && pn!.links.isEmpty)
let pu = pn.flatMap { ContentVerifier.parseUnixFS($0.data) }
check("unixfs file 5 bytes", pu?.type == 2 && pu?.fileSize == 5 && pu?.data.count == 5)
let digestBytes = [UInt8](repeating: 0xab, count: 32)
let cidBytes: [UInt8] = [0x01, 0x70, 0x12, 0x20] + digestBytes
let pc = ContentVerifier.parseCID(cidBytes)
check("cidv1 dag-pb sha256 parses", pc?.codec == 0x70 && pc?.digest.count == 32 && pc?.digest.first == 0xab)
var linkMsg: [UInt8] = [0x0a, 0x24] + cidBytes          // PBLink.Hash
linkMsg += [0x12, 0x02] + Array("c0".utf8)              // PBLink.Name
linkMsg += [0x18, 0x05]                                 // PBLink.Tsize
let linkedNode: [UInt8] = [0x0a, UInt8(uf.count)] + uf + [0x12, UInt8(linkMsg.count)] + linkMsg
let ln = ContentVerifier.parseNode(linkedNode)
check("dag-pb one link", ln?.links.count == 1 && ln?.links.first?.name == "c0" && ln?.links.first?.tsize == 5)
check("truncated block rejected", ContentVerifier.parseNode([0x0a, 0x20, 0x01, 0x02]) == nil)
check("hex bytes roundtrip", ContentVerifier.hexBytes("0x00ff10") == [0x00, 0xff, 0x10])
var chunked: [UInt8] = [0x08, 0x02, 0x18, 0x0a]          // UnixFS File, filesize 10
chunked += [0x20, 0x05, 0x20, 0x05]                      // two block sizes of 5
var twoLinks: [UInt8] = [0x0a, UInt8(chunked.count)] + chunked
twoLinks += [0x12, UInt8(linkMsg.count)] + linkMsg
twoLinks += [0x12, UInt8(linkMsg.count)] + linkMsg
let tn = ContentVerifier.parseNode(twoLinks)
let tu = tn.flatMap { ContentVerifier.parseUnixFS($0.data) }
check("chunked file 2 links 2 sizes", tn?.links.count == 2 && tu?.blockSizes.count == 2 && tu?.blockSizes.reduce(0, +) == 10)

// --- live read-only checks (network) ---
let sem = DispatchSemaphore(value: 0)
Task {
    if let r = await Registry.getCid(chain: "polygon", asciiName: "owndot.usa") {
        check("live registry owndot.usa polygon", r.cid == "bafybeibytyzmzi3ocxu6wavjyeh5hp45xtipn6xzeyl4cyypno5znrabe4")
        check("live root block owndot.usa", await Registry.rootBlockMatches(cid: r.cid, digestHex: r.digest))
        let dag = await ContentVerifier.verifyDag(rootDigestHex: r.digest)
        check("live dag verified block by block", dag != nil && dag!.blocks >= 1)
        if let d = dag { print("DAG owndot.usa blocks=\(d.blocks) links=\(d.links) payload=\(d.payloadBytes) depth=\(d.maxDepth) rootType=\(d.rootType) declared=\(d.declaredSize)") }
        var bad = r.digest
        let last = bad.removeLast()
        bad.append(last == "0" ? "1" : "0")
        check("live dag rejects wrong digest", await ContentVerifier.verifyDag(rootDigestHex: bad) == nil)
    } else { check("live registry owndot.usa polygon", false) }
    check("live unknown name is nil", await Registry.getCid(chain: "polygon", asciiName: "zz-not-registered-xyz.usa") == nil)
    if let v = await Registry.getCid(chain: "base", asciiName: "villa.italia") {
        let dag = await ContentVerifier.verifyDag(rootDigestHex: v.digest)
        check("live dag villa.italia base", dag != nil && dag!.blocks >= 1)
        if let d = dag { print("DAG villa.italia blocks=\(d.blocks) links=\(d.links) payload=\(d.payloadBytes) depth=\(d.maxDepth) rootType=\(d.rootType)") }
    } else { check("live dag villa.italia base", false) }
    sem.signal()
}
sem.wait()
print(fails == 0 ? "ALL PASS" : "\(fails) FAILED"); exit(fails == 0 ? 0 : 1)
