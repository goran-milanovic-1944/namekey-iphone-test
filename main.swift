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

// --- issuer check: FNS token id, name key, setCid decoding (offline) ---
// vectors read live on Polygon on 2026-12-10
check("fns tokenId owndot.usa", IssuerCheck.tokenId("owndot.usa") == "206eab41a6a92be552d059b4f9e7f117ab7697da7ccdb07d84369ce4e6af5fac")
check("fns tokenId berlin.germany", IssuerCheck.tokenId("berlin.germany") == "147ca0f25fdbd3a532fcbab1b4efb767075f67a97c1fc3a32afb5663ca600f63")
check("fns tokenId one label", IssuerCheck.tokenId("usa") != nil)
check("fns rejects three labels", IssuerCheck.tokenId("a.b.c.usa") == nil)
check("fns rejects non ascii", IssuerCheck.tokenId("münchen.de") == nil)
check("fns rejects leading dash", IssuerCheck.tokenId("-bad.usa") == nil)
check("fns rejects 64 char label", IssuerCheck.tokenId(String(repeating: "a", count: 64) + ".usa") == nil)
check("cid name key owndot.usa", IssuerCheck.nameKey("owndot.usa") == "0x5846c64d72be07e6a141296227f44e2c9d9f7b01d16c8e161cf6349416fbe62c")
let dig = "389e32cca36e15e9eb02a9c10fd3bf9dbcd0f6faf92617c1630f6bbb96c40127"
let singleInput = "0x7e79626a" + String(IssuerCheck.nameKey("owndot.usa").dropFirst(2)) + dig
check("single setCid carries name and digest", IssuerCheck.inputCarries(singleInput, asciiName: "owndot.usa", digestHex: dig))
check("single setCid rejects other digest", !IssuerCheck.inputCarries(singleInput, asciiName: "owndot.usa", digestHex: String(repeating: "0", count: 63) + "1"))
check("single setCid rejects other name", !IssuerCheck.inputCarries(singleInput, asciiName: "access.usa", digestHex: dig))
func w32(_ v: Int) -> [UInt8] {
    var a = [UInt8](repeating: 0, count: 32); var x = v; var i = 31
    while x > 0 { a[i] = UInt8(x & 0xff); x >>= 8; i -= 1 }
    return a
}
func wPad(_ b: [UInt8]) -> [UInt8] { var a = b; while a.count % 32 != 0 { a.append(0) }; return a }
let n0 = Array("a.usa".utf8), n1 = Array("owndot.usa".utf8)
let d0 = [UInt8](repeating: 0x11, count: 32), d1 = [UInt8](repeating: 0x22, count: 32)
var batchArgs: [UInt8] = w32(64) + w32(288)
batchArgs += w32(2) + w32(64) + w32(128)                  // names[] : len 2, string offsets
batchArgs += w32(n0.count) + wPad(n0)                     // "a.usa"
batchArgs += w32(n1.count) + wPad(n1)                     // "owndot.usa"
batchArgs += w32(2) + d0 + d1                             // cids[]
let batchInput = "0x0f00b0f9" + ContentVerifier.hexString(batchArgs)
check("batch setCid carries name and digest", IssuerCheck.inputCarries(batchInput, asciiName: "owndot.usa", digestHex: ContentVerifier.hexString(d1)))
check("batch setCid rejects swapped digest", !IssuerCheck.inputCarries(batchInput, asciiName: "owndot.usa", digestHex: ContentVerifier.hexString(d0)))
check("batch setCid rejects unknown name", !IssuerCheck.inputCarries(batchInput, asciiName: "zz.usa", digestHex: ContentVerifier.hexString(d1)))

// --- live read-only checks (network) ---
let sem = DispatchSemaphore(value: 0)
Task {
    if let r = await Registry.getCid(chain: "polygon", asciiName: "owndot.usa") {
        // The CID registry is live data: the owner can point the name at a new site at any time,
        // so the check is that the read is well formed and self-consistent, not a frozen CID.
        check("live registry owndot.usa polygon", r.digest.count == 66 && Registry.cid(digestHex: r.digest) == r.cid && r.cid.hasPrefix("bafybei"))
        // The gateway is a third party: when it refuses or throttles, the padlock stays orange,
        // but that is not a code failure. Print the status and skip the gateway checks only then.
        let gw = await ContentVerifier.gatewayStatus(r.cid)
        print("GATEWAY owndot.usa root status=\(gw)")
        if gw == 200 {
            check("live root block owndot.usa", await Registry.rootBlockMatches(cid: r.cid, digestHex: r.digest))
            let root = await ContentVerifier.verifyRoot(rootDigestHex: r.digest)
            check("live root block parsed", root != nil && root!.links > 0 && root!.rootType == 1)
            if let d = root { print("ROOT owndot.usa links=\(d.links) rootType=\(d.rootType)") }
            let page = await ContentVerifier.verifyFile(rootDigestHex: r.digest, path: ["index.html"])
            check("live index.html verified block by block", page != nil && page!.blocks >= 2 && page!.payloadBytes > 1000)
            if let p = page { print("FILE index.html blocks=\(p.blocks) bytes=\(p.payloadBytes) declared=\(p.declaredSize)") }
            check("live missing file rejected", await ContentVerifier.verifyFile(rootDigestHex: r.digest, path: ["no-such-file-xyz.html"]) == nil)
            var bad = r.digest
            let last = bad.removeLast()
            bad.append(last == "0" ? "1" : "0")
            check("live root rejects wrong digest", await ContentVerifier.verifyRoot(rootDigestHex: bad) == nil)
        } else {
            print("SKIP gateway checks owndot.usa: gateway returned \(gw) for the root block")
        }
        let issuer = await IssuerCheck.verifyIssuer(chain: "polygon", asciiName: "owndot.usa", digestHex: r.digest)
        print("ISSUER owndot.usa verdict=\(issuer.verdict.rawValue) owner=\(issuer.owner ?? "-") sender=\(issuer.sender ?? "-") tx=\(issuer.txHash ?? "-") block=\(issuer.block.map { String($0) } ?? "-")")
        check("live issuer owndot.usa verified", issuer.verdict == .verified)
    } else { check("live registry owndot.usa polygon", false) }
    check("live unknown name is nil", await Registry.getCid(chain: "polygon", asciiName: "zz-not-registered-xyz.usa") == nil)
    let noName = await IssuerCheck.verifyIssuer(chain: "polygon", asciiName: "zz-not-registered-xyz.usa", digestHex: dig)
    check("live issuer unknown name is not verified", noName.verdict != .verified)
    let unsup = await IssuerCheck.verifyIssuer(chain: "polygon", asciiName: "a.b.c.usa", digestHex: dig)
    check("live issuer three labels unsupported", unsup.verdict == .unsupported)
    if let v = await Registry.getCid(chain: "base", asciiName: "villa.italia") {
        let gw = await ContentVerifier.gatewayStatus(v.cid)
        print("GATEWAY villa.italia root status=\(gw)")
        if gw == 200 {
            let root = await ContentVerifier.verifyRoot(rootDigestHex: v.digest)
            check("live root villa.italia base", root != nil && root!.links > 0)
            check("live villa.italia index verified", await ContentVerifier.verifyFile(rootDigestHex: v.digest, path: ["index.html"]) != nil)
            if let d = root { print("ROOT villa.italia links=\(d.links) rootType=\(d.rootType)") }
        } else {
            print("SKIP gateway checks villa.italia: gateway returned \(gw)")
        }
        let iss = await IssuerCheck.verifyIssuer(chain: "base", asciiName: "villa.italia", digestHex: v.digest)
        print("ISSUER villa.italia on base verdict=\(iss.verdict.rawValue) owner=\(iss.owner ?? "-") sender=\(iss.sender ?? "-")")
        check("live issuer villa.italia verified on base", iss.verdict == .verified)
        let issP = await IssuerCheck.verifyIssuer(chain: "polygon", asciiName: "villa.italia", digestHex: v.digest)
        check("live issuer villa.italia not verified on polygon", issP.verdict != .verified)
        let oc = await IssuerCheck.ownerChain("villa.italia")
        check("live owner chain villa.italia is base", oc?.chain == "base")
        let oc2 = await IssuerCheck.ownerChain("owndot.usa")
        check("live owner chain owndot.usa is polygon", oc2?.chain == "polygon")
        check("live owner chain unknown is nil", await IssuerCheck.ownerChain("zz-not-registered-xyz.usa") == nil)
    } else { check("live registry villa.italia base", false) }
    sem.signal()
}
sem.wait()
print(fails == 0 ? "ALL PASS" : "\(fails) FAILED"); exit(fails == 0 ? 0 : 1)
