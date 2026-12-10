import Foundation

/// name -> punycode -> keccak -> getCid on two RPC that must agree -> content verified block by block.
/// Read-only: no transaction, no key, no wallet.
enum NameResolver {
    struct Resolution {
        let display: String      // what the user typed (unicode for an IDN)
        let ascii: String        // lowercase punycode, the registry key
        let chain: String
        let digestHex: String
        let cid: String
        let content: DagSummary?
        let padlock: PadlockResult
    }

    static func resolve(_ typed: String, chain: String) async -> Resolution? {
        let display = typed.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !display.isEmpty else { return nil }
        let ascii = Punycode.toASCII(display)
        guard let reg = await Registry.getCid(chain: chain, asciiName: ascii) else { return nil }
        let dag = await ContentVerifier.verifyDag(rootDigestHex: reg.digest)
        let lock = padlock(name: display, punycode: ascii, registryOK: true, contentOK: dag != nil)
        return Resolution(display: display, ascii: ascii, chain: chain,
                          digestHex: reg.digest, cid: reg.cid, content: dag, padlock: lock)
    }

    static func gatewayURL(_ cid: String) -> URL? {
        URL(string: "https://ipfs.namekey.link/ipfs/\(cid)/")
    }
}
