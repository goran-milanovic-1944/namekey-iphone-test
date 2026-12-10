import Foundation

/// name -> punycode -> keccak -> getCid on two RPC that must agree -> issuer check -> content
/// verified block by block. Read-only: no transaction, no key, no wallet.
///
/// The registry half of the padlock is only satisfied when the transaction that wrote the CID
/// was sent by the current FNS owner of the name (same rule as the Android app). A CID read
/// from the chain but not signed by the owner counts as unverified, so the padlock stays orange.
enum NameResolver {
    struct Resolution {
        let display: String      // what the user typed (unicode for an IDN)
        let ascii: String        // lowercase punycode, the registry key
        let chain: String
        let digestHex: String
        let cid: String
        let content: DagSummary?
        let issuer: IssuerCheck.Result
        let padlock: PadlockResult
    }

    static func resolve(_ typed: String, chain: String) async -> Resolution? {
        let display = typed.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !display.isEmpty else { return nil }
        let ascii = Punycode.toASCII(display)
        guard let reg = await Registry.getCid(chain: chain, asciiName: ascii) else { return nil }
        let issuer = await IssuerCheck.verifyIssuer(chain: chain, asciiName: ascii, digestHex: reg.digest)
        let dag = await ContentVerifier.verifyDag(rootDigestHex: reg.digest)
        let lock = padlock(name: display, punycode: ascii,
                           registryOK: issuer.verdict == .verified,
                           contentOK: dag != nil)
        return Resolution(display: display, ascii: ascii, chain: chain,
                          digestHex: reg.digest, cid: reg.cid, content: dag, issuer: issuer, padlock: lock)
    }

    static func gatewayURL(_ cid: String) -> URL? {
        URL(string: "https://ipfs.namekey.link/ipfs/\(cid)/")
    }
}
