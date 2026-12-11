import Foundation

/// The chain that owns the name decides everything: the FNS token is minted on Polygon or on
/// Base, and the CID must be read on that same chain. Read-only: no transaction, no key, no wallet.
///
/// The registry half of the padlock is only satisfied when the transaction that wrote the CID
/// was sent by the current FNS owner of the name on the owning chain. A CID read from the chain
/// but not signed by the owner counts as unverified, so the padlock stays orange.
enum NameResolver {
    struct Resolution {
        let display: String      // what the user typed (unicode for an IDN)
        let ascii: String        // lowercase punycode, the registry key
        let chain: String        // the chain that owns the name
        let digestHex: String
        let cid: String
        let content: DagSummary?
        let issuer: IssuerCheck.Result
        let padlock: PadlockResult
    }

    /// `prefer` only sets which chain is tried first; the owner decides.
    static func resolve(_ typed: String, prefer: String = "polygon") async -> Resolution? {
        let display = typed.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !display.isEmpty else { return nil }
        let ascii = Punycode.toASCII(display)
        guard let owned = await IssuerCheck.ownerChain(ascii, prefer: prefer) else {
            return Resolution(display: display, ascii: ascii, chain: prefer, digestHex: "", cid: "",
                              content: nil, issuer: IssuerCheck.Result(verdict: .noOwner),
                              padlock: padlock(name: display, punycode: ascii, registryOK: false, contentOK: false))
        }
        guard let reg = await Registry.getCid(chain: owned.chain, asciiName: ascii) else {
            return Resolution(display: display, ascii: ascii, chain: owned.chain, digestHex: "", cid: "",
                              content: nil, issuer: IssuerCheck.Result(verdict: .noLog, owner: owned.owner),
                              padlock: padlock(name: display, punycode: ascii, registryOK: false, contentOK: false))
        }
        let issuer = await IssuerCheck.verifyIssuer(chain: owned.chain, asciiName: ascii, digestHex: reg.digest)
        // the page that will be displayed, verified block by block, not the whole 91 MB tree
        let dag = await ContentVerifier.verifyFile(rootDigestHex: reg.digest, path: ["index.html"])
        let lock = padlock(name: display, punycode: ascii,
                           registryOK: issuer.verdict == .verified,
                           contentOK: dag != nil)
        return Resolution(display: display, ascii: ascii, chain: owned.chain, digestHex: reg.digest,
                          cid: reg.cid, content: dag, issuer: issuer, padlock: lock)
    }

    static func gatewayURL(_ cid: String) -> URL? {
        cid.isEmpty ? nil : URL(string: "https://ipfs.namekey.link/ipfs/\(cid)/")
    }
}
