import SwiftUI

/// One remembered name. Kept on the device only, in UserDefaults, no account, no server.
struct Favourite: Codable, Identifiable, Hashable {
    var id: String { ascii }
    let ascii: String
    let display: String
    let chain: String
    let padlock: String
}

struct ContentView: View {
    @State private var typed = "owndot.usa"
    @State private var chain = "polygon"
    @State private var result: NameResolver.Resolution?
    @State private var busy = false
    @State private var favourites: [Favourite] = ContentView.loadFavourites()

    var body: some View {
        TabView {
            verifier.tabItem { Label("Verifier", systemImage: "checkmark.shield") }
            list.tabItem { Label("Favoris", systemImage: "star") }
        }
        .task { await selfCheck() }
    }

    // MARK: onglet 1

    private var verifier: some View {
        VStack(spacing: 10) {
            HStack(spacing: 8) {
                TextField("nom Web3 (ex. owndot.usa)", text: $typed)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .textFieldStyle(.roundedBorder)
                Picker("chaine", selection: $chain) {
                    Text("Polygon").tag("polygon")
                    Text("Base").tag("base")
                }
                .pickerStyle(.segmented)
                .frame(width: 170)
                Button(busy ? "..." : "Verifier") { Task { await go() } }
                    .disabled(busy)
            }
            if let r = result {
                HStack(spacing: 8) {
                    Circle().fill(colour(r.padlock.color)).frame(width: 12, height: 12)
                    Text(r.padlock.shownNames.joined(separator: "   /   ")).font(.callout)
                    Spacer()
                    Text(r.chain).font(.caption).foregroundStyle(.secondary)
                }
                Text(detail(r)).font(.caption2).foregroundStyle(.secondary)
            }
            if let r = result, let u = NameResolver.gatewayURL(r.cid) {
                WebView(url: u)
            } else {
                Spacer()
            }
        }
        .padding()
    }

    // MARK: onglet 2

    private var list: some View {
        List {
            if favourites.isEmpty {
                Text("Aucun nom enregistre. Verifiez un nom, il s'ajoute ici.")
                    .foregroundStyle(.secondary)
            }
            ForEach(favourites) { f in
                Button {
                    typed = f.ascii
                    chain = f.chain
                    Task { await go() }
                } label: {
                    HStack(spacing: 8) {
                        Circle().fill(f.padlock == "green" ? Color.green : (f.padlock == "orange" ? Color.orange : Color.blue))
                            .frame(width: 10, height: 10)
                        VStack(alignment: .leading) {
                            Text(f.display).font(.callout)
                            Text("\(f.chain) - \(f.padlock)").font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .onDelete { idx in
                favourites.remove(atOffsets: idx)
                ContentView.saveFavourites(favourites)
            }
        }
    }

    private func colour(_ c: PadlockColor) -> Color {
        switch c {
        case .green: return .green
        case .orange: return .orange
        case .neutralBlue: return .blue
        }
    }

    private func detail(_ r: NameResolver.Resolution) -> String {
        if let d = r.content {
            return "index.html : \(d.blocks) blocs verifies, \(d.payloadBytes) octets - \(r.issuer.verdict.rawValue)"
        }
        return "contenu non verifie (\(r.padlock.reason ?? "-")) - \(r.issuer.verdict.rawValue)"
    }

    private func go() async {
        busy = true
        result = await NameResolver.resolve(typed, prefer: chain)
        busy = false
        if let r = result, !r.cid.isEmpty {
            remember(r)
        }
    }

    private func remember(_ r: NameResolver.Resolution) {
        let f = Favourite(ascii: r.ascii, display: r.display, chain: r.chain, padlock: padlockName(r.padlock.color))
        favourites.removeAll { $0.ascii == f.ascii }
        favourites.insert(f, at: 0)
        if favourites.count > 30 { favourites = Array(favourites.prefix(30)) }
        ContentView.saveFavourites(favourites)
    }

    private func padlockName(_ c: PadlockColor) -> String {
        switch c {
        case .green: return "green"
        case .orange: return "orange"
        case .neutralBlue: return "blue"
        }
    }

    // MARK: ce que l'executeur de CI lit dans le journal du simulateur

    private func selfCheck() async {
        for (chain, hosts) in Registry.rpcs {
            for h in hosts {
                let n = await IssuerCheck.blockNumber(h)
                NSLog("NAMEKEY RPC %@ %@ %@", chain, h, n == nil ? "down" : "ok")
            }
        }
        // three names, two chains: owndot.usa and mariages.france are minted on Polygon,
        // villa.italia on Base. The owning chain decides where the CID is read.
        let probes: [(String, String)] = [("owndot.usa", "polygon"), ("villa.italia", "base"), ("mariages.france", "polygon")]
        for (name, prefer) in probes {
            guard let r = await NameResolver.resolve(name, prefer: prefer) else {
                NSLog("NAMEKEY SELFCHECK name=%@ none", name)
                continue
            }
            NSLog("NAMEKEY SELFCHECK name=%@ chain=%@ padlock=%@ blocks=%d bytes=%d verdict=%@",
                  r.ascii, r.chain, padlockName(r.padlock.color),
                  r.content?.blocks ?? -1, r.content?.payloadBytes ?? -1, r.issuer.verdict.rawValue)
            if result == nil { result = r }
            if !r.cid.isEmpty { remember(r) }
        }
    }

    // MARK: stockage local

    static func loadFavourites() -> [Favourite] {
        guard let d = UserDefaults.standard.data(forKey: "favourites"),
              let f = try? JSONDecoder().decode([Favourite].self, from: d) else { return [] }
        return f
    }

    static func saveFavourites(_ f: [Favourite]) {
        if let d = try? JSONEncoder().encode(f) {
            UserDefaults.standard.set(d, forKey: "favourites")
        }
    }
}
