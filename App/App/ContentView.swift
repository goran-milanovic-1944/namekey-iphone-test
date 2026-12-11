import SwiftUI

struct ContentView: View {
    @State private var typed = "owndot.usa"
    @State private var chain = "polygon"
    @State private var result: NameResolver.Resolution?
    @State private var busy = false

    var body: some View {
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

    private func colour(_ c: PadlockColor) -> Color {
        switch c {
        case .green: return .green
        case .orange: return .orange
        case .neutralBlue: return .blue
        }
    }

    private func detail(_ r: NameResolver.Resolution) -> String {
        if let d = r.content {
            return "\(d.blocks) blocs verifies, \(d.payloadBytes) octets lus, profondeur \(d.maxDepth) - \(r.issuer.verdict.rawValue)"
        }
        return "contenu non verifie (\(r.padlock.reason ?? "-")) - \(r.issuer.verdict.rawValue)"
    }

    private func go() async {
        busy = true
        result = await NameResolver.resolve(typed, prefer: chain)
        busy = false
    }
}
