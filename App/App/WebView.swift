import SwiftUI
import UIKit
import WebKit

/// WKWebView only: Apple guideline 2.5.6 leaves no other engine on iPhone.
struct WebView: UIViewRepresentable {
    let url: URL

    func makeUIView(context: Context) -> WKWebView {
        let v = WKWebView()
        v.allowsBackForwardNavigationGestures = true
        return v
    }

    func updateUIView(_ view: WKWebView, context: Context) {
        if view.url != url { view.load(URLRequest(url: url)) }
    }
}
