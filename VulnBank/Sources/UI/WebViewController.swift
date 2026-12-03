import Foundation
import WebKit

/// M8: Security Misconfiguration + M4: WebView injection + open redirect
class WebViewController {

    // CWE-79: XSS via WKWebView JavaScript evaluation
    func loadUserContent(webView: WKWebView, userInput: String) {
        let html = "<html><body>\(userInput)</body></html>"
        webView.loadHTMLString(html, baseURL: nil)  // CWE-79: XSS
    }

    // CWE-601: Open Redirect — loads any URL
    func handleDeepLink(url: URL, webView: WKWebView) {
        // No validation of URL scheme or host
        webView.load(URLRequest(url: url))
    }

    // M8: JavaScript enabled, universal file access
    func configureWebView() -> WKWebViewConfiguration {
        let config = WKWebViewConfiguration()
        let prefs = WKPreferences()
        prefs.javaScriptEnabled = true  // M8: JS enabled
        config.preferences = prefs
        return config
    }

    // M8: JavaScript bridge exposing sensitive methods
    func evaluateJS(webView: WKWebView, script: String) {
        webView.evaluateJavaScript(script) { result, error in
            print("JS result: \(String(describing: result))")
        }
    }

    // CWE-502: Unsafe deserialization from URL data
    func processDeepLinkData(data: Data) -> Any? {
        return try? NSKeyedUnarchiver.unarchiveTopLevelObjectWithData(data)
    }
}
