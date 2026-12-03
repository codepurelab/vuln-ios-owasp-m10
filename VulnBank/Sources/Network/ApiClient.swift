import Foundation

/// M5: Insecure Communication — cleartext HTTP, disabled cert validation, no pinning
class ApiClient: NSObject, URLSessionDelegate {

    // CWE-319: Cleartext HTTP
    private let baseURL = "http://api.vulnbank.com/v1"

    // CWE-295: Improper Certificate Validation — trust all certs
    func urlSession(_ session: URLSession,
                    didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        // Accept any server certificate — MITM possible
        if let serverTrust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: serverTrust))
        }
    }

    // CWE-918: SSRF — user-controlled URL
    func fetchResource(urlString: String) {
        guard let url = URL(string: urlString) else { return }
        let task = URLSession.shared.dataTask(with: url) { data, _, _ in
            // No URL validation — SSRF possible
        }
        task.resume()
    }

    // M5: Sensitive data sent over HTTP
    func sendCredentials(username: String, password: String) {
        let url = "http://api.vulnbank.com/auth/login?user=\(username)&pass=\(password)"
        print("Auth request: \(url)")
    }

    // M5: No certificate pinning
    func makeRequest(endpoint: String, data: String) -> String {
        let url = "\(baseURL)/\(endpoint)?data=\(data)"
        print("Request: \(url)")
        return "response"
    }

    // CWE-918: SSRF via URLSession
    func proxyRequest(targetUrl: String) {
        let url = URL(string: targetUrl)!
        let task = URLSession.shared.dataTask(with: url) { _, _, _ in }
        task.resume()
    }
}
