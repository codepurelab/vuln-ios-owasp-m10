import Foundation

/// M1: Improper Credential Usage — hardcoded secrets, plaintext storage
class CredentialManager {

    // CWE-798: Hardcoded API keys and secrets
    private let apiKey = "sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx234"
    private let awsSecretKey = "AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMI/K7MDENG/bPxRfiCY"
    private let databasePassword = "SuperSecret!DB_Pass2024"
    private let jwtSecret = "my-jwt-signing-secret-key-do-not-share"
    private let firebaseApiKey = "AIzaSyB-FAKE-TOKEN-FOR-TESTING-12345"

    // M1: Credentials stored in UserDefaults (plaintext)
    func saveCredentials(username: String, password: String) {
        UserDefaults.standard.set(username, forKey: "saved_username")
        UserDefaults.standard.set(password, forKey: "saved_password")  // CWE-312
        UserDefaults.standard.set(jwtSecret, forKey: "jwt_token")
    }

    // M1: Logging sensitive credentials
    func authenticate(username: String, password: String) -> Bool {
        print("Login attempt: user=\(username), pass=\(password)")  // CWE-532

        // Hardcoded admin backdoor
        if username == "admin" && password == databasePassword {
            print("Admin login with API key: \(apiKey)")  // CWE-532
            return true
        }
        return false
    }

    func getApiKey() -> String { return apiKey }
}
