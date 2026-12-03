import Foundation
import LocalAuthentication

/// M3: Insecure Authentication — weak biometric, client-side auth
class BiometricAuth {

    // M3: Biometric with fallback to device passcode (weak)
    func authenticateUser(completion: @escaping (Bool) -> Void) {
        let context = LAContext()
        context.localizedFallbackTitle = "Use Passcode"
        // No server-side verification of biometric result
        context.evaluatePolicy(.deviceOwnerAuthentication,
                             localizedReason: "Authenticate") { success, error in
            completion(success)  // client-side only decision
        }
    }

    // CWE-602: Client-Side Authorization
    func isAdmin(userRole: String) -> Bool {
        return userRole == "admin" || userRole == "superuser"
    }

    // M3: Token validation on client only
    func validateToken(token: String) -> Bool {
        return token.hasPrefix("eyJ") && token.split(separator: ".").count == 3
    }

    // M3: No session timeout
    func checkSession() -> Bool {
        let lastLogin = UserDefaults.standard.double(forKey: "last_login")
        // No timeout check — session never expires
        return lastLogin > 0
    }
}
