import Foundation
import CoreLocation

/// M6: Inadequate Privacy Controls — PII logging, unprotected storage, clipboard
class PrivacyManager {

    // CWE-532: Logging PII
    func logUserActivity(userId: String, email: String, ssn: String, location: String) {
        print("User \(userId) (\(email)) SSN: \(ssn) at location: \(location)")
        NSLog("GPS coordinates: \(location) for user \(email)")
    }

    // M6: Writing PII to file without encryption
    func saveUserProfile(name: String, email: String, phone: String, address: String) {
        let content = "Name: \(name)\nEmail: \(email)\nPhone: \(phone)\nAddress: \(address)"
        let path = NSHomeDirectory() + "/Documents/user_profile.txt"
        try? content.write(toFile: path, atomically: true, encoding: .utf8)
    }

    // M6: Clipboard exposure
    func copyToClipboard(sensitiveData: String) {
        UIPasteboard.general.string = sensitiveData  // persists across apps
    }

    // M6: Logging financial data
    func trackPurchase(userId: String, creditCard: String, amount: Double) {
        print("User \(userId) card=\(creditCard) amount=\(amount)")
    }

    // M6: Screenshot not prevented — sensitive data visible
    func displayBalance(balance: String) -> String {
        return "Account balance: \(balance)"  // no screenshot prevention
    }
}

// Stub
enum UIPasteboard {
    static let general = PasteboardStub()
}
class PasteboardStub {
    var string: String?
}
