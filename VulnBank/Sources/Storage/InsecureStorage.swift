import Foundation

/// M9: Insecure Data Storage — UserDefaults, plaintext files, plist
class InsecureStorage {

    // CWE-312: Storing sensitive data in UserDefaults (not Keychain)
    func storeSessionToken(token: String) {
        UserDefaults.standard.set(token, forKey: "auth_token")  // plaintext in plist
    }

    func storeFinancialData(accountNumber: String, balance: String, pin: String) {
        UserDefaults.standard.set(accountNumber, forKey: "account_number")
        UserDefaults.standard.set(balance, forKey: "balance")
        UserDefaults.standard.set(pin, forKey: "pin")  // CWE-312: PIN in UserDefaults
    }

    // M9: Plaintext file on disk
    func saveBankStatement(accountId: String, transactions: String) {
        let path = "\(NSHomeDirectory())/Documents/statement_\(accountId).txt"
        try? transactions.write(toFile: path, atomically: true, encoding: .utf8)
    }

    // M9: Plist storage for secrets
    func saveToPropertyList(key: String, secret: String) {
        let plistPath = "\(NSHomeDirectory())/Documents/secrets.plist"
        let dict: NSDictionary = [key: secret]
        dict.write(toFile: plistPath, atomically: true)
    }

    // M9: Core Data without encryption
    func storeTransaction(cardNumber: String, amount: Double, pin: String) {
        // No data protection, no encryption
        let data: [String: Any] = ["card": cardNumber, "amount": amount, "pin": pin]
        UserDefaults.standard.set(data, forKey: "last_transaction")
    }
}
