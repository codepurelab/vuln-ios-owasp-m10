import Foundation
import SQLite3

/// M4: Insufficient Input/Output Validation — SQLi, command injection, path traversal
class UserRepository {
    var db: OpaquePointer?

    // CWE-89: SQL Injection — string interpolation in query
    func findUser(username: String) -> String? {
        let query = "SELECT * FROM users WHERE name = '\(username)'"  // SQLi
        var stmt: OpaquePointer?
        sqlite3_prepare_v2(db, query, -1, &stmt, nil)
        defer { sqlite3_finalize(stmt) }
        return sqlite3_step(stmt) == SQLITE_ROW
            ? String(cString: sqlite3_column_text(stmt, 1))
            : nil
    }

    // CWE-89: SQL Injection in funds transfer
    func transferFunds(from: String, to: String, amount: String) {
        let sql = "UPDATE accounts SET balance = balance - \(amount) WHERE id = '\(from)'"
        sqlite3_exec(db, sql, nil, nil, nil)
    }

    // CWE-78: OS Command Injection
    func exportDatabase(filename: String) {
        let cmd = "sqlite3 /var/mobile/vulnbank.db .dump > \(filename)"
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", cmd]
        try? process.run()
    }

    // CWE-22: Path Traversal
    func readUserFile(basePath: String, userInput: String) -> Data? {
        let filePath = "\(basePath)/\(userInput)"  // no sanitization
        return FileManager.default.contents(atPath: filePath)
    }

    // CWE-79: XSS via WKWebView
    func renderUserProfile(name: String) -> String {
        return "<html><body><h1>Welcome \(name)</h1></body></html>"  // XSS
    }
}
