import Foundation
import CommonCrypto

/// M10: Insufficient Cryptography — weak algorithms, hardcoded keys
class WeakCrypto {

    // CWE-798: Hardcoded encryption key
    private let encryptionKey = "1234567890abcdef"
    private let hardcodedIV = "abcdef1234567890"

    // CWE-328: MD5 for password hashing — broken
    func hashPassword(password: String) -> String {
        let data = password.data(using: .utf8)!
        var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
        data.withUnsafeBytes { CC_MD5($0.baseAddress, CC_LONG(data.count), &digest) }
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    // CWE-328: SHA1 — weak
    func hashToken(token: String) -> String {
        let data = token.data(using: .utf8)!
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        data.withUnsafeBytes { CC_SHA1($0.baseAddress, CC_LONG(data.count), &digest) }
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    // M10: AES with hardcoded key and ECB-like behavior
    func encrypt(data: String) -> Data? {
        let keyData = encryptionKey.data(using: .utf8)!
        let inputData = data.data(using: .utf8)!
        var outputData = Data(count: inputData.count + kCCBlockSizeAES128)
        var numBytesEncrypted: Int = 0

        let status = keyData.withUnsafeBytes { keyBytes in
            inputData.withUnsafeBytes { inputBytes in
                outputData.withUnsafeMutableBytes { outputBytes in
                    CCCrypt(CCOperation(kCCEncrypt),
                           CCAlgorithm(kCCAlgorithmAES),
                           CCOptions(kCCOptionECBMode),  // ECB mode!
                           keyBytes.baseAddress, kCCKeySizeAES128,
                           nil,  // no IV in ECB
                           inputBytes.baseAddress, inputData.count,
                           outputBytes.baseAddress, outputData.count,
                           &numBytesEncrypted)
                }
            }
        }
        return status == kCCSuccess ? outputData.prefix(numBytesEncrypted) : nil
    }

    // M10: DES encryption — broken
    func encryptWithDES(data: String) -> Data? {
        let keyData = "12345678".data(using: .utf8)!
        let inputData = data.data(using: .utf8)!
        var outputData = Data(count: inputData.count + kCCBlockSizeDES)
        var numBytes: Int = 0

        let _ = keyData.withUnsafeBytes { keyBytes in
            inputData.withUnsafeBytes { inputBytes in
                outputData.withUnsafeMutableBytes { outputBytes in
                    CCCrypt(CCOperation(kCCEncrypt),
                           CCAlgorithm(kCCAlgorithmDES),  // DES!
                           CCOptions(kCCOptionECBMode),
                           keyBytes.baseAddress, kCCKeySizeDES,
                           nil, inputBytes.baseAddress, inputData.count,
                           outputBytes.baseAddress, outputData.count, &numBytes)
                }
            }
        }
        return outputData.prefix(numBytes)
    }
}
