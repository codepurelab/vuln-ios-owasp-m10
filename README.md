# VulnBank iOS — OWASP Mobile Top 10 (2024) Test App

**⚠️ INTENTIONALLY VULNERABLE — for SAST testing only. Do NOT deploy.**

A realistic banking app that contains vulnerabilities mapped to every category
of the OWASP Mobile Top 10 (2024):

| OWASP | Category | Files |
|-------|----------|-------|
| M1 | Improper Credential Usage | `CredentialManager.swift` |
| M2 | Inadequate Supply Chain Security | `Package.swift` |
| M3 | Insecure Authentication/Authorization | `BiometricAuth.swift` |
| M4 | Insufficient Input/Output Validation | `UserRepository.swift` |
| M5 | Insecure Communication | `ApiClient.swift`, `Info.plist` |
| M6 | Inadequate Privacy Controls | `PrivacyManager.swift` |
| M7 | Insufficient Binary Protections | Build config (no obfuscation) |
| M8 | Security Misconfiguration | `WebViewController.swift`, `Info.plist` |
| M9 | Insecure Data Storage | `InsecureStorage.swift` |
| M10 | Insufficient Cryptography | `WeakCrypto.swift` |
