// SPDX-License-Identifier: AGPL-3.0-or-later
// E8 interoperability harness: macOS Keychain backend (development only, never shipped).
//
// Uses an identity already installed in the user's keychain WITHOUT exporting its private key
// (no SecKeyCopyExternalRepresentation, no SecItemExport). Two commands, driven only by
// external_signer.py:
//
//   keychain_signer export-certificate --cn <exact CN> --out <path>
//       writes the identity's certificate (public, DER, 0600) to <path>.
//   keychain_signer sign --cn <exact CN> --certificate-sha256 <hex>
//       reads exactly 32 bytes (a PRE-COMPUTED SHA-256 digest) from stdin and writes the raw
//       RSA PKCS#1 v1.5 signature to stdout using kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256,
//       which signs the given digest (DigestInfo + padding) and does NOT hash it again.
//
// Selection is by exact subject common name; zero or several matches refuse (never arbitrary).
// For signing, the certificate SHA-256 must also equal the certificate the Engine prepared for.
// macOS may ask the user to allow the key use (native dialog): choose "Allow", not "Always Allow".
// Messages never contain the CN, the certificate or the key.
//
// Build: swiftc -O -o <private workdir>/keychain_signer tools/engine-research/interop/keychain_signer.swift

import CryptoKit
import Foundation
import Security

func fail(_ message: String, _ code: Int32 = 1) -> Never {
    FileHandle.standardError.write(("refused: " + message + "\n").data(using: .utf8)!)
    exit(code)
}

func argument(_ name: String) -> String {
    let args = CommandLine.arguments
    guard let i = args.firstIndex(of: name), i + 1 < args.count else { fail("missing \(name)") }
    return args[i + 1]
}

func uniqueIdentity(commonName: String) -> (SecIdentity, SecCertificate) {
    let query: [String: Any] = [
        kSecClass as String: kSecClassIdentity,
        kSecMatchSubjectWholeString as String: commonName,
        kSecMatchLimit as String: kSecMatchLimitAll,
        kSecReturnRef as String: true,
    ]
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { fail("no identity with that exact common name") }
    guard status == errSecSuccess, let items = result as? [SecIdentity] else {
        fail("keychain query failed (OSStatus \(status))")
    }
    var matches: [(SecIdentity, SecCertificate)] = []
    var seen = Set<Data>()
    for identity in items {
        var cert: SecCertificate?
        guard SecIdentityCopyCertificate(identity, &cert) == errSecSuccess, let cert else { continue }
        var cn: CFString?
        guard SecCertificateCopyCommonName(cert, &cn) == errSecSuccess, (cn as String?) == commonName else {
            continue
        }
        let der = SecCertificateCopyData(cert) as Data
        if seen.insert(der).inserted { matches.append((identity, cert)) }
    }
    if matches.isEmpty { fail("no identity with that exact common name") }
    if matches.count > 1 { fail("\(matches.count) identities share that common name; not choosing one") }
    return matches[0]
}

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

umask(0o077)
guard CommandLine.arguments.count >= 2 else { fail("usage: export-certificate | sign") }
let commonName = argument("--cn")

switch CommandLine.arguments[1] {
case "export-certificate":
    let (_, cert) = uniqueIdentity(commonName: commonName)
    let der = SecCertificateCopyData(cert) as Data
    let out = argument("--out")
    guard !FileManager.default.fileExists(atPath: out) else { fail("output already exists") }
    guard FileManager.default.createFile(atPath: out, contents: der, attributes: [.posixPermissions: 0o600]) else {
        fail("could not write the certificate")
    }
    print("{\"certificate_sha256_prefix\": \"\(hex(Data(SHA256.hash(data: der))).prefix(16))\"}")
case "sign":
    let expected = argument("--certificate-sha256").lowercased()
    let digest = FileHandle.standardInput.readDataToEndOfFile()
    guard digest.count == 32 else { fail("stdin must carry exactly one 32-byte SHA-256 digest") }
    let (identity, cert) = uniqueIdentity(commonName: commonName)
    let der = SecCertificateCopyData(cert) as Data
    guard hex(Data(SHA256.hash(data: der))) == expected else {
        fail("the keychain certificate is not the certificate the Engine prepared for")
    }
    var key: SecKey?
    guard SecIdentityCopyPrivateKey(identity, &key) == errSecSuccess, let key else {
        fail("the identity has no usable private key")
    }
    let algorithm = SecKeyAlgorithm.rsaSignatureDigestPKCS1v15SHA256
    guard SecKeyIsAlgorithmSupported(key, .sign, algorithm) else {
        fail("the key does not support RSA PKCS#1 v1.5 over a SHA-256 digest")
    }
    var error: Unmanaged<CFError>?
    guard let signature = SecKeyCreateSignature(key, algorithm, digest as CFData, &error) as Data? else {
        let code = error.map { CFErrorGetCode($0.takeRetainedValue()) } ?? 0
        fail("signing was refused or failed (CFError \(code))")
    }
    FileHandle.standardOutput.write(signature)
default:
    fail("unknown command")
}
