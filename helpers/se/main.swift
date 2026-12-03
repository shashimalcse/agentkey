// agentkey-se: Secure Enclave keys for agentkey, through CryptoKit.
//
// The private key is created inside the Secure Enclave and never leaves it. CryptoKit returns an
// encrypted handle (dataRepresentation) that only this Mac's Secure Enclave can use; it is all
// that is stored, in a 0600 file chosen by agentkey. No Keychain item, so no entitlement and no
// code signing beyond ad-hoc.
//
//   agentkey-se info                                  {"available", "platform", "algorithms", "user_presence"}
//   agentkey-se create --out FILE [--user-presence]   {"public_jwk"}            (writes the handle)
//   agentkey-se sign --key FILE                       {"signature"}  stdin: base64 SHA-256 digest; out: base64 DER
//   agentkey-se public --key FILE                     {"public_jwk"}
//
// Errors: exit status 1 and {"error", "code"} on stdout. Codes: usage, unavailable, not_found,
// exists, bad_input, denied, failed.

import CryptoKit
import Foundation
import Security

struct Failure: Error {
    let code: String
    let message: String
}

// A precomputed SHA-256 digest (Go's crypto.Signer passes digests), for CryptoKit's signature(for:).
struct RawSHA256: Digest {
    static var byteCount: Int { 32 }
    let bytes: [UInt8]
    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try bytes.withUnsafeBytes(body)
    }
    func makeIterator() -> IndexingIterator<[UInt8]> { bytes.makeIterator() }
    var description: String { "RawSHA256" }
}

func b64url(_ d: Data) -> String {
    d.base64EncodedString().replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
}

func publicJWK(_ key: P256.Signing.PublicKey) -> [String: String] {
    let raw = key.x963Representation // 0x04 || X || Y
    return ["kty": "EC", "crv": "P-256", "x": b64url(raw.subdata(in: 1..<33)),
            "y": b64url(raw.subdata(in: 33..<65)), "alg": "ES256"]
}

func emit(_ obj: [String: Any]) {
    let data = try! JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write("\n".data(using: .utf8)!)
}

func option(_ args: [String], _ name: String) -> String? {
    guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
    return args[i + 1]
}

func loadKey(_ args: [String]) throws -> SecureEnclave.P256.Signing.PrivateKey {
    guard let path = option(args, "--key") else { throw Failure(code: "usage", message: "--key FILE is required") }
    guard let handle = FileManager.default.contents(atPath: path) else {
        throw Failure(code: "not_found", message: "no key handle at \(path)")
    }
    do {
        return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle)
    } catch {
        throw Failure(code: "failed", message: "the Secure Enclave rejected the handle (another Mac, or a reset?): \(error)")
    }
}

func run(_ args: [String]) throws {
    guard let command = args.first else {
        throw Failure(code: "usage", message: "usage: agentkey-se info|create|sign|public")
    }
    switch command {
    case "info":
        emit(["available": SecureEnclave.isAvailable, "platform": "macos", "algorithms": ["ES256"], "user_presence": true])

    case "create":
        guard SecureEnclave.isAvailable else { throw Failure(code: "unavailable", message: "this Mac has no Secure Enclave") }
        guard let out = option(args, "--out") else { throw Failure(code: "usage", message: "--out FILE is required") }
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if args.contains("--user-presence") { flags.insert(.userPresence) }
        var cfError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &cfError) else {
            throw Failure(code: "failed", message: "access control: \(String(describing: cfError?.takeRetainedValue()))")
        }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        // Create the handle file exclusively, 0600: never overwrite a key.
        let fd = open(out, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        if fd < 0 {
            throw Failure(code: errno == EEXIST ? "exists" : "failed", message: "cannot create \(out): \(String(cString: strerror(errno)))")
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        handle.write(key.dataRepresentation)
        try handle.close()
        emit(["public_jwk": publicJWK(key.publicKey)])

    case "sign":
        let key = try loadKey(args)
        let input = FileHandle.standardInput.readDataToEndOfFile()
        let text = String(decoding: input, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let digest = Data(base64Encoded: text), digest.count == 32 else {
            throw Failure(code: "bad_input", message: "stdin must be a base64 SHA-256 digest (32 bytes)")
        }
        do {
            let sig = try key.signature(for: RawSHA256(bytes: Array(digest)))
            emit(["signature": sig.derRepresentation.base64EncodedString()])
        } catch {
            throw Failure(code: "denied", message: "signing failed (user presence refused or cancelled?): \(error)")
        }

    case "public":
        emit(["public_jwk": publicJWK(try loadKey(args).publicKey)])

    default:
        throw Failure(code: "usage", message: "unknown command \(command)")
    }
}

do {
    try run(Array(CommandLine.arguments.dropFirst()))
} catch let f as Failure {
    emit(["error": f.message, "code": f.code])
    exit(1)
} catch {
    emit(["error": "\(error)", "code": "failed"])
    exit(1)
}
