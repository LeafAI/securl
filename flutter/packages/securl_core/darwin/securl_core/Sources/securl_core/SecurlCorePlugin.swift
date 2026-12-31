import CryptoKit
import Foundation
import LocalAuthentication
import SecurlCore

#if os(iOS)
  import Flutter
#else
  import FlutterMacOS
#endif

/// Calls the Go library, and keeps keys and secrets that only the person at the device can use.
///
/// Both keys are made in the Secure Enclave and never leave it. What is kept on disk is of no use on another device, nor on this one
/// without a finger, a face or the passcode.
public class SecurlCorePlugin: NSObject, FlutterPlugin {
  private let work = DispatchQueue(label: "securl_core", attributes: .concurrent)

  public static func register(with registrar: FlutterPluginRegistrar) {
    #if os(iOS)
      let messenger = registrar.messenger()
    #else
      let messenger = registrar.messenger
    #endif
    registrar.addMethodCallDelegate(
      SecurlCorePlugin(), channel: FlutterMethodChannel(name: "securl_core", binaryMessenger: messenger))
  }

  public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any] ?? [:]
    work.async {
      let reply: Any?
      do {
        reply = try self.run(call.method, args)
      } catch let e as LAError where e.code == .userCancel || e.code == .appCancel || e.code == .systemCancel {
        reply = FlutterError(code: "cancelled", message: "You did not confirm.", details: nil)
      } catch let e as NSError where e.domain == NSOSStatusErrorDomain && e.code == Int(errSecInteractionNotAllowed) {
        reply = FlutterError(code: "failed", message: "The screen is locked. Unlock it and try again.", details: nil)
      } catch {
        reply = FlutterError(code: "failed", message: error.localizedDescription, details: nil)
      }
      DispatchQueue.main.async { result(reply) }
    }
  }

  private func run(_ method: String, _ args: [String: Any]) throws -> Any? {
    func text(_ name: String) throws -> String {
      guard let v = args[name] as? String else { throw Trouble("\(method): \(name) is missing") }
      return v
    }
    switch method {
    case "call":
      let out = try text("json").withCString { securl_call(UnsafeMutablePointer(mutating: $0)) }
      defer { securl_free(out) }
      return out.map { String(cString: $0) }
    case "protection": return Keys.hardware ? "hardware" : "software"
    case "makeKey": return FlutterStandardTypedData(bytes: try Keys.make(try text("alias")))
    case "sign":
      guard let digest = args["digest"] as? FlutterStandardTypedData else { throw Trouble("no digest") }
      return FlutterStandardTypedData(bytes: try Keys.sign(try text("alias"), digest.data, try text("reason")))
    case "deleteKey":
      try Files.remove(try text("alias") + ".key")
      return nil
    case "save":
      try Secrets.save(try text("value"))
      return nil
    case "load": return try Secrets.load(try text("reason"))
    case "clear":
      try Files.remove("secrets.box")
      try Files.remove("secrets.key")
      return nil
    default: return FlutterMethodNotImplemented
    }
  }
}

struct Trouble: LocalizedError {
  let errorDescription: String?
  init(_ s: String) { errorDescription = s }
}

enum Files {
  static func url(_ name: String) throws -> URL {
    guard name.range(of: "^[A-Za-z0-9._-]+$", options: .regularExpression) != nil else { throw Trouble("bad name") }
    let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
    var dir = base.appendingPathComponent(Bundle.main.bundleIdentifier ?? "securl", isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    var no = URLResourceValues()
    no.isExcludedFromBackup = true
    try dir.setResourceValues(no)
    return dir.appendingPathComponent(name)
  }
  static func read(_ name: String) throws -> Data? {
    let u = try url(name)
    return FileManager.default.fileExists(atPath: u.path) ? try Data(contentsOf: u) : nil
  }
  static func write(_ name: String, _ d: Data) throws {
    let u = try url(name)
    #if os(iOS)
      try d.write(to: u, options: [.atomic, .completeFileProtection])
    #else
      try d.write(to: u, options: .atomic)
    #endif
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: u.path)
  }
  static func remove(_ name: String) throws {
    let u = try url(name)
    if FileManager.default.fileExists(atPath: u.path) { try FileManager.default.removeItem(at: u) }
  }
}

enum Keys {
  /// The simulator has no Secure Enclave to protect anything: keys there are for tests.
  static var hardware: Bool {
    #if targetEnvironment(simulator)
      return false
    #else
      return SecureEnclave.isAvailable
    #endif
  }

  static func access() throws -> SecAccessControl {
    var err: Unmanaged<CFError>?
    guard
      let a = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &err)
    else { throw err!.takeRetainedValue() }
    return a
  }

  static func confirm(_ reason: String) throws -> LAContext {
    let c = LAContext()
    c.localizedReason = reason
    let wait = DispatchSemaphore(value: 0)
    var failure: Error?
    c.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, e in
      if !ok { failure = e ?? Trouble("not confirmed") }
      wait.signal()
    }
    wait.wait()
    if let failure { throw failure }
    return c
  }

  static func refuseWithoutHardware() throws {
    #if !targetEnvironment(simulator)
      throw Trouble("This device has no Secure Enclave, which the app needs to protect its keys.")
    #endif
  }

  static func make(_ alias: String) throws -> Data {
    if hardware {
      let k = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access())
      try Files.write(alias + ".key", k.dataRepresentation)
      return k.publicKey.derRepresentation
    }
    try refuseWithoutHardware()
    let k = P256.Signing.PrivateKey()
    try Files.write(alias + ".key", k.rawRepresentation)
    return k.publicKey.derRepresentation
  }

  static func sign(_ alias: String, _ digest: Data, _ reason: String) throws -> Data {
    guard let blob = try Files.read(alias + ".key") else { throw Trouble("The key of this device is gone. Pair again.") }
    guard digest.count == 32 else { throw Trouble("bad digest") }
    let d = Digest32(bytes: digest)
    let c = try confirm(reason)
    if hardware {
      return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: c).signature(for: d).derRepresentation
    }
    return try P256.Signing.PrivateKey(rawRepresentation: blob).signature(for: d).derRepresentation
  }
}

/// A SHA-256 digest that was made elsewhere.
struct Digest32: Digest {
  static var byteCount: Int { 32 }
  let bytes: Data
  func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R { try bytes.withUnsafeBytes(body) }
  func makeIterator() -> Data.Iterator { bytes.makeIterator() }
  static func == (a: Digest32, b: Digest32) -> Bool { a.bytes == b.bytes }
  func hash(into h: inout Hasher) { h.combine(bytes) }
  var description: String { "SHA-256 digest" }
}

/// One text, encrypted to a key of the Secure Enclave. Writing it asks nothing; reading it asks the person.
enum Secrets {
  static let info = Data("securl/app/secrets/v1".utf8)

  static func save(_ value: String) throws {
    let pub: P256.KeyAgreement.PublicKey
    if let blob = try Files.read("secrets.key") {
      pub =
        Keys.hardware
        ? try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob).publicKey
        : try P256.KeyAgreement.PrivateKey(rawRepresentation: blob).publicKey
    } else if Keys.hardware {
      let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: Keys.access())
      try Files.write("secrets.key", k.dataRepresentation)
      pub = k.publicKey
    } else {
      try Keys.refuseWithoutHardware()
      let k = P256.KeyAgreement.PrivateKey()
      try Files.write("secrets.key", k.rawRepresentation)
      pub = k.publicKey
    }
    let once = P256.KeyAgreement.PrivateKey()
    let key = try once.sharedSecretFromKeyAgreement(with: pub).hkdfDerivedSymmetricKey(
      using: SHA256.self, salt: once.publicKey.x963Representation, sharedInfo: info, outputByteCount: 32)
    guard let box = try AES.GCM.seal(Data(value.utf8), using: key).combined else { throw Trouble("encryption failed") }
    try Files.write("secrets.box", once.publicKey.x963Representation + box)
  }

  static func load(_ reason: String) throws -> String? {
    guard let blob = try Files.read("secrets.key"), let all = try Files.read("secrets.box"), all.count > 65 else { return nil }
    let from = try P256.KeyAgreement.PublicKey(x963Representation: all.prefix(65))
    let c = try Keys.confirm(reason)
    let shared =
      Keys.hardware
      ? try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob, authenticationContext: c).sharedSecretFromKeyAgreement(with: from)
      : try P256.KeyAgreement.PrivateKey(rawRepresentation: blob).sharedSecretFromKeyAgreement(with: from)
    let key = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(all.prefix(65)), sharedInfo: info, outputByteCount: 32)
    return String(decoding: try AES.GCM.open(.init(combined: all.dropFirst(65)), using: key), as: UTF8.self)
  }
}
