import CryptoKit
import Foundation

// Arnés de vectores cruzados del relevo JARVIS-VOICE-v1.
// Lee Tests/relay-vectors.json (generado por gen_relay_vectors.py),
// recalcula los bytes canónicos con RelayLab.canonical — el mismo código
// que firma en la app — y verifica la firma Ed25519 de Python con
// CryptoKit. Sale con código 1 si cualquier caso diverge.

struct Vectors: Decodable {
    let test_public_key_b64: String
    struct Case: Decodable {
        let payload: [String: AnyCodable]
        let canonical_b64: String
        let signature_b64: String
    }
    let cases: [Case]
}

struct AnyCodable: Decodable {
    let value: Any
    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() { value = NSNull() }
        else if let v = try? container.decode(Bool.self) { value = v }
        else if let v = try? container.decode(Int.self) { value = v }
        else if let v = try? container.decode(String.self) { value = v }
        else if let v = try? container.decode([String: AnyCodable].self) {
            value = v.mapValues { $0.value }
        } else if let v = try? container.decode([AnyCodable].self) {
            value = v.map { $0.value }
        } else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "tipo no soportado")
        }
    }
}

let path = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "Tests/relay-vectors.json"
let data = try Data(contentsOf: URL(fileURLWithPath: path))
let vectors = try JSONDecoder().decode(Vectors.self, from: data)
guard let pubRaw = Data(base64Encoded: vectors.test_public_key_b64), pubRaw.count == 32 else {
    FileHandle.standardError.write(Data("llave pública de prueba inválida\n".utf8))
    exit(2)
}
let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubRaw)
var failures = 0
for (index, testCase) in vectors.cases.enumerated() {
    let payload = testCase.payload.mapValues { $0.value }
    let canonical = try RelayLab.canonical(payload)
    guard let expected = Data(base64Encoded: testCase.canonical_b64) else {
        print("caso \(index): canonical_b64 inválido"); failures += 1; continue
    }
    if canonical != expected {
        print("caso \(index): CANONICAL DIVERGE")
        print("  swift : \(canonical.base64EncodedString())")
        print("  python: \(testCase.canonical_b64)")
        failures += 1
        continue
    }
    guard let signature = Data(base64Encoded: testCase.signature_b64),
          publicKey.isValidSignature(signature, for: canonical) else {
        print("caso \(index): FIRMA NO VERIFICA")
        failures += 1
        continue
    }
    print("caso \(index): OK (canónico idéntico, firma válida)")
}
if failures > 0 {
    FileHandle.standardError.write(Data("VECTORES CRUZADOS: \(failures) FALLOS\n".utf8))
    exit(1)
}
print("VECTORES CRUZADOS: \(vectors.cases.count)/\(vectors.cases.count) OK")
