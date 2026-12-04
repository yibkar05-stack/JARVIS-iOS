import CryptoKit
import Foundation
import LocalAuthentication
import SwiftUI

struct RelayResult: Codable, Identifiable {
    let `protocol`, type, delivery_id, message_id, mission_id, device_id: String
    let sender, locale, voice_line: String
    let sequence: Int
    let audio_path: String?
    var id: String { delivery_id }
}

@MainActor
final class RelayLab: ObservableObject {
    @Published private(set) var status = ""
    @Published private(set) var pendingUntil: Date?
    @Published private(set) var history: [RelayResult] = []
    /// Llave pública del dispositivo (hex) y su huella SHA-256: se muestran en la
    /// app para registrar la llave en el gateway y verificar renovaciones (G2-18).
    @Published private(set) var publicKeyHex = ""
    @Published private(set) var publicKeyFingerprint = ""
    private var pending: (transcript: String, recipient: String, body: String)?
    private var confirming = false
    private let keyService = "com.jarvis.voice-relay.lab-ed25519"
    // Identidad única del dispositivo: la registrada en el gateway (JARVIS-IP8-001).
    // Vive en Credential.device (Agent.swift); ninguna otra constante puede divergir.
    private var device: String { Credential.device }
    private let wire = "JARVIS-VOICE-v1"

    static func isTrigger(_ text: String) -> Bool {
        text.range(of: #"^\s*jarvis[\s,;:.!?¡¿-]+dile\b"#,
                   options: [.regularExpression, .caseInsensitive]) != nil
            || tolerantParse(text) != nil
    }

    /// Análisis tolerante de la orden dictada: el reconocimiento de voz en
    /// español no siempre escribe «Jarvis» igual ni conserva puntuación o
    /// acentos. Se normaliza a palabras, se aceptan las grafías probables de
    /// la palabra de activación y también la orden sin ella (tras «Escuchar
    /// "JARVIS"» el dictado armado empieza directamente en «dile a…»).
    private static func tolerantParse(_ text: String) -> (recipient: String, body: String)? {
        let folded = text.lowercased()
            .folding(options: .diacriticInsensitive, locale: Locale(identifier: "es_MX"))
        var words = folded.split(whereSeparator: { !$0.isLetter && !$0.isNumber }).map(String.init)
        let wake: Set<String> = ["jarvis", "yarvis", "harvis", "jarbis", "jarviz",
                                 "llarvis", "yarbis", "jarvi", "charvis", "yarvi",
                                 "arbis", "arvis", "arbiz"]
        if let first = words.first, wake.contains(first) {
            words.removeFirst()
        } else if words.count >= 2, words[0] == "y", wake.contains(words[1]) {
            words.removeFirst(2)
        }
        guard words.count >= 2, words[0] == "dile" else { return nil }
        var idx = 1
        var recipient = "MAUS"
        let aliases = ["maus": "MAUS", "mouse": "MAUS", "mause": "MAUS",
                       "alpha": "ALPHA", "alfa": "ALPHA", "beta": "BETA",
                       "codex": "CODEX"]
        if words.count > idx + 1, words[idx] == "a" {
            guard let known = aliases[words[idx + 1]] else { return nil }
            recipient = known
            idx += 2
        }
        if words.count > idx, words[idx] == "que" { idx += 1 }
        guard words.count > idx else { return nil }
        let bodyWords = words[idx...]
        guard !bodyWords.isEmpty else { return nil }
        return (recipient, bodyWords.joined(separator: " "))
    }

    private func directory() throws -> URL {
        let url = try FileManager.default.url(for: .documentDirectory, in: .userDomainMask,
                                               appropriateFor: nil, create: true)
            .appendingPathComponent("RelayLab", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func key() throws -> Curve25519.Signing.PrivateKey {
        if let encoded = try Credential.load(service: keyService) {
            guard let data = Data(base64Encoded: encoded) else { throw AgentError.response }
            return try Curve25519.Signing.PrivateKey(rawRepresentation: data)
        }
        let generated = Curve25519.Signing.PrivateKey()
        try Credential.save(generated.rawRepresentation.base64EncodedString(), service: keyService)
        return generated
    }

    func prepare() {
        do {
            let url = try directory()
            let pub = try key().publicKey.rawRepresentation
            publicKeyHex = pub.map { String(format: "%02x", $0) }.joined()
            publicKeyFingerprint = SHA256.hash(data: pub).map { String(format: "%02x", $0) }.joined()
            try pub.write(to: url.appendingPathComponent("public.key"),
                          options: .atomic)
            let historyURL = url.appendingPathComponent("played.json")
            if FileManager.default.fileExists(atPath: historyURL.path) {
                history = try JSONDecoder().decode([RelayResult].self, from: Data(contentsOf: historyURL))
            }
        } catch {
            status = "No se pudo abrir el laboratorio"
        }
    }

    func receiveDictation(_ transcript: String) async {
        guard !confirming else { return }
        if let until = pendingUntil {
            let response = transcript.lowercased().trimmingCharacters(in: .punctuationCharacters)
            if response == "cancela" || Date() >= until {
                cancel()
                status = "Confirmación cancelada o vencida"
                return
            }
            if response == "sí, confirma" || response == "confirma el envío" {
                await confirm()
                return
            }
        }
        let aliases = ["maus": "MAUS", "mouse": "MAUS", "mause": "MAUS",
                       "alpha": "ALPHA", "alfa": "ALPHA", "beta": "BETA",
                       "codex": "CODEX", "códex": "CODEX"]
        let expression = try! NSRegularExpression(
            pattern: #"^\s*jarvis[\s,;:.!?¡¿-]+dile\s+(?:a\s+(\S+)\s+)?(?:que\s+)?(.+?)\s*$"#,
            options: .caseInsensitive)
        guard transcript.unicodeScalars.count <= 1000,
              !transcript.unicodeScalars.contains(where: {
                  $0.value < 32 || [133, 8232, 8233].contains($0.value)
              }) else {
            status = "Di «Jarvis, dile a [destinatario] que…»"
            return
        }
        let recipient: String
        let body: String
        if let match = expression.firstMatch(in: transcript, range: NSRange(transcript.startIndex..., in: transcript)),
           let bodyRange = Range(match.range(at: 2), in: transcript),
           !transcript[bodyRange].trimmingCharacters(in: .whitespaces).isEmpty {
            if let nameRange = Range(match.range(at: 1), in: transcript) {
                guard let known = aliases[transcript[nameRange].lowercased()] else {
                    status = "¿A quién quieres enviar el mensaje? Repite la orden con el nombre."
                    return
                }
                recipient = known
            } else {
                recipient = "MAUS"
            }
            body = String(transcript[bodyRange])
        } else if let parsed = Self.tolerantParse(transcript) {
            recipient = parsed.recipient
            body = parsed.body
        } else {
            status = "Di «Jarvis, dile a [destinatario] que…»"
            return
        }
        let foldedBody = body.lowercased()
            .folding(options: .diacriticInsensitive, locale: Locale(identifier: "es_MX"))
        if foldedBody.range(of: #"^(?:cual es|informa) el (?:estado|avance)(?: actual)?[?.]?$"#,
                            options: .regularExpression) != nil {
            cancel()
            stage(transcript, recipient, body, confirmed: false)
        } else {
            pending = (transcript, recipient, body)
            pendingUntil = Date().addingTimeInterval(30)
            status = "¿Confirmas el envío a \(recipient)?"
        }
    }

    func cancel() {
        pending = nil
        pendingUntil = nil
        status = "Envío cancelado"
    }

    func expireConfirmation() {
        if let until = pendingUntil, Date() >= until {
            cancel()
            status = "La confirmación venció. Vuelve a dictar la orden."
        }
    }

    func confirm() async {
        guard !confirming, let draft = pending, let deadline = pendingUntil, Date() < deadline else {
            cancel()
            return
        }
        confirming = true
        defer { confirming = false }
        let auth = LAContext()
        guard (try? await auth.evaluatePolicy(.deviceOwnerAuthentication,
                                               localizedReason: "Confirmar el relevo de JARVIS")) == true,
              pendingUntil == deadline, Date() < deadline else {
            cancel()
            status = "Confirmación vencida o no autenticada"
            return
        }
        cancel()
        stage(draft.transcript, draft.recipient, draft.body, confirmed: true)
    }

    private func stage(_ transcript: String, _ recipient: String, _ body: String, confirmed: Bool) {
        let id = UUID().uuidString.lowercased()
        let now = Int(Date().timeIntervalSince1970)
        var message: [String: Any] = [
            "protocol": wire, "type": "VOICE_RELAY", "message_id": id, "device_id": device,
            "key_id": Credential.device, "created_at": now, "expires_at": now + 300,
            "nonce": UUID().uuidString.lowercased(), "recipient": recipient, "supervisor": "MAUS",
            "locale": "es-MX", "transcript": transcript, "body": body, "signature_alg": "Ed25519",
            "confirmation": ["required": confirmed, "confirmed": confirmed,
                             "confirmed_at": confirmed ? now as Any : NSNull()] as [String: Any]
        ]
        do {
            let payload = try Self.canonical(message)
            message["signature"] = try key().signature(for: payload).base64EncodedString()
            let path = try directory().appendingPathComponent("relay-\(id).json")
            try Self.canonical(message).write(to: path, options: .atomic)
            status = "Relevo para \(recipient) guardado en el laboratorio"
        } catch {
            status = "No se pudo guardar el relevo"
        }
    }

    // Interna (no privada) para que la batería de vectores cruzados Swift↔Python
    // del workflow pueda ejercer exactamente este código. nonisolated: es una
    // función pura del valor de entrada, sin estado del actor.
    nonisolated static func canonical(_ value: Any) throws -> Data {
        if let object = value as? [String: Any] {
            var fields: [String] = []
            for name in object.keys.sorted() {
                let nameJSON = try canonical(name)
                let valueJSON = try canonical(object[name]!)
                fields.append(String(decoding: nameJSON, as: UTF8.self) + ":" +
                              String(decoding: valueJSON, as: UTF8.self))
            }
            return Data(("{" + fields.joined(separator: ",") + "}").utf8)
        }
        return try JSONSerialization.data(withJSONObject: value,
                                          options: [.fragmentsAllowed, .withoutEscapingSlashes])
    }

    func next() throws -> RelayResult? {
        let url = try directory().appendingPathComponent("inbox.json")
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let rows = try JSONDecoder().decode([RelayResult].self, from: Data(contentsOf: url))
        for row in rows {
            guard row.`protocol` == wire, row.type == "VOICE_RESULT", row.locale == "es-MX",
                  row.device_id == device, row.mission_id == "JARVIS-VOICE-" + row.message_id,
                  UUID(uuidString: row.id) != nil, row.sequence > 0,
                  ["MAUS", "ALPHA", "BETA", "CODEX"].contains(row.sender),
                  !row.voice_line.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  row.voice_line.unicodeScalars.count <= 180,
                  !row.voice_line.unicodeScalars.contains(where: CharacterSet.newlines.contains)
            else { throw AgentError.response }
        }
        return rows.sorted { $0.sequence < $1.sequence }.first { row in
            !history.contains { $0.id == row.id }
        }
    }

    /// Archivo MP3 local (voz neuronal) ya descargado para esta respuesta.
    func localAudio(for row: RelayResult) -> URL? {
        guard row.audio_path != nil, let dir = try? directory() else { return nil }
        let file = dir.appendingPathComponent("audio-" + row.delivery_id + ".mp3")
        return FileManager.default.fileExists(atPath: file.path) ? file : nil
    }

    func finish(_ row: RelayResult) {
        guard !history.contains(where: { $0.id == row.id }) else { return }
        do {
            let updated = history + [row]
            let url = try directory().appendingPathComponent("played.json")
            try JSONEncoder().encode(updated).write(to: url, options: .atomic)
            history = updated
        } catch {
            status = "El recibo quedó pendiente"
        }
    }
}

// MARK: - Transporte real del relevo
// El laboratorio intercambiaba los archivos por una carpeta compartida; el
// canal real mueve los mismos bytes por el gateway JDB-1: sube cada
// relay-<id>.json firmado, baja el inbox.json de respuestas y reporta las
// entregas ya reproducidas. Ni la firma ni la llave cambian.
extension RelayLab {
    func syncTransport(gateway: Gateway) async {
        guard let dir = try? directory() else { return }
        let stateURL = dir.appendingPathComponent("transport.json")
        var uploaded = Set<String>()
        var reported = Set<String>()
        if let data = try? Data(contentsOf: stateURL),
           let state = try? JSONDecoder().decode([String: [String]].self, from: data) {
            uploaded = Set(state["uploaded"] ?? [])
            reported = Set(state["reported"] ?? [])
        }
        var changed = false
        let files = (try? FileManager.default.contentsOfDirectory(
            at: dir, includingPropertiesForKeys: nil)) ?? []
        for file in files.sorted(by: { $0.lastPathComponent < $1.lastPathComponent })
        where file.lastPathComponent.hasPrefix("relay-") && file.pathExtension == "json" {
            let mid = file.deletingPathExtension().lastPathComponent
                .replacingOccurrences(of: "relay-", with: "")
            guard !uploaded.contains(mid), let data = try? Data(contentsOf: file) else { continue }
            if await gateway.uploadRelay(data) {
                uploaded.insert(mid)
                changed = true
                status = "Relevo enviado al gateway"
            }
        }
        if let data = await gateway.fetchRelayInbox() {
            try? data.write(to: dir.appendingPathComponent("inbox.json"), options: .atomic)
            if let rows = try? JSONDecoder().decode([RelayResult].self, from: data) {
                for row in rows {
                    guard let path = row.audio_path else { continue }
                    let file = dir.appendingPathComponent("audio-" + row.delivery_id + ".mp3")
                    if !FileManager.default.fileExists(atPath: file.path),
                       let audio = await gateway.fetchRelayAudio(path) {
                        try? audio.write(to: file, options: .atomic)
                    }
                }
            }
        }
        for row in history where !reported.contains(row.delivery_id) {
            if await gateway.reportRelayPlayed(row.delivery_id) {
                reported.insert(row.delivery_id)
                changed = true
            }
        }
        if changed, let data = try? JSONEncoder().encode(
            ["uploaded": Array(uploaded).sorted(), "reported": Array(reported).sorted()]) {
            try? data.write(to: stateURL, options: .atomic)
        }
    }
}
