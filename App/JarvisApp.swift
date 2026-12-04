import AVFoundation
import Foundation
import SwiftUI

@main
@MainActor
struct JarvisApp: App {
    var body: some Scene {
        WindowGroup {
            StatusView()
        }
    }

    @MainActor
    struct StatusView: View {
        @StateObject private var agent = Agent()
        @StateObject private var voice = VoiceController()
        @StateObject private var relay = RelayLab()
        @Environment(\.scenePhase) private var scenePhase
        @AppStorage("gatewayURL") private var address = ""
        // L-01: la INTENCIÓN de sondeo persiste entre cierres forzados y reinicios.
        @AppStorage("pollingEnabled") private var enabled = false
        @State private var credential = ""
        @State private var signingKey = ""
        @State private var credentialStatus = ""
        @State private var stopNotice = ""
        @State private var lastRelaySync = Date.distantPast
        private var foreground: Bool { scenePhase == .active }

        var body: some View {
            NavigationView {
                Form {
                    Section(header: Text("Voz")) {
                        Text(voice.status)
                        if !voice.transcript.isEmpty { Text(voice.transcript) }
                        if let reply = voice.reply {
                            Text(reply.display_text)
                            Text("Acción: " + reply.action_status)
                            ForEach(reply.evidence_refs.indices, id: \.self) { index in
                                Text(reply.evidence_refs[index])
                            }
                        }
                        if voice.listening {
                            Button("Terminar dictado") { voice.finishDictation() }
                        } else if voice.canSend {
                            Button("Enviar consulta") { voice.send(using: agent, address: address) }
                                .disabled(!foreground || !enabled)
                        } else {
                            Button(voice.sessionOpen ? "Dictar siguiente turno" : "Pulsar micrófono") {
                                voice.listen(wake: false)
                            }
                            .disabled(!foreground || voice.talking)
                            Button("Escuchar «JARVIS»") { voice.listen(wake: true) }
                                .disabled(!foreground || voice.talking)
                        }
                        if voice.sessionOpen {
                            Button("Cerrar sesión de voz") { voice.close() }
                        } else {
                            Button("Probar voz es-MX") { voice.testVoice() }
                                .disabled(!foreground || voice.talking)
                        }
                    }
                    Section(header: Text("Relevo a la cuadrilla")) {
                        if !relay.status.isEmpty { Text(relay.status) }
                        if !relay.publicKeyHex.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Llave pública del dispositivo")
                                    .font(.caption).foregroundStyle(.secondary)
                                Text(relay.publicKeyFingerprint)
                                    .font(.system(.caption2, design: .monospaced))
                                    .textSelection(.enabled)
                                Text(relay.publicKeyHex)
                                    .font(.system(.caption2, design: .monospaced))
                                    .textSelection(.enabled)
                            }
                        }
                        if let deadline = relay.pendingUntil {
                            if Date() < deadline {
                                Button("Confirmar envío") { Task { await relay.confirm() } }
                            }
                            Button("Cancelar") { relay.cancel() }
                        }
                        ForEach(relay.history) { row in
                            Button("Volver a escuchar a \(row.sender)") {
                                voice.playRelay("\(row.sender) responde: \(row.voice_line)") {}
                            }
                            .disabled(voice.talking || voice.listening)
                        }
                    }
                    Section(header: Text("Dispositivo")) {
                        Text(Credential.device)
                        Text(!enabled ? "Sondeo detenido" : (foreground ? agent.status : "Sondeo pausado (segundo plano); se reanuda al volver"))
                        if !stopNotice.isEmpty { Text(stopNotice) }
                    }
                    Section(header: Text("Gateway")) {
                        TextField("URL HTTPS del gateway", text: $address)
                            .keyboardType(.URL)
                            .textContentType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .disabled(enabled)
                        SecureField("Credencial del dispositivo", text: $credential)
                            .textInputAutocapitalization(.never)
                            .disabled(enabled)
                        Button("Guardar credencial") {
                            defer { credential = "" }
                            do {
                                try Credential.save(credential)
                                credentialStatus = "Credencial guardada en Keychain"
                            } catch {
                                credentialStatus = "Error al guardar la credencial"
                            }
                        }
                        .disabled(enabled || credential.isEmpty)
                        TextField("Ed25519 public key (Base64)", text: $signingKey)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .disabled(enabled)
                        Button("Guardar clave pública") {
                            defer { signingKey = "" }
                            guard let key = Data(base64Encoded: signingKey), key.count == 32 else {
                                credentialStatus = "La clave debe contener 32 bytes en Base64"
                                return
                            }
                            do {
                                try Credential.save(signingKey, service: Credential.signingService)
                                credentialStatus = "Clave pública guardada en Keychain"
                            } catch {
                                credentialStatus = "Error al guardar la clave"
                            }
                        }
                        .disabled(enabled || signingKey.isEmpty)
                        if !credentialStatus.isEmpty { Text(credentialStatus) }
                        Toggle("Sondear gateway", isOn: $enabled)
                            .disabled(address.isEmpty)
                            .onChange(of: enabled) { _ in stopNotice = "" }
                    }
                }
                .navigationTitle("JARVIS Device Agent")
            }
            .navigationViewStyle(.stack)
            .onChange(of: scenePhase) { phase in
                if phase == .background || (phase == .inactive && (voice.listening || voice.talking)) {
                    voice.close()
                }
            }
            .onChange(of: enabled) { isEnabled in
                if !isEnabled { voice.close() }
            }
            // Relevo JARVIS-VOICE-v1: un dictado con la gramática «Jarvis, dile a…»
            // se aparta del flujo de consulta y entra al relevo firmado.
            .onChange(of: voice.canSend) { ready in
                guard ready, RelayLab.isTrigger(voice.fullDictation) else { return }
                let text = voice.fullDictation
                voice.close()
                Task { await relay.receiveDictation(text) }
            }
            // Bucle del relevo en primer plano: prepara la llave del dispositivo,
            // vence confirmaciones y reproduce las respuestas de la cuadrilla.
            .task(id: foreground) {
                guard foreground else { return }
                relay.prepare()
                while !Task.isCancelled {
                    relay.expireConfirmation()
                    if !voice.talking, !voice.listening, relay.pendingUntil == nil,
                       let row = try? relay.next() {
                        let spoken = "\(row.sender) responde: \(row.voice_line)"
                        if let file = relay.localAudio(for: row) {
                            voice.playRelayAudio(file: file, fallback: spoken) {
                                relay.finish(row)
                            }
                        } else {
                            voice.playRelay(spoken) {
                                relay.finish(row)
                            }
                        }
                    }
                    // Transporte del relevo por el gateway: sube las órdenes
                    // firmadas y baja las respuestas, a lo sumo cada 4 s.
                    if enabled, Date().timeIntervalSince(lastRelaySync) >= 4,
                       let gateway = try? agent.voiceGateway(address: address) {
                        lastRelaySync = Date()
                        await relay.syncTransport(gateway: gateway)
                    }
                    do { try await Task.sleep(nanoseconds: 1_000_000_000) }
                    catch { return }
                }
            }
            .onReceive(NotificationCenter.default.publisher(for: AVAudioSession.interruptionNotification)) { event in
                if let type = event.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt,
                   type == AVAudioSession.InterruptionType.began.rawValue {
                    voice.close(message: "Audio interrumpido")
                }
            }
            // Sondeo SOLO en primer plano. Al abrir (o volver a .active) con la intención guardada, reanuda solo.
            .task(id: enabled && foreground) {
                guard enabled && foreground else { return }
                await agent.run(address: address)
                if !Task.isCancelled {
                    // run() solo regresa sin cancelación ante configuración inválida: se apaga la intención y SE AVISA.
                    stopNotice = "Sondeo detenido: " + agent.status
                    enabled = false
                }
            }
        }
    }
}
