import AVFoundation
import OSLog
import Speech
import SwiftUI

@MainActor
final class VoiceController: NSObject, ObservableObject, AVSpeechSynthesizerDelegate, AVAudioPlayerDelegate {
    @Published private(set) var status = "Completado"
    @Published private(set) var transcript = ""
    @Published private(set) var reply: VoiceReply?
    @Published private(set) var sessionOpen = false
    @Published private(set) var canSend = false
    @Published private(set) var talking = false
    @Published private(set) var listening = false

    private let timingLog = Logger(subsystem: "com.jarvis", category: "voice-polling")
    private let recognizer = SFSpeechRecognizer(locale: Locale(identifier: "es-MX"))
    private let engine = AVAudioEngine()
    private let synthesizer = AVSpeechSynthesizer()
    private var utterance: AVSpeechUtterance?
    private var audioPlayer: AVAudioPlayer?
    private var speechCompletionStatus = "Completado"
    private var playbackCompletion: (() -> Void)?
    private(set) var fullDictation = ""
    private var recognition: SFSpeechRecognitionTask?
    private var audioRequest: SFSpeechAudioBufferRecognitionRequest?
    private var work: Task<Void, Never>?
    private var timer: Task<Void, Never>?
    private var silence: Task<Void, Never>?
    private var pendingCommandID: String?
    private var generation = UUID()
    private var sessionID = UUID()
    private var hasTap = false
    private var wakeOnly = false
    private var awaitingResult = false
    private static let uncertaintyKey = "voiceUnconfirmedQueriesV1"
    private var uncertainTranscripts = Set(
        UserDefaults.standard.stringArray(forKey: VoiceController.uncertaintyKey) ?? []
    ) {
        didSet {
            UserDefaults.standard.set(Array(uncertainTranscripts), forKey: Self.uncertaintyKey)
        }
    }

    override init() {
        super.init()
        synthesizer.delegate = self
    }

    func listen(wake: Bool) {
        guard !awaitingResult, !talking else { return }
        resetWork()
        if !sessionOpen { sessionID = UUID() }
        sessionOpen = true
        transcript = ""
        reply = nil
        wakeOnly = wake
        status = "Pide permiso"
        let attempt = generation
        work = Task {
            let speech: SFSpeechRecognizerAuthorizationStatus = await withCheckedContinuation { continuation in
                SFSpeechRecognizer.requestAuthorization { continuation.resume(returning: $0) }
            }
            guard generation == attempt, !Task.isCancelled else { return }
            guard speech == .authorized else {
                close(message: "Permiso de reconocimiento requerido")
                return
            }
            let microphone: Bool = await withCheckedContinuation { continuation in
                AVAudioSession.sharedInstance().requestRecordPermission {
                    continuation.resume(returning: $0)
                }
            }
            guard generation == attempt, !Task.isCancelled else { return }
            guard microphone else {
                close(message: "Permiso de micrófono requerido")
                return
            }
            guard let recognizer, recognizer.isAvailable, recognizer.supportsOnDeviceRecognition else {
                close(message: "Reconocimiento local es-MX no disponible")
                return
            }
            do {
                try beginRecognition(recognizer, attempt: attempt)
            } catch {
                close(message: "No se pudo iniciar el micrófono")
            }
        }
    }

    private func beginRecognition(_ recognizer: SFSpeechRecognizer, attempt: UUID) throws {
        let audio = AVAudioSession.sharedInstance()
        try audio.setCategory(.record, mode: .measurement)
        try audio.setActive(true)
        let input = engine.inputNode
        let format = input.outputFormat(forBus: 0)
        guard format.sampleRate > 0, format.channelCount > 0 else { throw AgentError.response }
        let request = SFSpeechAudioBufferRecognitionRequest()
        request.requiresOnDeviceRecognition = true
        request.shouldReportPartialResults = true
        audioRequest = request
        input.installTap(onBus: 0, bufferSize: 1024, format: format) { buffer, _ in
            request.append(buffer)
        }
        hasTap = true
        recognition = recognizer.recognitionTask(with: request) { [weak self] result, error in
            let text = result?.bestTranscription.formattedString
            let final = result?.isFinal == true
            let failed = error != nil
            Task { @MainActor in
                self?.receive(text, final: final, failed: failed, attempt: attempt)
            }
        }
        engine.prepare()
        try engine.start()
        listening = true
        status = wakeOnly ? "Escuchando «JARVIS»" : "Escuchando"
        timer = Task {
            do { try await Task.sleep(nanoseconds: 20_000_000_000) } catch { return }
            guard generation == attempt else { return }
            close(message: "Terminó el tiempo de escucha")
        }
    }

    private func receive(_ text: String?, final: Bool, failed: Bool, attempt: UUID) {
        guard generation == attempt else { return }
        if let text {
            fullDictation = text
            if wakeOnly {
                guard let prefix = text.range(
                    of: #"^\s*jarvis\b[\s,;:.!?¡¿-]*"#,
                    options: [.regularExpression, .caseInsensitive]
                ) else {
                    transcript = ""
                    silence?.cancel()
                    if final || failed { close(message: "No se detectó «JARVIS»") }
                    return
                }
                transcript = String(text[prefix.upperBound...])
            } else {
                transcript = text
            }
            silence?.cancel()
            if !final && !failed {
                silence = Task {
                    do { try await Task.sleep(nanoseconds: 1_500_000_000) } catch { return }
                    guard generation == attempt else { return }
                    finishUtterance()
                }
            }
        }
        if final || failed {
            if failed && transcript.isEmpty {
                close(message: "Se interrumpió el reconocimiento")
            } else {
                finishUtterance()
            }
        }
    }

    private func finishUtterance() {
        if wakeOnly && transcript.isEmpty {
            listen(wake: false)
        } else {
            finishDictation()
        }
    }

    func finishDictation() {
        guard hasTap else { return }
        resetWork()
        transcript = transcript.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !transcript.isEmpty else {
            close(message: "No se reconoció una consulta")
            return
        }
        canSend = true
        status = "Revisa el texto antes de enviarlo"
        expireSession(message: "Terminó el tiempo para enviar")
    }

    func send(using agent: Agent, address: String) {
        guard canSend, !awaitingResult else { return }
        let normalized = transcript.folding(options: [.caseInsensitive, .diacriticInsensitive],
                                            locale: Locale(identifier: "es-MX"))
            .split(whereSeparator: { !$0.isLetter && !$0.isNumber }).joined(separator: " ")
        guard !normalized.isEmpty, transcript.unicodeScalars.count <= 1000 else {
            close(message: "Consulta vacía o demasiado larga")
            return
        }
        let key = SignedDelivery.digest(Data(normalized.utf8))
        guard !uncertainTranscripts.contains(key) else {
            close(message: "La consulta anterior sigue sin confirmación")
            return
        }
        resetWork()
        let attempt = generation
        let now = Int(Date().timeIntervalSince1970)
        let commandID = UUID().uuidString.lowercased()
        let query = VoiceQuery(command_id: commandID, issued_at: now, expires_at: now + 120,
                               payload: .init(session_id: sessionID.uuidString.lowercased(),
                                              transcript: transcript))
        pendingCommandID = commandID
        transcript = ""
        status = "Enviando consulta"
        awaitingResult = true
        let deadline = DispatchTime.now() + .seconds(30)
        timer = Task {
            do { try await Task.sleep(nanoseconds: 30_000_000_000) } catch { return }
            guard generation == attempt, pendingCommandID == commandID else { return }
            let message = "Aviso local: no se pudo confirmar el resultado de la consulta."
            close(message: message)
            speak(message, completionStatus: message)
        }
        work = Task {
            do {
                let gateway = try agent.voiceGateway(address: address)
                uncertainTranscripts.insert(key)
                let dispatch = try await gateway.dispatchVoice(query)
                guard generation == attempt, !Task.isCancelled else { return }
                switch dispatch {
                case .accepted:
                    status = "Consulta recibida. Esperando resultado."
                case .unknown:
                    status = "Verificando si se recibió la consulta"
                case .rejected(let code):
                    uncertainTranscripts.remove(key)
                    close(message: code == 409 ? "Conflicto de identificador de consulta" :
                          "El gateway rechazó la consulta (HTTP \(code))")
                    return
                }

                while generation == attempt, !Task.isCancelled, DispatchTime.now() < deadline {
                    let readStarted = DispatchTime.now().uptimeNanoseconds
                    let nextRead = readStarted + 400_000_000
                    let verified: VerifiedVoiceRead?
                    do {
                        verified = try await gateway.readVoice(commandID)
                    } catch AgentError.unverifiedVoice {
                        guard generation == attempt, !Task.isCancelled else { return }
                        close(message: "Aviso local: No pude verificar la autenticidad de la respuesta")
                        return
                    } catch {
                        verified = nil
                    }
                    guard generation == attempt, pendingCommandID == commandID,
                          !Task.isCancelled, DispatchTime.now() < deadline else { return }
                    switch verified?.accept(for: &pendingCommandID) {
                    case .done(let result)?:
                        timer?.cancel()
                        awaitingResult = false
                        uncertainTranscripts.remove(key)
                        reply = result
                        status = "Completado"
                        expireSession(message: "Terminó la sesión de voz")
                        if !result.speech_text.isEmpty { speak(result.speech_text) }
                        return
                    case .expired?:
                        uncertainTranscripts.remove(key)
                        close(message: "Estado verificado: la consulta expiró antes de recibir un resultado")
                        return
                    case .pending?:
                        status = "Consulta recibida. Esperando resultado."
                    case nil:
                        break
                    }
                    let now = DispatchTime.now().uptimeNanoseconds
                    if now - readStarted > 500_000_000 {
                        timingLog.warning("La lectura de voz excedió 500 ms")
                    }
                    if now < nextRead {
                        try await Task.sleep(nanoseconds: nextRead - now)
                    }
                }
            } catch {
                guard generation == attempt, !Task.isCancelled else { return }
                close(message: "No se pudo iniciar la consulta")
            }
        }
    }

    func testVoice() {
        guard !awaitingResult, !talking else { return }
        close()
        speak("Hola, soy JARVIS. Esta es una prueba de voz.")
    }

    private func speak(_ text: String, completionStatus: String = "Completado") {
        guard let voice = AVSpeechSynthesisVoice(language: "es-MX") else {
            status = "Voz es-MX no disponible"
            return
        }
        do {
            let audio = AVAudioSession.sharedInstance()
            try audio.setCategory(.playback, mode: .spokenAudio)
            try audio.setActive(true)
        } catch {
            status = "No se pudo iniciar la voz"
            return
        }
        let item = AVSpeechUtterance(string: text)
        item.voice = voice
        speechCompletionStatus = completionStatus
        utterance = item
        talking = true
        status = completionStatus == "Completado" ? "Hablando" : completionStatus
        synthesizer.speak(item)
    }

    /// Reproduce la respuesta como audio neuronal (MP3 descargado del
    /// gateway). Si el archivo no se puede reproducir, cae a la voz del
    /// sistema con el mismo texto.
    func playRelayAudio(file url: URL, fallback text: String, finished: @escaping () -> Void) {
        guard !listening, !talking, !awaitingResult else { return }
        do {
            let audio = AVAudioSession.sharedInstance()
            try audio.setCategory(.playback, mode: .spokenAudio)
            try audio.setActive(true)
            let player = try AVAudioPlayer(contentsOf: url)
            player.delegate = self
            audioPlayer = player
            talking = true
            status = "Hablando"
            playbackCompletion = finished
            player.play()
        } catch {
            speak(text)
            if talking { playbackCompletion = finished }
        }
    }

    nonisolated func audioPlayerDidFinishPlaying(_ player: AVAudioPlayer, successfully flag: Bool) {
        Task { @MainActor in
            guard self.audioPlayer === player else { return }
            self.audioPlayer = nil
            self.talking = false
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
            self.status = "Completado"
            let completed = self.playbackCompletion
            self.playbackCompletion = nil
            completed?()
        }
    }

    func playRelay(_ text: String, finished: @escaping () -> Void) {
        guard !listening, !talking, !awaitingResult else { return }
        speak(text)
        if talking { playbackCompletion = finished }
    }

    nonisolated func speechSynthesizer(_ synthesizer: AVSpeechSynthesizer,
                                     didFinish utterance: AVSpeechUtterance) {
        let identity = ObjectIdentifier(utterance)
        Task { @MainActor in
            guard let current = self.utterance, ObjectIdentifier(current) == identity else { return }
            talking = false
            self.utterance = nil
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
            status = self.speechCompletionStatus
            let completed = self.playbackCompletion
            self.playbackCompletion = nil
            completed?()
        }
    }

    func close(message: String = "Completado") {
        resetWork()
        playbackCompletion = nil
        fullDictation = ""
        utterance = nil
        synthesizer.stopSpeaking(at: .immediate)
        audioPlayer?.stop()
        audioPlayer = nil
        talking = false
        awaitingResult = false
        sessionOpen = false
        transcript = ""
        reply = nil
        status = message
    }

    private func expireSession(message: String) {
        let attempt = generation
        timer = Task {
            do { try await Task.sleep(nanoseconds: 60_000_000_000) } catch { return }
            guard generation == attempt else { return }
            close(message: message)
        }
    }

    private func resetWork() {
        generation = UUID()
        work?.cancel()
        timer?.cancel()
        silence?.cancel()
        pendingCommandID = nil
        canSend = false
        listening = false
        if hasTap {
            engine.stop()
            engine.inputNode.removeTap(onBus: 0)
            hasTap = false
        }
        audioRequest?.endAudio()
        recognition?.cancel()
        audioRequest = nil
        recognition = nil
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
    }
}
