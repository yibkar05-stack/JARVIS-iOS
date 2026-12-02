# JARVIS-VOZ-004-C3-FIRMA

Continuación de VOZ-003 sobre la estructura de VOZ-002. Se cotejaron las sumas de todos los archivos enumerados en los manifiestos de VOZ-003, VOZ-002-GW y VOZ-004-C3. Esta adenda prevalece para las lecturas VOICE_QUERY sobre las notas históricas del paquete.

## Contrato de lectura

Para un VOICE_QUERY aceptado, `GET /commands/{id}` devuelve HTTP 200 al dispositivo originador, con el cuerpo JSON que contiene `version` (1), `device_id`, `command_id`, `status`, `result`, `issued_at` y `expires_at`. El gateway firma los bytes exactos con la clave Ed25519 de `/task` y el prefijo UTF-8 `JDB-1/VOICE_QUERY/GET-RESPONSE/v1\n` (el último carácter es LF). Envía la firma en Base64 en `X-Jarvis-Ed25519`. El gateway firma también los estados intermedios y EXPIRED. La vigencia de cada lectura es de 15 s, con límite superior exclusivo, y se emite con la hora del gateway. La aceptación requiere relojes sincronizados.

El cliente verifica con la clave pública configurada para `/task` antes de decodificar el contenido de la lectura. Valida versión, destinatario, UUID esperado, vigencia y coherencia del estado y el resultado. El POST solo informa recepción. El controlador consume el UUID pendiente antes de publicar o hablar un DONE verificado. Un fallo de autenticidad cierra el sondeo y muestra un aviso local fijo. Un EXPIRED verificado cierra el sondeo y muestra el estado autenticado.

El presupuesto de sondeo de 30 s limita la espera del cliente. El TTL de 120 s corresponde al comando y el gateway conserva la ejecución ya reconocida por el cerebro. Si el estado sigue sin confirmarse, la app bloquea volver a enviar el mismo texto normalizado incluso después de reabrirla en la misma instalación. Conserva una huella local de la frase y mantiene el bloqueo al finalizar la espera. La versión entregada solo despeja el bloqueo al observar un rechazo concluyente o un estado terminal firmado durante el flujo activo. Una operación que sigue incierta al terminar el sondeo requiere reconciliación posterior fuera de este flujo.

## Cambios por archivo

| Archivo | Cambio |
| --- | --- |
| `App/Agent.swift` | Verificador Ed25519 sobre el cuerpo crudo, validación del sobre y consumo del estado terminal ligado al UUID activo. El POST se decodifica solo como acuse. |
| `App/VoiceController.swift` | Publicación y voz condicionadas al verificador. Avisos locales etiquetados y protección frente a reenvío de la frase incierta dentro de la misma instalación. |
| `jdb1/gateway_jdb1_voicequery.py` | Prototipo integrado. Firma con la clave de `/task` y dominio de lectura de voz. Restringe `/ack` y `/result` del dispositivo a sus comandos ejecutables. |
| `jdb1/gateway_jdb1.py` | Gateway base incluido para comparación de regresión. |
| `jdb1/test_voicequery.py` | Valida las lecturas firmadas, los estados, la integridad y el aislamiento de dominios con una base SQLite temporal local. Compara la respuesta de `/task` con el gateway base. |
| `Tests/ClientTests/main.swift` | Añade comprobaciones de C3 contra el verificador real y el consumo único de la autorización. Conserva el arnés BUILD-003. |
| `C3-ENTREGA.md`, `evidencia-c3.txt`, `SHA256SUMS` | Contrato, evidencia y huellas del paquete. |

## Verificación

Desde `JARVIS-iOS-VOZ`, ejecutar `python3 -B jdb1/test_voicequery.py` y `python3 -B verify_jdb1.py`. Ambas pruebas pasaron en Windows con Python 3.15 y cryptography 50.0.2, con material sintético y sin abrir conexiones. La regresión local de `/task` es PASS para la igualdad de bytes y firma con el gateway base.

El arnés de `Tests/ClientTests/main.swift` se compila con el `App/Agent.swift` real mediante el paso de iOS Simulator de `.github/workflows/verify-vectors.yml`. Este entorno carece de Swift y Xcode. Quedan pendientes la compilación iOS, los resultados del arnés Swift y BUILD-003 en simulador. La autorización probada por el arnés no mide la salida física de audio. La presentación y reproducción en el iPhone, el aviso local, el reconocimiento es-MX, la latencia, la batería y la temperatura requieren el dispositivo de laboratorio.
