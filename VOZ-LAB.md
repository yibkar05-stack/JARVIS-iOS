# JARVIS VOZ v1.0

Fuente de partida verificada con las 19 entradas de MANIFIESTO.sha256. MAUS identificó el árbol como BUILD-003, commit `8c65d88`. La evidencia de vectores incluida pertenece a BUILD-003. `SHA256SUMS` cubre los archivos de esta entrega.

## Uso del cliente

«Probar voz es-MX» reproduce una frase local. Para dictar, pulsa el micrófono o activa «Escuchar «JARVIS»». En este último modo puedes decir el nombre y esperar el segundo dictado, o seguir con la consulta en la misma frase. El dictado usa Speech con reconocimiento local obligatorio y expira a los 20 segundos. Revisa el texto antes de pulsar «Enviar consulta». Cada siguiente turno conserva el UUID de la sesión hasta que se cierre o expire. La captura se detiene antes de enviar o sintetizar, y la sesión se cierra al pasar al fondo o al interrumpirse la sesión de audio.

## Integración pendiente con MAUS

- Ruta propuesta `POST /voice-query` en el gateway vigente, con HTTPS, Bearer y X-Device-ID de BUILD-003. Reutiliza la sesión efímera que rechaza redirecciones. La respuesta se recibe en el mismo POST mediante HTTP 200 y el cliente comprueba el UUID y la vigencia. Se proponen referencias de evidencia como arreglo de cadenas. Los tiempos son enteros Unix y la consulta vence a los 120 segundos.
- El cliente muestra un aviso a los 8 segundos y deja de esperar a los 30 segundos. El adaptador puede haber recibido o seguir procesando la consulta. No hay reenvío en el cliente. Sí se necesita deduplicación por request_id y registro de recepción en el gateway. Mientras el proceso del cliente siga abierto, se bloquea repetir el texto normalizado de una consulta con resultado incierto.
- El cliente muestra display_text, action_status y evidence_refs. Recibe speech_text y sintetiza una frase local de aviso. La lectura de la respuesta completa en voz, la convocatoria con autorización y evidencia, el ACK independiente y el flujo asíncrono requieren integración y validación con el adaptador. No se modificó el canal firmado de comandos entrantes. Siri y Atajos quedan pendientes de evaluación.

## Validación del laboratorio pendiente

En macOS con Xcode, ejecutar los vectores, el arnés de cliente existente y `bash scripts/build-unsigned.sh`. Para instalar, usar el certificado vigente indicado en la orden. Verificar en el iPhone la disponibilidad local de Speech es-MX, la inteligibilidad de la síntesis y los permisos concedidos y denegados. Probar dictado, activación, dos turnos correlacionados, interrupciones, pérdida de red, bloqueo de pantalla, expiración, IDs incorrectos y duplicación. Medir ACK y latencia p50/p95 con MAUS, repetir los cuatro comandos BUILD-003 y realizar la demostración inalámbrica. V07 y V08 corresponden a BETA y MAUS.
