"""Pruebas del contrato VOICE_QUERY sobre gateway_jdb1_voicequery (dispatch en memoria,
reloj fijo, llaves sinteticas). Sin red, sin secretos reales."""
import base64
import json
import os
import tempfile
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
import gateway_jdb1_voicequery as gw
import gateway_jdb1 as legacy

NOW = [1_700_000_000]
AGENTS = {kid: os.urandom(32) for kid in ("codex", "beta", "alpha", "maus")}
DEVICE_KEY = os.urandom(32)
scratch = tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(__file__)))
store = os.path.join(scratch.name, "test.sqlite3")
SIGNING_SEED = os.urandom(32)
G = gw.Gateway(store, AGENTS, DEVICE_KEY, SIGNING_SEED, clock=lambda: NOW[0])

passed = []


def check(name, cond, extra=""):
    assert cond, f"FALLO: {name} {extra}"
    passed.append(name)
    print(f"OK  {name}")


def agent_headers(kid, method, path, body):
    stamp = str(NOW[0])
    nonce = os.urandom(16).hex()
    rid = os.urandom(16).hex()
    sig = gw.agent_signature(AGENTS[kid], kid, stamp, nonce, rid, method, path, body)
    return {"x-jarvis-key-id": kid, "x-jarvis-timestamp": stamp,
            "x-jarvis-nonce": nonce, "x-jarvis-request-id": rid,
            "x-jarvis-signature": sig}


def device_headers():
    return {"authorization": "Bearer " + DEVICE_KEY.hex(), "x-device-id": gw.DEVICE}


def envelope(origin, cap, payload, issued=None, ttl=120):
    issued = NOW[0] if issued is None else issued
    return {"protocol": "JDB-1", "device_id": gw.DEVICE, "command_id": str(uuid4()),
            "origin": origin, "capability": cap, "issued_at": issued,
            "expires_at": issued + ttl, "requires_approval": False, "payload": payload}


def post_agent(kid, obj, path="/commands"):
    body = gw.encode(obj)
    return G.dispatch("POST", path, agent_headers(kid, "POST", path, body), body)


def post_device(obj):
    body = gw.encode(obj)
    return G.dispatch("POST", "/commands", device_headers(), body)


def get_as_device(cid):
    status, payload = G.dispatch("GET", f"/commands/{cid}", device_headers(), b"")
    if status != 200:
        return status, payload
    raw, signature = payload
    G.signing_key.public_key().verify(base64.b64decode(signature, validate=True),
                                     b"JDB-1/VOICE_QUERY/GET-RESPONSE/v1\n" + raw)
    response = json.loads(raw)
    assert response["command_id"] == cid and response["device_id"] == gw.DEVICE
    assert response["version"] == 1 and response["issued_at"] == NOW[0]
    assert response["expires_at"] == NOW[0] + 15
    return status, response


def get_as_agent(kid, cid):
    path = f"/commands/{cid}"
    return G.dispatch("GET", path, agent_headers(kid, "GET", path, b""), b"")


VOICE_PAYLOAD = {"session_id": "sesion-1", "locale": "es-MX",
                 "transcript": "JARVIS, dime como van nuestros proyectos"}

# 1. El iPhone origina VOICE_QUERY con su identidad de dispositivo -> 201 QUEUED (ACK persistido)
voice = envelope("device", "VOICE_QUERY", dict(VOICE_PAYLOAD))
st, pl = post_device(voice)
check("01 device POST VOICE_QUERY -> 201 QUEUED", st == 201 and pl["status"] == "QUEUED", f"{st} {pl}")
VID = voice["command_id"]

# 2. Re-POST identico (respuesta perdida) -> 200 mismo estado, sin duplicar
st, pl = post_device(voice)
check("02 re-POST identico -> 200 QUEUED (idempotente)", st == 200 and pl["status"] == "QUEUED", f"{st} {pl}")

# 3. Mismo command_id, payload distinto -> 409 ID_CONFLICT
conflict = dict(voice)
conflict["payload"] = dict(VOICE_PAYLOAD, transcript="otra cosa distinta")
st, pl = post_device(conflict)
check("03 mismo id, distinto payload -> 409", st == 409, f"{st} {pl}")

# 4. La delegacion es SOLO VOICE_QUERY: el dispositivo no puede originar GET_STATUS
st, pl = post_device(envelope("device", "GET_STATUS", {}))
check("04 device POST GET_STATUS -> 422", st == 422, f"{st} {pl}")

# 5. Ningun agente HMAC puede originar VOICE_QUERY
st, pl = post_agent("alpha", envelope("alpha", "VOICE_QUERY", dict(VOICE_PAYLOAD)))
check("05 agente POST VOICE_QUERY -> 422", st == 422, f"{st} {pl}")

# 6. Payloads invalidos -> 422
for name, payload in [
        ("transcript vacio", dict(VOICE_PAYLOAD, transcript="")),
        ("transcript >1000", dict(VOICE_PAYLOAD, transcript="x" * 1001)),
        ("locale distinto", dict(VOICE_PAYLOAD, locale="en-US")),
        ("clave extra", dict(VOICE_PAYLOAD, audio="no"))]:
    st, pl = post_device(envelope("device", "VOICE_QUERY", payload))
    check(f"06 payload invalido ({name}) -> 422", st == 422, f"{st} {pl}")

# 7. Token de dispositivo incorrecto -> 401
bad = {"authorization": "Bearer " + "00" * 32, "x-device-id": gw.DEVICE}
st, pl = G.dispatch("POST", "/commands", bad, gw.encode(voice))
check("07 token de dispositivo incorrecto -> 401", st == 401, f"{st} {pl}")

# 8. GET /task NO entrega el VOICE_QUERY al dispositivo (ejecutor = cerebro)
st, pl = G.dispatch("GET", "/task", device_headers(), b"")
check("08 GET /task con solo VOICE_QUERY -> 204", st == 204 and pl is None, f"{st} {pl}")

# 9. El flujo clasico sigue intacto: agente origina GET_STATUS y /task lo entrega
gs = envelope("alpha", "GET_STATUS", {})
st, pl = post_agent("alpha", gs)
check("09a agente POST GET_STATUS -> 201", st == 201 and pl["status"] == "QUEUED", f"{st} {pl}")
st, pl = G.dispatch("GET", "/task", device_headers(), b"")
ok = st == 200 and json.loads(pl[0])["command_id"] == gs["command_id"]
check("09b GET /task entrega el GET_STATUS (no el VOICE_QUERY)", ok, f"{st}")
baseline = legacy.Gateway(os.path.join(scratch.name, "baseline.sqlite3"),
                          AGENTS, DEVICE_KEY, SIGNING_SEED, clock=lambda: NOW[0])
gs_body = gw.encode(gs)
baseline.dispatch("POST", "/commands", agent_headers("alpha", "POST", "/commands", gs_body),
                  gs_body)
check("09c regresion /task: bytes y firma identicos al gateway base",
      baseline.dispatch("GET", "/task", device_headers(), b"") == (st, pl))

# 10. Lectura por ID: solo el originador
st, pl = get_as_device(VID)
check("10a device GET su VOICE_QUERY -> 200 QUEUED", st == 200 and pl["status"] == "QUEUED" and pl["result"] is None, f"{st} {pl}")
st, pl = get_as_agent("alpha", VID)
check("10b agente GET VOICE_QUERY ajeno -> 404", st == 404, f"{st} {pl}")
st, pl = get_as_device(gs["command_id"])
check("10c device GET comando de agente -> 404", st == 404, f"{st} {pl}")

# 11. El cerebro: solo maus; resultado exige ACK previo
brain_res = {"status": "ok", "display_text": "Proyectos: JARVIS cerrado en laboratorio.",
             "speech_text": "Todo en orden. JARVIS esta cerrado en laboratorio.",
             "evidence_refs": ["mesa:7264204544"], "action_status": "sin accion"}
st, pl = post_agent("beta", {"command_id": VID}, path="/brain/ack")
check("11a brain/ack por no-cerebro (beta) -> 404", st == 404, f"{st} {pl}")
st, pl = post_agent("maus", {"command_id": VID, "result": brain_res}, path="/brain/result")
check("11b brain/result sin ACK previo -> 409", st == 409, f"{st} {pl}")
st, pl = post_agent("maus", {"command_id": VID}, path="/brain/ack")
check("11c brain/ack por maus -> 200 ACKED", st == 200 and pl["status"] == "ACKED", f"{st} {pl}")
st, pl = post_agent("maus", {"command_id": VID}, path="/brain/ack")
check("11d brain/ack repetido -> 200 ACKED (idempotente)", st == 200 and pl["status"] == "ACKED", f"{st} {pl}")
device_result = {"command_id": VID, "device_id": gw.DEVICE, "status": "ok", "data": {}}
st, _ = G.dispatch("POST", "/result", device_headers(), gw.encode(device_result))
check("11e /result de dispositivo no finaliza VOICE_QUERY", st == 404)

# 12. Resultado del cerebro -> DONE; el iPhone lo lee por el mismo ID y lo habla
st, pl = post_agent("maus", {"command_id": VID, "result": brain_res}, path="/brain/result")
check("12a brain/result -> 200 DONE", st == 200 and pl["status"] == "DONE", f"{st} {pl}")
st, pl = post_agent("maus", {"command_id": VID, "result": brain_res}, path="/brain/result")
check("12b brain/result identico repetido -> 200 DONE", st == 200 and pl["status"] == "DONE", f"{st} {pl}")
st, pl = get_as_device(VID)
check("12c device GET -> DONE con speech_text",
      st == 200 and pl["status"] == "DONE" and pl["result"]["speech_text"] == brain_res["speech_text"],
      f"{st} {pl}")
raw, signature = G.dispatch("GET", f"/commands/{VID}", device_headers(), b"")[1]
for name, message in [
        ("speech_text modificado", gw.VOICE_READ_DOMAIN + raw.replace(b"Todo", b"Nada")),
        ("estado modificado", gw.VOICE_READ_DOMAIN + raw.replace(b'"DONE"', b'"ACKED"')),
        ("dominio /task", b"JDB-1\n" + raw)]:
    try:
        G.signing_key.public_key().verify(base64.b64decode(signature), message)
    except InvalidSignature:
        check(f"12c firma rechaza {name}", True)
    else:
        check(f"12c firma rechaza {name}", False)
st, pl = post_device(voice)
check("12d re-POST tras DONE -> 200 DONE (reconciliacion UNKNOWN)", st == 200 and pl["status"] == "DONE", f"{st} {pl}")

# 13. Resultado del cerebro mal formado -> 422
v2 = envelope("device", "VOICE_QUERY", dict(VOICE_PAYLOAD, session_id="sesion-2"))
st, pl = post_device(v2)
post_agent("maus", {"command_id": v2["command_id"]}, path="/brain/ack")
bad_res = dict(brain_res)
del bad_res["speech_text"]
st, pl = post_agent("maus", {"command_id": v2["command_id"], "result": bad_res}, path="/brain/result")
check("13 brain/result sin speech_text -> 422", st == 422, f"{st} {pl}")

# 14. Expiracion: VOICE_QUERY no reclamado dentro del TTL -> EXPIRED (sin respuesta inventada)
v3 = envelope("device", "VOICE_QUERY", dict(VOICE_PAYLOAD, session_id="sesion-3"), ttl=60)
st, pl = post_device(v3)
check("14a VOICE_QUERY ttl=60 -> 201", st == 201, f"{st} {pl}")
NOW[0] += 61
st, pl = get_as_device(v3["command_id"])
check("14b tras el TTL -> EXPIRED", st == 200 and pl["status"] == "EXPIRED", f"{st} {pl}")

print(f"\n{len(passed)} comprobaciones OK")
