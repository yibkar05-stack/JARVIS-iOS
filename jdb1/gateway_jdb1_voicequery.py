"""Local JDB-1 prototype. Runtime requires explicit development credentials."""
import argparse
import base64
from contextlib import closing
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import sqlite3
import ssl
import time
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DEVICE = "JARVIS-IP8-001"
BASE = {"GET_STATUS", "GET_BATTERY", "GET_NETWORK"}
DEVICE_PATHS = {"/task", "/ack", "/result"}
CAPABILITIES = {
    "codex": BASE,
    "beta": BASE | {"SAVE_NOTE"},
    "alpha": BASE | {"SAVE_NOTE"},
    "maus": BASE | {"SAVE_NOTE"},
}
# VOICE_QUERY (ALPHA JARVIS-VOZ-002, opcion A): el iPhone origina por delegacion
# expresa con su identidad de dispositivo; el ejecutor es el cerebro, no el
# dispositivo. Ningun agente HMAC puede originar VOICE_QUERY.
DEVICE_PRINCIPAL = "device"
DEVICE_CAPS = {"VOICE_QUERY"}
BRAIN_KIDS = {"maus"}
FIELDS = {"protocol", "device_id", "command_id", "origin", "capability",
          "issued_at", "expires_at", "requires_approval", "payload"}
HEX_ID = re.compile(r"[0-9a-f]{32}")
LIMIT = 8192
TASK_DOMAIN = b"JDB-1\n"
VOICE_READ_DOMAIN = b"JDB-1/VOICE_QUERY/GET-RESPONSE/v1\n"
VOICE_READ_TTL = 15


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON field")
    return obj


def object_body(body):
    obj = json.loads(body.decode(), object_pairs_hook=unique_object)
    if type(obj) is not dict:
        raise ValueError("expected object")
    encode(obj)
    return obj


def mac(key, message):
    return base64.urlsafe_b64encode(hmac.digest(key, message, "sha256")).rstrip(b"=").decode()


def agent_signature(key, kid, stamp, nonce, request_id, method, path, body):
    digest = hashlib.sha256(body).hexdigest()
    return mac(key, "\n".join(("JARVIS-HMAC-V1", kid, stamp, nonce, request_id,
                               method, path, digest)).encode())


def command_id(value):
    return isinstance(value, str) and str(UUID(value)) == value


def valid_command(obj, kid, now):
    if (obj.keys() != FIELDS or obj["protocol"] != "JDB-1"
            or obj["device_id"] != DEVICE or obj["origin"] != kid
            or not command_id(obj["command_id"])):
        return False
    cap, issued, expires, approval, payload = (
        obj[k] for k in ("capability", "issued_at", "expires_at", "requires_approval", "payload"))
    caps = DEVICE_CAPS if kid == DEVICE_PRINCIPAL else CAPABILITIES[kid]
    if (not isinstance(cap, str) or cap not in caps
            or type(issued) is not int or type(expires) is not int
            or not 0 < expires - issued <= 120 or expires <= now or not 0 < issued <= now
            or approval is not False or type(payload) is not dict):
        return False
    if cap in BASE:
        return payload == {}
    if cap == "SAVE_NOTE":
        value = payload.get("text")
        return (payload.keys() == {"text"} and isinstance(value, str)
                and 0 < len(value) <= 500 and bool(value.strip(" \t\r\n"))
                and not any(0xD800 <= ord(char) <= 0xDFFF for char in value))
    if cap == "VOICE_QUERY":
        if payload.keys() != {"session_id", "locale", "transcript"}:
            return False
        session, locale, transcript = (
            payload[k] for k in ("session_id", "locale", "transcript"))
        return (isinstance(session, str) and 0 < len(session) <= 64
                and locale == "es-MX"
                and isinstance(transcript, str) and 0 < len(transcript) <= 1000
                and bool(transcript.strip(" \t\r\n"))
                and not any(0xD800 <= ord(char) <= 0xDFFF for char in transcript))
    return False


def valid_brain_result(value):
    if (type(value) is not dict
            or value.keys() != {"status", "display_text", "speech_text",
                                "evidence_refs", "action_status"}):
        return False
    if value["status"] not in ("ok", "error"):
        return False
    if not all(isinstance(value[k], str) and len(value[k]) <= 4000
               for k in ("display_text", "speech_text", "action_status")):
        return False
    refs = value["evidence_refs"]
    return (isinstance(refs, list) and len(refs) <= 32
            and all(isinstance(r, str) and len(r) <= 256 for r in refs))


class Gateway:
    def __init__(self, store, agents, device_key, signing_key, clock=time.time):
        self.store = store
        self.agents = agents
        self.device_token = device_key.hex()
        self.signing_key = Ed25519PrivateKey.from_private_bytes(signing_key)
        self.clock = clock
        with closing(sqlite3.connect(store)) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS commands (
                    seq INTEGER PRIMARY KEY, id TEXT UNIQUE, origin TEXT, envelope BLOB,
                    expires INTEGER, state TEXT, result BLOB, digest BLOB, executor TEXT
                );
                CREATE TABLE IF NOT EXISTS nonces (
                    kid TEXT, nonce TEXT, accepted INTEGER, PRIMARY KEY (kid, nonce)
                );
                CREATE TABLE IF NOT EXISTS limits (
                    actor TEXT PRIMARY KEY, window INTEGER, requests INTEGER, failures INTEGER
                );
                CREATE TABLE IF NOT EXISTS audit (
                    seq INTEGER PRIMARY KEY, at INTEGER, actor TEXT, command TEXT, event TEXT
                );
                CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
                    BEGIN SELECT RAISE(ABORT, 'append only'); END;
                CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
                    BEGIN SELECT RAISE(ABORT, 'append only'); END;
            """)
            cols = [r[1] for r in db.execute("PRAGMA table_info(commands)")]
            if "executor" not in cols:
                db.execute("ALTER TABLE commands ADD COLUMN executor TEXT DEFAULT 'device'")

    def signed_body(self, domain, body):
        signature = self.signing_key.sign(domain + body)
        return body, base64.b64encode(signature).decode("ascii")

    def audit(self, db, now, actor, event, cid=None):
        db.execute("INSERT INTO audit(at,actor,command,event) VALUES (?,?,?,?)",
                   (now, actor, cid, event))

    def authenticate(self, db, now, method, path, headers, body):
        kid, stamp, nonce, request_id, signature = (
            headers.get("x-jarvis-" + field, "") for field in
            ("key-id", "timestamp", "nonce", "request-id", "signature"))
        if (kid not in self.agents or not re.fullmatch(r"[1-9][0-9]{0,11}", stamp)
                or abs(now - int(stamp)) > 30 or not HEX_ID.fullmatch(nonce)
                or not HEX_ID.fullmatch(request_id) or not signature.isascii()):
            return None
        expected = agent_signature(self.agents[kid], kid, stamp, nonce, request_id,
                                   method, path, body)
        if not hmac.compare_digest(expected, signature):
            return None
        db.execute("DELETE FROM nonces WHERE accepted <= ?", (now - 180,))
        claimed = db.execute("INSERT OR IGNORE INTO nonces VALUES (?,?,?)", (kid, nonce, now))
        return kid if claimed.rowcount else None

    def expire(self, db, now):
        expired = db.execute("""
            UPDATE commands SET state='EXPIRED'
            WHERE expires <= ? AND state IN ('QUEUED','DELIVERED')
            RETURNING id
        """, (now,)).fetchall()
        for (cid,) in expired:
            self.audit(db, now, "gateway", "EXPIRED", cid)

    def dispatch(self, method, path, headers, body):
        device = path in DEVICE_PATHS
        actor = "device-channel" if device else "agent-channel"
        with closing(sqlite3.connect(self.store)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = int(self.clock())
            window = now // 30
            db.execute("DELETE FROM limits WHERE window != ?", (window,))
            db.execute("""
                INSERT INTO limits VALUES (?, ?, 1, 0)
                ON CONFLICT(actor) DO UPDATE SET requests=requests+1
            """, (actor, window))
            requests, failures = db.execute(
                "SELECT requests, failures FROM limits WHERE actor=?", (actor,)).fetchone()
            if requests > 120 or failures >= 10:
                return 429, {"status": "REJECTED"}
            dual = (method, path) == ("POST", "/commands") or (
                method == "GET" and path.startswith("/commands/"))
            if device:
                token = headers.get("authorization", "")
                identity = DEVICE if (headers.get("x-device-id") == DEVICE and token.isascii()
                    and hmac.compare_digest(token, "Bearer " + self.device_token)) else None
            elif dual:
                identity = self.authenticate(db, now, method, path, headers, body)
                if identity is None:
                    token = headers.get("authorization", "")
                    if (headers.get("x-device-id") == DEVICE and token.isascii()
                            and hmac.compare_digest(token, "Bearer " + self.device_token)):
                        identity = DEVICE_PRINCIPAL
            else:
                identity = self.authenticate(db, now, method, path, headers, body)
            if identity is None:
                db.execute("UPDATE limits SET failures=failures+1 WHERE actor=?", (actor,))
                self.audit(db, now, actor, "AUTH_REJECTED")
                return 401, {"status": "REJECTED"}
            self.expire(db, now)
            try:
                return self.route(db, now, identity, method, path, body)
            except (ValueError, RecursionError):
                self.audit(db, now, identity, "INVALID_REQUEST")
                return 422, {"status": "REJECTED"}

    def route(self, db, now, identity, method, path, body):
        if (method, path) == ("POST", "/commands"):
            obj = object_body(body)
            cid = obj.get("command_id")
            if not command_id(cid):
                raise ValueError("invalid command id")
            previous = db.execute(
                "SELECT origin,digest,state FROM commands WHERE id=?", (cid,)).fetchone()
            envelope = encode(obj)
            digest = hashlib.sha256(envelope).digest()
            if previous:
                if previous[:2] == (identity, digest):
                    self.audit(db, now, identity, "DUPLICATE", cid)
                    return 200, {"command_id": cid, "status": previous[2]}
                self.audit(db, now, identity, "ID_CONFLICT", cid)
                return 409, {"status": "REJECTED"}
            allowed = valid_command(obj, identity, now)
            state = "QUEUED" if allowed else "REJECTED"
            executor = "brain" if (allowed and obj.get("capability") == "VOICE_QUERY") else "device"
            db.execute("""
                INSERT INTO commands(id,origin,envelope,expires,state,digest,executor) VALUES (?,?,?,?,?,?,?)
            """, (cid, identity, envelope if allowed else b"{}", obj["expires_at"] if allowed else now,
                  state, digest, executor))
            self.audit(db, now, identity, state, cid)
            return (201 if allowed else 422), {"command_id": cid, "status": state}
        if (method, path) == ("GET", "/task") and not body:
            order = db.execute("""
                SELECT id,envelope,state FROM commands
                WHERE executor = 'device' AND (state = 'ACKED' OR (state IN ('QUEUED','DELIVERED') AND expires > ?))
                ORDER BY seq LIMIT 1
            """, (now,)).fetchone()
            if order is None:
                return 204, None
            cid, envelope, state = order
            if state == "QUEUED":
                db.execute("UPDATE commands SET state='DELIVERED' WHERE id=?", (cid,))
                self.audit(db, now, identity, "DELIVERED", cid)
            return 200, self.signed_body(TASK_DOMAIN, envelope)
        if method == "POST" and path in {"/ack", "/result"}:
            obj = object_body(body)
            cid = obj.get("command_id")
            ack = path == "/ack"
            fields = {"device_id", "command_id", "status"}
            if (not command_id(cid) or obj.get("device_id") != DEVICE
                    or obj.keys() != (fields if ack else fields | {"data"})):
                raise ValueError("invalid device response")
            if ack:
                if obj["status"] != "ACKED":
                    raise ValueError("expected ACKED")
            elif (obj["status"] not in ("ok", "interrupted", "error")
                  or type(obj["data"]) is not dict
                  or not all(type(value) is str for value in obj["data"].values())):
                raise ValueError("invalid result")
            return self.device_update(db, now, identity, cid, None if ack else encode(obj))
        if method == "POST" and path in {"/brain/ack", "/brain/result"}:
            if identity not in BRAIN_KIDS:
                return 404, {"status": "REJECTED"}
            obj = object_body(body)
            cid = obj.get("command_id")
            if not command_id(cid):
                raise ValueError("invalid command id")
            if path == "/brain/ack":
                if obj.keys() != {"command_id"}:
                    raise ValueError("invalid brain ack")
                return self.brain_update(db, now, identity, cid, None)
            if obj.keys() != {"command_id", "result"} or not valid_brain_result(obj["result"]):
                raise ValueError("invalid brain result")
            return self.brain_update(db, now, identity, cid, encode(obj["result"]))
        if method == "GET" and path.startswith("/commands/") and not body:
            cid = path.removeprefix("/commands/")
            if command_id(cid):
                row = db.execute("SELECT state,result,executor FROM commands WHERE id=? AND origin=?",
                                 (cid, identity)).fetchone()
                if row:
                    response = {"command_id": cid, "status": row[0],
                                "result": json.loads(row[1]) if row[1] else None}
                    if row[2] == "brain" and identity == DEVICE_PRINCIPAL:
                        response.update(version=1, device_id=DEVICE, issued_at=now,
                                        expires_at=now + VOICE_READ_TTL)
                        return 200, self.signed_body(VOICE_READ_DOMAIN, encode(response))
                    return 200, response
        return 404, {"status": "REJECTED"}

    def brain_update(self, db, now, identity, cid, result):
        row = db.execute("SELECT state,result,executor FROM commands WHERE id=?", (cid,)).fetchone()
        if row is None or row[2] != "brain":
            return 404, {"status": "REJECTED"}
        state, old_result = row[0], row[1]
        if (result is None and state in {"ACKED", "DONE"}) or (
                result is not None and state == "DONE" and old_result == result):
            return 200, {"command_id": cid, "status": state}
        if result is None and state == "QUEUED":
            target = "ACKED"
        elif result is not None and state == "ACKED":
            target = "DONE"
        else:
            self.audit(db, now, identity, "INVALID_TRANSITION", cid)
            return 409, {"status": "REJECTED"}
        db.execute("UPDATE commands SET state=?,result=? WHERE id=?", (target, result, cid))
        self.audit(db, now, identity, target, cid)
        return 200, {"command_id": cid, "status": target}

    def device_update(self, db, now, identity, cid, result):
        row = db.execute("SELECT state,result FROM commands WHERE id=? AND executor='device'",
                         (cid,)).fetchone()
        if row is None:
            return 404, {"status": "REJECTED"}
        state, old_result = row
        if (result is None and state in {"ACKED", "DONE"}) or (
                result is not None and state == "DONE" and old_result == result):
            return 200, {"command_id": cid, "status": state}
        if result is None and state == "DELIVERED":
            target = "ACKED"
        elif result is not None and state == "ACKED":
            target = "DONE"
        else:
            self.audit(db, now, identity, "INVALID_TRANSITION", cid)
            return 409, {"status": "REJECTED"}
        db.execute("UPDATE commands SET state=?,result=? WHERE id=?", (target, result, cid))
        self.audit(db, now, identity, target, cid)
        return 200, {"command_id": cid, "status": target}


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def log_message(self, *args):
        pass

    def handle_jdb(self):
        self.close_connection = True
        self.connection.settimeout(3)
        headers = {}
        status, payload = 400, {"status": "REJECTED"}
        for name, value in self.headers.items():
            name = name.lower()
            if name in headers:
                break
            headers[name] = value
        else:
            length = headers.get("content-length", "0")
            if (not self.headers.get("Transfer-Encoding")
                    and self.requestline.split()[1] == self.path
                    and re.fullmatch(r"[0-9]{1,4}", length) and int(length) <= LIMIT):
                try:
                    body = self.rfile.read(int(length))
                    if len(body) == int(length):
                        status, payload = self.server.gateway.dispatch(
                            self.command, self.path, headers, body)
                except (OSError, sqlite3.Error):
                    status = 503
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        if status == 204:
            self.end_headers()
            return
        if isinstance(payload, tuple):
            raw, signature = payload
            self.send_header("X-Jarvis-Ed25519", signature)
        else:
            raw = encode(payload)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = handle_jdb


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--tls-cert", required=True, type=Path)
    parser.add_argument("--tls-key", required=True, type=Path)
    parser.add_argument("--port", type=int, default=8767)
    parser.add_argument("--keys", required=True, type=Path)
    parser.add_argument("--store", type=Path, default=Path("jdb1.sqlite3"))
    args = parser.parse_args()
    keys = json.loads(args.keys.read_text(encoding="utf-8"))
    if not isinstance(keys, dict) or set(keys) != set(CAPABILITIES) | {"device", "gateway"}:
        parser.error("provide all four agent keys and the device and gateway keys")
    if any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
           for value in keys.values()) or len(set(keys.values())) != len(keys):
        parser.error("keys must be distinct 32-byte lowercase hex strings")
    gateway = Gateway(args.store, {kid: bytes.fromhex(keys[kid]) for kid in CAPABILITIES},
                      bytes.fromhex(keys["device"]), bytes.fromhex(keys["gateway"]))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(args.tls_cert, args.tls_key)
    with HTTPServer((args.bind, args.port), Handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        server.gateway = gateway
        server.serve_forever()


if __name__ == "__main__":
    main()
