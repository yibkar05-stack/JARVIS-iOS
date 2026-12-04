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
RELAY_PATHS = {"/relay", "/relay-inbox", "/relay-played"}
RELAY_LIMIT = 16384
CAPABILITIES = {
    "codex": BASE,
    "beta": BASE | {"SAVE_NOTE"},
    "alpha": BASE | {"SAVE_NOTE"},
    "maus": BASE | {"SAVE_NOTE"},
}
FIELDS = {"protocol", "device_id", "command_id", "origin", "capability",
          "issued_at", "expires_at", "requires_approval", "payload"}
HEX_ID = re.compile(r"[0-9a-f]{32}")
LIMIT = 8192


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
    if (not isinstance(cap, str) or cap not in CAPABILITIES[kid]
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
    return False



class RelayStore:
    """Transporte del relevo JARVIS-VOICE-v1: solo mueve bytes firmados.
    La verificacion de la firma Ed25519 la hace el publicador-relevo
    contra el registro de llaves del dispositivo, nunca el gateway."""
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS relays(
                  message_id TEXT PRIMARY KEY, envelope BLOB NOT NULL,
                  received_at REAL NOT NULL, state TEXT NOT NULL DEFAULT 'RECEIVED');
                CREATE TABLE IF NOT EXISTS results(
                  delivery_id TEXT PRIMARY KEY, row BLOB NOT NULL,
                  sequence INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'PENDING',
                  created_at REAL NOT NULL);
            """)

    def put(self, message_id, envelope, now):
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            cur = db.execute(
                "INSERT OR IGNORE INTO relays(message_id,envelope,received_at) VALUES (?,?,?)",
                (message_id, envelope, now))
            return cur.rowcount == 1

    def inbox(self):
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            return [json.loads(row[0]) for row in db.execute(
                "SELECT row FROM results WHERE state='PENDING' ORDER BY sequence")]

    def played(self, delivery_id):
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            cur = db.execute(
                "UPDATE results SET state='PLAYED' WHERE delivery_id=? AND state='PENDING'",
                (delivery_id,))
            return cur.rowcount == 1


class Gateway:
    def __init__(self, store, agents, device_key, signing_key, clock=time.time, relay_store=None):
        self.store = store
        self.relay = RelayStore(relay_store if relay_store is not None
                                else Path(store).with_name("relay.sqlite3"))
        self.agents = agents
        self.device_token = device_key.hex()
        self.signing_key = Ed25519PrivateKey.from_private_bytes(signing_key)
        self.clock = clock
        with closing(sqlite3.connect(store)) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS commands (
                    seq INTEGER PRIMARY KEY, id TEXT UNIQUE, origin TEXT, envelope BLOB,
                    expires INTEGER, state TEXT, result BLOB, digest BLOB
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
        device = path in DEVICE_PATHS or path in RELAY_PATHS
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
            if device:
                token = headers.get("authorization", "")
                identity = DEVICE if (headers.get("x-device-id") == DEVICE and token.isascii()
                    and hmac.compare_digest(token, "Bearer " + self.device_token)) else None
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
            db.execute("""
                INSERT INTO commands(id,origin,envelope,expires,state,digest) VALUES (?,?,?,?,?,?)
            """, (cid, identity, envelope if allowed else b"{}", obj["expires_at"] if allowed else now,
                  state, digest))
            self.audit(db, now, identity, state, cid)
            return (201 if allowed else 422), {"command_id": cid, "status": state}
        if (method, path) == ("GET", "/task") and not body:
            order = db.execute("""
                SELECT id,envelope,state FROM commands
                WHERE state = 'ACKED' OR (state IN ('QUEUED','DELIVERED') AND expires > ?)
                ORDER BY seq LIMIT 1
            """, (now,)).fetchone()
            if order is None:
                return 204, None
            cid, envelope, state = order
            if state == "QUEUED":
                db.execute("UPDATE commands SET state='DELIVERED' WHERE id=?", (cid,))
                self.audit(db, now, identity, "DELIVERED", cid)
            signature = self.signing_key.sign(b"JDB-1\n" + envelope)
            return 200, (envelope, base64.b64encode(signature).decode("ascii"))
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
        if method == "GET" and path.startswith("/commands/") and not body:
            cid = path.removeprefix("/commands/")
            if command_id(cid):
                row = db.execute("SELECT state,result FROM commands WHERE id=? AND origin=?",
                                 (cid, identity)).fetchone()
                if row:
                    return 200, {"command_id": cid, "status": row[0],
                                 "result": json.loads(row[1]) if row[1] else None}
        if (method, path) == ("POST", "/relay"):
            return self.relay_post(db, now, body)
        if (method, path) == ("GET", "/relay-inbox") and not body:
            return 200, self.relay.inbox()
        if (method, path) == ("POST", "/relay-played"):
            return self.relay_played(db, now, body)
        return 404, {"status": "REJECTED"}

    def relay_post(self, db, now, body):
        obj = object_body(body)
        mid = obj.get("message_id")
        if (obj.get("protocol") != "JARVIS-VOICE-v1" or obj.get("type") != "VOICE_RELAY"
                or obj.get("device_id") != DEVICE or not command_id(mid)
                or not isinstance(obj.get("signature"), str)):
            raise ValueError("invalid relay envelope")
        inserted = self.relay.put(mid, body, time.time())
        self.audit(db, now, DEVICE, "RELAY_RECEIVED" if inserted else "RELAY_DUPLICATE", mid)
        return (201 if inserted else 200), {"status": "stored", "duplicate": not inserted}

    def relay_played(self, db, now, body):
        obj = object_body(body)
        delivery = obj.get("delivery_id")
        if not isinstance(delivery, str) or not delivery:
            raise ValueError("invalid delivery id")
        found = self.relay.played(delivery)
        self.audit(db, now, DEVICE, "RELAY_PLAYED", delivery)
        return 200, {"status": "played", "found": found}

    def device_update(self, db, now, identity, cid, result):
        row = db.execute("SELECT state,result FROM commands WHERE id=?", (cid,)).fetchone()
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
            limit = RELAY_LIMIT if self.path in RELAY_PATHS else LIMIT
            if (not self.headers.get("Transfer-Encoding")
                    and self.requestline.split()[1] == self.path
                    and re.fullmatch(r"[0-9]{1,5}", length) and int(length) <= limit):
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
    parser.add_argument("--relay-store", type=Path, default=None)
    args = parser.parse_args()
    keys = json.loads(args.keys.read_text(encoding="utf-8"))
    if not isinstance(keys, dict) or set(keys) != set(CAPABILITIES) | {"device", "gateway"}:
        parser.error("provide all four agent keys and the device and gateway keys")
    if any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
           for value in keys.values()) or len(set(keys.values())) != len(keys):
        parser.error("keys must be distinct 32-byte lowercase hex strings")
    gateway = Gateway(args.store, {kid: bytes.fromhex(keys[kid]) for kid in CAPABILITIES},
                      bytes.fromhex(keys["device"]), bytes.fromhex(keys["gateway"]),
                      relay_store=args.relay_store)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(args.tls_cert, args.tls_key)
    with HTTPServer((args.bind, args.port), Handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        server.gateway = gateway
        server.serve_forever()


if __name__ == "__main__":
    main()
