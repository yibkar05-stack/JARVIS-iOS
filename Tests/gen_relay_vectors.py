#!/usr/bin/env python3
"""Genera los vectores cruzados Swift↔Python del relevo JARVIS-VOICE-v1.

Llave de PRUEBA determinista (semilla 0x01..0x20): NO es la llave del
dispositivo ni de ningún agente; existe solo para esta batería.
Para cada caso produce: el objeto payload (sin firma), los bytes
canónicos según canonical() del gateway de laboratorio, la firma
Ed25519 sobre esos bytes y la llave pública. El arnés Swift debe
reproducir los mismos bytes canónicos con RelayLab.canonical y
verificar la firma con CryptoKit.
"""
import base64
import json
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization


def canonical(value):
    # Idéntica a la del gateway de laboratorio (gateway.py).
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def base_payload(**overrides):
    payload = {
        "protocol": "JARVIS-VOICE-v1",
        "type": "VOICE_RELAY",
        "message_id": "00000000-0000-4000-8000-0000000000aa",
        "device_id": "JARVIS-IP8-001",
        "key_id": "JARVIS-IP8-001",
        "created_at": 1764800000,
        "expires_at": 1764800300,
        "nonce": "00000000-0000-4000-8000-0000000000bb",
        "recipient": "MAUS",
        "supervisor": "MAUS",
        "locale": "es-MX",
        "transcript": "Jarvis, dile a MAUS que revise el inventario",
        "body": "revise el inventario",
        "signature_alg": "Ed25519",
        "confirmation": {"required": False, "confirmed": False, "confirmed_at": None},
    }
    payload.update(overrides)
    return payload


CASES = [
    base_payload(),
    base_payload(
        recipient="BETA",
        transcript="Jarvis, dile a BETA que audite la fusión del Alavés",
        body="audite la fusión del Alavés",
        confirmation={"required": True, "confirmed": True, "confirmed_at": 1764800010},
    ),
    base_payload(
        recipient="CODEX",
        transcript="Jarvis, dile a CODEX que compile la versión ñandú 2",
        body="compile la versión ñandú 2",
        created_at=1764800100,
        expires_at=1764800400,
    ),
]


def main():
    seed = bytes(range(1, 33))
    key = Ed25519PrivateKey.from_private_bytes(seed)
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    vectors = {"test_public_key_b64": base64.b64encode(pub).decode(), "cases": []}
    for payload in CASES:
        data = canonical(payload)
        vectors["cases"].append({
            "payload": payload,
            "canonical_b64": base64.b64encode(data).decode(),
            "signature_b64": base64.b64encode(key.sign(data)).decode(),
        })
    json.dump(vectors, sys.stdout, ensure_ascii=False, indent=1)
    print()


if __name__ == "__main__":
    main()
