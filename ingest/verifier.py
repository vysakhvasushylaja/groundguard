"""GroundGuard ingest verifier: HMAC-SHA-256 authenticity + per-node replay check.

Pure functions with no AWS calls, so they can be unit-tested locally.
"""
import hashlib
import hmac
import json


def canonical(packet: dict) -> bytes:
    return json.dumps(packet, sort_keys=True, separators=(",", ":")).encode()


def sign(packet: dict, key: bytes) -> str:
    return hmac.new(key, canonical(packet), hashlib.sha256).hexdigest()


def check(message, keys: dict, last_seq: dict):
    """Return (accepted, reason). last_seq is updated only for accepted messages."""
    if not isinstance(message, dict):
        return False, "malformed"
    packet = message.get("packet")
    signature = message.get("signature")
    if not isinstance(packet, dict) or not isinstance(signature, str):
        return False, "malformed"
    node = packet.get("node_id")
    seq = packet.get("sequence_number")
    if not isinstance(node, str) or node not in keys:
        return False, "unknown_node"
    if not isinstance(seq, int) or isinstance(seq, bool):
        return False, "malformed"
    expected = sign(packet, keys[node])
    if not hmac.compare_digest(expected.encode(), signature.encode()):
        return False, "bad_hmac"
    if seq <= last_seq.get(node, -1):
        return False, "replay"
    last_seq[node] = seq
    return True, "ok"
