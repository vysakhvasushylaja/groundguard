"""Smoke test for the GroundGuard ingest endpoint.

Reads the node key from SSM at run time and never prints it.
"""
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, "ingest")
from verifier import sign  # noqa: E402

AWS = ["aws", "--profile", "groundguard", "--region", "eu-west-2"]


def get_key(node):
    out = subprocess.check_output(
        AWS + ["ssm", "get-parameter", "--name", "/groundguard/node-keys/" + node,
               "--with-decryption", "--query", "Parameter.Value", "--output", "text"],
        text=True,
    )
    return out.strip().encode()


URL = subprocess.check_output(["terraform", "output", "-raw", "ingest_url"], text=True).strip()


def post(message):
    req = urllib.request.Request(
        URL,
        data=json.dumps(message).encode(),
        headers={"content-type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status
    except urllib.error.HTTPError as err:
        return err.code


def make(node, seq, key, alt=550.0):
    packet = {"node_id": node, "sequence_number": seq, "altitude_km": alt}
    return {"packet": packet, "signature": sign(packet, key)}


key = get_key("SAT-01")
seq = int(time.time())
tampered = make("SAT-01", seq + 2, key)
tampered["packet"]["altitude_km"] = 900.0

cases = [
    ("1 valid message", make("SAT-01", seq, key), 200),
    ("2 replay of message 1", make("SAT-01", seq, key), 403),
    ("3 tampered altitude", tampered, 403),
    ("4 unknown node", make("SAT-99", seq + 1, b"attacker-key"), 403),
    ("5 next valid message", make("SAT-01", seq + 1, key), 200),
]
failed = 0
for name, message, expected in cases:
    got = post(message)
    verdict = "PASS" if got == expected else "FAIL"
    failed += verdict == "FAIL"
    print(f"{verdict}  {name}: expected {expected}, got {got}")
sys.exit(1 if failed else 0)
