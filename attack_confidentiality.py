"""عرض للدكتور: هجمات على السرية (Confidentiality) وليه بتفشل"""
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from crypto_engine import HybridCryptoEngine


def handshake():
    server, client = HybridCryptoEngine(), HybridCryptoEngine()
    keys = server.get_public_keys()
    x_pub, ct = client.client_handshake(*keys)
    server.server_handshake(x_pub, ct)
    transcript = keys[0] + keys[1] + x_pub + ct
    return server, client, transcript, ct


def can_decrypt(key, wire):
    try:
        AESGCM(key).decrypt(wire[:12], wire[12:], b"C>S" + (0).to_bytes(8, "big"))
        return True
    except InvalidTag:
        return False


print("=== 1. Passive eavesdropper (sniffs the wire) ===")
server, client, transcript, ct = handshake()
secret = "Password is 1234"
wire = client.encrypt_message(secret)
print("Wire bytes     :", wire.hex()[:48], "...")
print("Plaintext visible on wire?", secret.encode() in wire)
print("Random key works?", can_decrypt(os.urandom(32), wire))
print("Receiver reads :", server.decrypt_message(wire))

print("\n=== 2. Same message twice looks different (random nonce) ===")
a = client.encrypt_message("yes")
b = client.encrypt_message("yes")
print("Ciphertexts equal?", a == b, "-> attacker cannot tell the messages repeat")

print("\n=== 3. Hybrid: attacker breaks ONE algorithm only ===")
server, client, transcript, ct = handshake()
wire = client.encrypt_message("top secret")
x_secret = client.x_private.exchange(X25519PublicKey.from_public_bytes(server.x_public))
pq_secret = server.pq_private.decapsulate(ct)
guess = os.urandom(32)
real = server._derive_key(pq_secret, x_secret, transcript)
print("Has both secrets (control)  :", can_decrypt(real, wire))
print("Broke X25519 only (quantum) :", can_decrypt(server._derive_key(guess, x_secret, transcript), wire))
print("Broke ML-KEM only (new flaw):", can_decrypt(server._derive_key(pq_secret, guess, transcript), wire))

print("\n=== 4. Why the nonce must NEVER repeat (GCM misuse) ===")
key, nonce = os.urandom(32), os.urandom(12)
p1, p2 = b"attack at dawn!!", b"retreat at noon!"
c1 = AESGCM(key).encrypt(nonce, p1, None)
c2 = AESGCM(key).encrypt(nonce, p2, None)
leak = bytes(x ^ y for x, y in zip(c1[:16], c2[:16]))
print("c1 XOR c2 == p1 XOR p2 ?", leak == bytes(x ^ y for x, y in zip(p1, p2)))
print("Attacker learned the XOR of both messages without the key.")
print("Our code uses os.urandom(12) per message, so this never happens.")
