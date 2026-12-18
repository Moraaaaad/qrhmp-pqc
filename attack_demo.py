"""عرض للدكتور: بيحاكي 4 هجمات ويثبت إنها بتترفض"""
import os
import tempfile
from crypto_engine import HybridCryptoEngine, load_or_create_identity, verify_server


def expect_blocked(name, action):
    try:
        action()
    except Exception as e:
        print(f"[BLOCKED] {name} ({type(e).__name__})")
    else:
        print(f"[FAILED]  {name}")


with tempfile.TemporaryDirectory() as d:
    public = os.path.join(d, "public.key")
    real = load_or_create_identity(os.path.join(d, "real.key"), public)
    attacker = load_or_create_identity(os.path.join(d, "fake.key"), os.path.join(d, "fake.pub"))

    fake = HybridCryptoEngine()
    expect_blocked("Man-in-the-Middle: fake server",
                   lambda: verify_server(public, fake.sign_public_keys(attacker), *fake.get_public_keys()))

    server, client = HybridCryptoEngine(), HybridCryptoEngine()
    keys = server.get_public_keys()
    verify_server(public, server.sign_public_keys(real), *keys)
    server.server_handshake(*client.client_handshake(*keys))

    message = client.encrypt_message("Transfer 100")
    print("[OK]      Real message:", server.decrypt_message(message))

    expect_blocked("Replay: same message again", lambda: server.decrypt_message(message))
    expect_blocked("Reflection: message sent back to sender", lambda: client.decrypt_message(message))

    changed = bytearray(client.encrypt_message("Transfer 100"))
    changed[-1] ^= 1
    expect_blocked("Tampering: modified bytes", lambda: server.decrypt_message(bytes(changed)))
