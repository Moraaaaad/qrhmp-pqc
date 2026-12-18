import os
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


SIGN_LABEL = b"QRHMP-v3 server keys"


def load_or_create_identity(private_path, public_path):
    """مفتاح هوية السيرفر الثابت (ML-DSA-65)، بيتعمل أول مرة بس"""
    if os.path.exists(private_path):
        with open(private_path, "rb") as f:
            key = MLDSA65PrivateKey.from_seed_bytes(f.read())
    else:
        key = MLDSA65PrivateKey.generate()
        with open(private_path, "wb") as f:
            f.write(key.private_bytes_raw())
    with open(public_path, "wb") as f:
        f.write(key.public_key().public_bytes_raw())
    return key


def verify_server(public_path, signature, x_pub, pq_pub):
    """الكلينت بيتأكد إن المفاتيح دي من السيرفر الحقيقي"""
    with open(public_path, "rb") as f:
        identity = MLDSA65PublicKey.from_public_bytes(f.read())
    identity.verify(signature, SIGN_LABEL + x_pub + pq_pub)


class HybridCryptoEngine:
    def __init__(self):
        # 1) المفتاح التقليدي: X25519
        self.x_private = x25519.X25519PrivateKey.generate()
        self.x_public = self.x_private.public_key().public_bytes_raw()

        # 2) المفتاح المقاوم للكم: ML-KEM-768 (Kyber)
        self.pq_private = MLKEM768PrivateKey.generate()
        self.pq_public = self.pq_private.public_key().public_bytes_raw()

        self.session_key = None

        # عدادات الرسائل لمنع إعادة الإرسال (Replay)
        self.send_label = self.recv_label = None
        self.send_seq = self.recv_seq = 0

    def get_public_keys(self):
        """السيرفر بيبعت المفتاحين العامين"""
        return self.x_public, self.pq_public

    def sign_public_keys(self, identity_key):
        """السيرفر بيوقّع على مفاتيح الجلسة"""
        return identity_key.sign(SIGN_LABEL + self.x_public + self.pq_public)

    def client_handshake(self, server_x_pub, server_pq_pub):
        """الكلينت: بيحسب سر X25519 ويغلف سر ML-KEM"""
        x_secret = self.x_private.exchange(
            x25519.X25519PublicKey.from_public_bytes(server_x_pub))

        server_pq = MLKEM768PublicKey.from_public_bytes(server_pq_pub)
        pq_secret, pq_ciphertext = server_pq.encapsulate()

        transcript = server_x_pub + server_pq_pub + self.x_public + pq_ciphertext
        self.session_key = self._derive_key(pq_secret, x_secret, transcript)
        self.send_label, self.recv_label = b"C>S", b"S>C"
        return self.x_public, pq_ciphertext

    def server_handshake(self, client_x_pub, pq_ciphertext):
        """السيرفر: بيحسب سر X25519 ويفك سر ML-KEM"""
        x_secret = self.x_private.exchange(
            x25519.X25519PublicKey.from_public_bytes(client_x_pub))

        pq_secret = self.pq_private.decapsulate(pq_ciphertext)

        transcript = self.x_public + self.pq_public + client_x_pub + pq_ciphertext
        self.session_key = self._derive_key(pq_secret, x_secret, transcript)
        self.send_label, self.recv_label = b"S>C", b"C>S"

    def _derive_key(self, pq_secret, x_secret, transcript):
        """دمج السرين بـ HKDF، وربط المفتاح بكل رسائل الـ Handshake"""
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"QRHMP-v3" + transcript,
        )
        return hkdf.derive(pq_secret + x_secret)

    def encrypt_message(self, plaintext: str) -> bytes:
        nonce = os.urandom(12)
        aad = self.send_label + self.send_seq.to_bytes(8, "big")
        data = AESGCM(self.session_key).encrypt(nonce, plaintext.encode("utf-8"), aad)
        self.send_seq += 1
        return nonce + data

    def decrypt_message(self, data: bytes) -> str:
        # لو الرسالة متكررة أو راجعة لصاحبها، العداد أو الاتجاه مش هيطابق
        aad = self.recv_label + self.recv_seq.to_bytes(8, "big")
        plaintext = AESGCM(self.session_key).decrypt(data[:12], data[12:], aad)
        self.recv_seq += 1
        return plaintext.decode("utf-8")
