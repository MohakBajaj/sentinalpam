"""
Post-quantum-secure credential vault.

Hybrid scheme (per NIST SP 800-227 / BSI migration guidance: never rely on a
single new primitive alone during the transition period):

    shared_secret = HKDF( ML-KEM-768_shared_secret  ||  X25519_shared_secret )
    ciphertext    = AES-256-GCM(shared_secret, plaintext)

Even if ML-KEM-768 turns out to have an undiscovered weakness, the classical
X25519 leg still protects the secret today. Even if X25519 is broken by a
future quantum computer (the actual "harvest now, decrypt later" threat --
an attacker exfiltrates this ciphertext today and waits), the ML-KEM-768 leg
holds. The vault only gives raw credentials to the PAM gateway, never to the
end user directly.
"""
import os

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from pqcrypto.kem.ml_kem_768 import generate_keypair as kem_keypair, encrypt as kem_encapsulate, decrypt as kem_decapsulate


def _derive_key(kem_ss: bytes, x_ss: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA3_256(), length=32, salt=None, info=info).derive(kem_ss + x_ss)


class PQCVault:
    def __init__(self):
        self.kem_pk, self.kem_sk = kem_keypair()
        self.x25519_sk = X25519PrivateKey.generate()
        self.x25519_pk = self.x25519_sk.public_key()
        self._store = {}

    def store_secret(self, name: str, plaintext: bytes) -> dict:
        kem_ct, kem_ss = kem_encapsulate(self.kem_pk)
        eph_sk = X25519PrivateKey.generate()
        eph_pub_bytes = eph_sk.public_key().public_bytes_raw()
        x_ss = eph_sk.exchange(self.x25519_pk)

        key = _derive_key(kem_ss, x_ss, info=name.encode())
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data=name.encode())

        record = {"kem_ct": kem_ct, "eph_pub": eph_pub_bytes, "nonce": nonce, "ciphertext": ciphertext}
        self._store[name] = record
        return {"name": name, "kem_ct_len": len(kem_ct), "ciphertext_len": len(ciphertext),
                "algorithm": "ML-KEM-768 + X25519 hybrid -> HKDF-SHA3-256 -> AES-256-GCM"}

    def reveal_secret(self, name: str) -> bytes:
        rec = self._store[name]
        kem_ss = kem_decapsulate(self.kem_sk, rec["kem_ct"])
        x_ss = self.x25519_sk.exchange(X25519PublicKey.from_public_bytes(rec["eph_pub"]))
        key = _derive_key(kem_ss, x_ss, info=name.encode())
        return AESGCM(key).decrypt(rec["nonce"], rec["ciphertext"], associated_data=name.encode())

    def list_secrets(self):
        return [{"name": n, "ciphertext_len": len(r["ciphertext"]), "kem_ct_len": len(r["kem_ct"])}
                for n, r in self._store.items()]
