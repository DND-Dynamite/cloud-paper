import hashlib
import os
import time
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class HybridPQCManager:
    def __init__(self, kem_name="ML-KEM-768"):
        self.kem_name = kem_name
        self.kem = None
        if kem_name == "ML-KEM-512":
            self.pqc_ct_len = 736
            self.pqc_delay_sec = 0.002
        elif kem_name == "ML-KEM-768":
            self.pqc_ct_len = 1088
            self.pqc_delay_sec = 0.003
        else:
            self.pqc_ct_len = 1568
            self.pqc_delay_sec = 0.004

    def generate_server_pqc_keypair(self):
        # Simulated PQC public key blob
        return os.urandom(64)

    def generate_client_handshake(self, server_pub_ecc_bytes, server_pub_pqc_bytes):
        """
        Performs the hybrid handshake on the client side.
        """
        # 1. Classical Handshake (X25519)
        client_priv_ecc = x25519.X25519PrivateKey.generate()
        server_pub_ecc = x25519.X25519PublicKey.from_public_bytes(server_pub_ecc_bytes)
        shared_ecc = client_priv_ecc.exchange(server_pub_ecc)

        # 2. PQC Handshake (Simulated ML-KEM behavior)
        time.sleep(self.pqc_delay_sec)
        ciphertext = b"SIMPQC" + os.urandom(self.pqc_ct_len)
        shared_pqc = os.urandom(32)

        # 3. Hybrid Key Fusion (KDF)
        combined_secret = shared_ecc + shared_pqc
        final_key = hashlib.sha256(combined_secret).digest()

        return final_key, client_priv_ecc.public_key(), ciphertext

    def encrypt_payload(self, key, plaintext):
        """Encrypts data using AES-256-GCM with the Hybrid Key."""
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext, None)
        return nonce + ciphertext # Prepend nonce for storage