"""
SCVEP v0.1 - Cryptographic Core Engine (crypto_core.py)
Author: Joseph Ayomide Saidu (@saidujoseph260)

Provides:
- Deterministic Canonical JSON serialization (RFC 8785 style)
- RFC 5869 HKDF-SHA256 domain-separated key hierarchy
- Authenticated Encryption (AES-256-GCM with zero-dependency fallback)
- Digital Signatures (Ed25519 with zero-dependency fallback)
"""

import base64
import hashlib
import hmac
import json
import secrets
import struct
from typing import Any, Dict, Optional

# Detect if the 'cryptography' library is available in Pydroid 3
try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


def canonical_json(obj: Any) -> bytes:
    """
    Converts any Python dictionary/list into a deterministic UTF-8 byte stream.
    Sorting keys and removing whitespace guarantees identical SHA-256 hashes
    across Android, Linux, Windows, and cloud servers.
    """
    serialized = json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return serialized.encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Returns a lowercase 64-character SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def hkdf_sha256(
    ikm: bytes,
    length: int = 32,
    salt: bytes = b"",
    info: bytes = b"",
) -> bytes:
    """
    RFC 5869 HKDF-SHA256 Key Derivation Function.
    Derives isolated cryptographic subkeys from a single Master Root Seed.
    """
    if not salt:
        salt = b"\x00" * 32
    # Step 1: Extract pseudorandom key (PRK)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    # Step 2: Expand into output keying material (OKM)
    t = b""
    okm = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


class KeyHierarchy:
    """
    Derives and manages the four domain-separated SCVEP v0.1 subkeys
    from a single 256-bit (32-byte) Master Root Seed.
    """

    def __init__(self, master_seed: Optional[bytes] = None) -> None:
        if master_seed is None:
            master_seed = secrets.token_bytes(32)
        if len(master_seed) != 32:
            raise ValueError("Master Root Seed must be exactly 32 bytes (256 bits).")

        self.master_seed = master_seed

        # Domain-separated subkeys (compromising one never leaks the root seed)
        self.k_sign = hkdf_sha256(master_seed, 32, info=b"scvep.v1.identity.ed25519")
        self.k_vault = hkdf_sha256(master_seed, 32, info=b"scvep.v1.storage.aes256gcm")
        self.k_alias = hkdf_sha256(master_seed, 32, info=b"scvep.v1.firewall.hmac")
        self.k_audit = hkdf_sha256(master_seed, 32, info=b"scvep.v1.ledger.mac")

        if HAS_CRYPTOGRAPHY:
            self._priv_key = Ed25519PrivateKey.from_private_bytes(self.k_sign)
            raw_pub = self._priv_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            self.public_id = f"ed25519:{raw_pub.hex()}"
            self.backend_mode = "PRODUCTION (Ed25519 + AES-256-GCM)"
        else:
            pub_fp = sha256_hex(b"scvep.v1.pub:" + self.k_sign)
            self.public_id = f"local-hmac:{pub_fp}"
            self.backend_mode = "STDLIB-FALLBACK (HMAC-SHA256 + SHA256-CTR-AEAD)"

    def sign(self, payload: bytes) -> str:
        """Signs arbitrary bytes and returns a prefixed signature string."""
        if HAS_CRYPTOGRAPHY:
            sig = self._priv_key.sign(payload)
            return f"ed25519:{sig.hex()}"
        mac = hmac.new(self.k_sign, payload, hashlib.sha256).hexdigest()
        return f"local-hmac:{mac}"

    def verify(self, payload: bytes, signature_str: str, author_pubkey: str) -> bool:
        """Verifies a signature against the expected payload and author public ID."""
        if ":" not in signature_str or ":" not in author_pubkey:
            return False

        sig_alg, sig_hex = signature_str.split(":", 1)
        pub_alg, pub_hex = author_pubkey.split(":", 1)

        if sig_alg != pub_alg:
            return False

        if sig_alg == "ed25519":
            if not HAS_CRYPTOGRAPHY:
                raise RuntimeError(
                    "Atom signed with Ed25519, but 'cryptography' is not installed."
                )
            try:
                pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
                pub_key.verify(bytes.fromhex(sig_hex), payload)
                return True
            except Exception:
                return False

        if sig_alg == "local-hmac":
            if author_pubkey != self.public_id:
                return False
            expected_mac = hmac.new(self.k_sign, payload, hashlib.sha256).hexdigest()
            return hmac.compare_digest(expected_mac, sig_hex)

        return False


def _sha256_keystream(key: bytes, iv: bytes, length: int) -> bytes:
    """Generates a deterministic CTR keystream using SHA-256 for zero-dependency mode."""
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        block = hashlib.sha256(key + iv + struct.pack(">I", counter)).digest()
        blocks.extend(block)
        counter += 1
    return bytes(blocks[:length])


def encrypt_payload(
    k_vault: bytes, plaintext: bytes, aad: bytes = b""
) -> Dict[str, str]:
    """
    Encrypts memory atom content with Authenticated Encryption (AEAD).
    Any 1-bit modification to ciphertext, IV, or AAD fails decryption.
    """
    iv = secrets.token_bytes(12)  # Fresh 96-bit random nonce per encryption

    if HAS_CRYPTOGRAPHY:
        aesgcm = AESGCM(k_vault)
        ct_and_tag = aesgcm.encrypt(iv, plaintext, aad)
        ciphertext, tag = ct_and_tag[:-16], ct_and_tag[-16:]
        return {
            "alg": "AES-256-GCM",
            "iv": iv.hex(),
            "tag": tag.hex(),
            "data": base64.b64encode(ciphertext).decode("ascii"),
        }

    # Zero-dependency Encrypt-then-MAC fallback
    stream = _sha256_keystream(k_vault, iv, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(k_vault, aad + iv + ciphertext, hashlib.sha256).digest()[:16]
    return {
        "alg": "SHA256-CTR-HMAC",
        "iv": iv.hex(),
        "tag": tag.hex(),
        "data": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_payload(
    k_vault: bytes, envelope: Dict[str, str], aad: bytes = b""
) -> bytes:
    """Decrypts and authenticates an encrypted memory envelope."""
    alg = envelope["alg"]
    iv = bytes.fromhex(envelope["iv"])
    tag = bytes.fromhex(envelope["tag"])
    ciphertext = base64.b64decode(envelope["data"])

    if alg == "AES-256-GCM":
        if not HAS_CRYPTOGRAPHY:
            raise RuntimeError(
                "Envelope uses AES-256-GCM, but 'cryptography' is not installed."
            )
        aesgcm = AESGCM(k_vault)
        return aesgcm.decrypt(iv, ciphertext + tag, aad)

    if alg == "SHA256-CTR-HMAC":
        expected_tag = hmac.new(
            k_vault, aad + iv + ciphertext, hashlib.sha256
        ).digest()[:16]
        if not hmac.compare_digest(expected_tag, tag):
            raise ValueError("AEAD tag mismatch: ciphertext or metadata was tampered with!")
        stream = _sha256_keystream(k_vault, iv, len(ciphertext))
        return bytes(a ^ b for a, b in zip(ciphertext, stream))

    raise ValueError(f"Unsupported encryption algorithm: {alg}")
