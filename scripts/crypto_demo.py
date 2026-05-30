#!/usr/bin/env python3
"""
crypto_demo.py - Proof-of-concept demonstrating the SAME cryptographic
primitives a real password manager (KeePassXC / Bitwarden) uses internally:

    Master password --Argon2id--> Key Encryption Key (KEK)
    Random vault key --AES-256-GCM--> encrypted vault blob
    HMAC-SHA256 over ciphertext --> tamper detection

Run this, screenshot the output, and include it as evidence that you
understand and can demonstrate the encryption layer (Deliverable 2).

Requires:  pip install argon2-cffi cryptography
"""

import os
import json
import hmac
import hashlib
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# ----------------------------------------------------------------------
# 1. KEY DERIVATION  (brief asks for "PBKDF2 OR Argon2" - both shown)
# ----------------------------------------------------------------------
def derive_key_argon2(master_password: bytes, salt: bytes) -> bytes:
    """Derive a 256-bit key using Argon2id (OWASP-recommended, used by KeePassXC)."""
    return hash_secret_raw(
        secret=master_password,
        salt=salt,
        time_cost=3,          # iterations
        memory_cost=65536,    # 64 MiB
        parallelism=4,
        hash_len=32,          # 256-bit key
        type=Type.ID,         # Argon2id
    )

def derive_key_pbkdf2(master_password: bytes, salt: bytes) -> bytes:
    """Derive a 256-bit key using PBKDF2-HMAC-SHA256 (OWASP: 600,000 iterations)."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,            # 256-bit key
        salt=salt,
        iterations=600000,    # OWASP 2023+ recommendation
    )
    return kdf.derive(master_password)

# Default key derivation used by the vault (Argon2id preferred)
def derive_key(master_password: bytes, salt: bytes) -> bytes:
    return derive_key_argon2(master_password, salt)

# ----------------------------------------------------------------------
# 2. ENCRYPTION  (AES-256-GCM - authenticated encryption)
# ----------------------------------------------------------------------
def encrypt_vault(key: bytes, plaintext: bytes) -> dict:
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return {"nonce": nonce.hex(), "ciphertext": ciphertext.hex()}

def decrypt_vault(key: bytes, blob: dict) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(bytes.fromhex(blob["nonce"]),
                          bytes.fromhex(blob["ciphertext"]), None)

# ----------------------------------------------------------------------
# 3. INTEGRITY  (HMAC-SHA256 - detect tampering)
# ----------------------------------------------------------------------
def make_hmac(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()

def verify_hmac(key: bytes, data: bytes, tag: str) -> bool:
    return hmac.compare_digest(make_hmac(key, data), tag)


def main():
    print("=" * 64)
    print(" SECURE PASSWORD MANAGER - CRYPTO PROOF OF CONCEPT")
    print("=" * 64)

    master_password = b"CorrectHorseBatteryStaple!2026"
    salt = os.urandom(16)
    print(f"\n[1] Master password : {master_password.decode()}")
    print(f"    Salt (random)    : {salt.hex()}")

    # Derive key (show BOTH PBKDF2 and Argon2 as the brief asks)
    key_pbkdf2 = derive_key_pbkdf2(master_password, salt)
    print(f"\n[2a] PBKDF2-HMAC-SHA256 derived 256-bit key (600k iterations):")
    print(f"     {key_pbkdf2.hex()}")
    key = derive_key_argon2(master_password, salt)
    print(f"\n[2b] Argon2id derived 256-bit key (preferred):")
    print(f"     {key.hex()}")

    # Sample vault
    vault = {
        "github.com":  {"user": "atharva", "pass": "Gh!t9zQ#2025"},
        "email.com":   {"user": "atharva@mail.com", "pass": "Em@il!Pass77"},
    }
    plaintext = json.dumps(vault).encode()
    print(f"\n[3] Plaintext vault ({len(plaintext)} bytes):")
    print(f"    {plaintext.decode()}")

    # Encrypt
    blob = encrypt_vault(key, plaintext)
    print(f"\n[4] AES-256-GCM encrypted vault:")
    print(f"    nonce      : {blob['nonce']}")
    print(f"    ciphertext : {blob['ciphertext']}")

    # HMAC integrity
    tag = make_hmac(key, bytes.fromhex(blob["ciphertext"]))
    print(f"\n[5] HMAC-SHA256 integrity tag:")
    print(f"    {tag}")

    # Decrypt + verify (happy path)
    ok = verify_hmac(key, bytes.fromhex(blob["ciphertext"]), tag)
    recovered = decrypt_vault(key, blob)
    print(f"\n[6] Integrity check : {'PASS' if ok else 'FAIL'}")
    print(f"    Decrypted vault : {recovered.decode()}")
    print(f"    Round-trip match: {recovered == plaintext}")

    # Tamper test
    print(f"\n[7] TAMPER TEST - flipping one byte of ciphertext...")
    tampered = bytearray(bytes.fromhex(blob["ciphertext"]))
    tampered[0] ^= 0x01
    ok2 = verify_hmac(key, bytes(tampered), tag)
    print(f"    Integrity check : {'PASS' if ok2 else 'FAIL (tamper detected!)'}")

    print("\n" + "=" * 64)
    print(" All cryptographic controls demonstrated successfully.")
    print("=" * 64)


if __name__ == "__main__":
    main()
