"""Cryptographic workflow: AEAD, RSA-OAEP, Ed25519 signatures and test PKI."""

import base64
import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.x509.oid import NameOID


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return abs(a)


def mod_inverse(a: int, modulus: int) -> int:
    old_r, r, old_s, s = a, modulus, 1, 0
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    if old_r != 1:
        raise ValueError("Modular inverse exists only for coprime values.")
    return old_s % modulus


def generate_ed25519_private():
    return ed25519.Ed25519PrivateKey.generate()


def _private_path(data_dir: Path, user_id: str, suffix: str) -> Path:
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", user_id):
        raise ValueError("Invalid user identifier in bundle.")
    return data_dir / f"{user_id}_{suffix}_private.pem"


def _write_private(path: Path, key) -> None:
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _load_private(path: Path):
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def _build_certificate(subject_name: str, subject_key, issuer_name, issuer_key, ca: bool) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_name)])
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name).public_key(subject_key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=365)).add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
            .sign(issuer_key, hashes.SHA256()))


def initialize_project(data_dir: Path, users: dict, ca_cert_path: Path, ca_key_path: Path) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    if ca_cert_path.exists():
        return
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_cert = _build_certificate("Information Security Semester Project Local CA", ca_key, x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Information Security Semester Project Local CA")]), ca_key, True)
    _write_private(ca_key_path, ca_key)
    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    for user_id, user in users.items():
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        sign_key = ed25519.Ed25519PrivateKey.generate()
        user_cn = f"{user['name']} ({user['roll']})"
        cert = _build_certificate(user_cn, sign_key, ca_cert.subject, ca_key, False)
        _write_private(_private_path(data_dir, user_id, "rsa"), rsa_key)
        _write_private(_private_path(data_dir, user_id, "sign"), sign_key)
        (data_dir / f"{user_id}_certificate.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (data_dir / "audit_chain.jsonl").touch(exist_ok=True)


def _aad_fields(manifest: dict) -> dict:
    return {key: manifest[key] for key in ("version", "file_name", "sender_id", "receiver_id", "cipher", "created_utc")}


def create_bundle(raw: bytes, file_name: str, sender_id: str, receiver_id: str, cipher_name: str,
                  data_dir: Path, ca_cert_path: Path) -> tuple[dict, str]:
    symmetric_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    created = datetime.now(timezone.utc).isoformat()
    manifest = {"version": 1, "file_name": Path(file_name).name, "sender_id": sender_id, "receiver_id": receiver_id,
                "cipher": cipher_name, "created_utc": created}
    aad = canonical(_aad_fields(manifest))
    cipher = AESGCM(symmetric_key) if cipher_name == "AES-256-GCM" else ChaCha20Poly1305(symmetric_key)
    ciphertext = cipher.encrypt(nonce, raw, aad)
    receiver_rsa = _load_private(_private_path(data_dir, receiver_id, "rsa")).public_key()
    wrapped = receiver_rsa.encrypt(symmetric_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    manifest.update({"nonce_b64": base64.b64encode(nonce).decode("ascii"), "wrapped_key_b64": base64.b64encode(wrapped).decode("ascii"),
                     "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"), "ciphertext_sha256": sha256(ciphertext),
                     "plaintext_sha256": sha256(raw)})
    manifest_bytes = canonical(manifest)
    signer = _load_private(_private_path(data_dir, sender_id, "sign"))
    cert_path = data_dir / f"{sender_id}_certificate.pem"
    bundle = {"manifest": manifest, "signature_b64": base64.b64encode(signer.sign(manifest_bytes)).decode("ascii"),
              "sender_certificate_pem": cert_path.read_text(encoding="ascii")}
    return bundle, sha256(raw)


def _verify_certificate(cert_pem: str, sender_id: str, data_dir: Path, ca_cert_path: Path) -> x509.Certificate:
    _private_path(data_dir, sender_id, "sign")  # Validate the untrusted identifier before using it in a path.
    ca = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    cert = x509.load_pem_x509_certificate(cert_pem.encode("ascii"))
    if cert.issuer != ca.subject:
        raise ValueError("Sender certificate was not issued by the local trusted CA.")
    ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
    now = datetime.now(timezone.utc)
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise ValueError("Sender certificate is outside its validity period.")
    if not cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value:
        raise ValueError("Certificate has no identity.")
    if not isinstance(cert.public_key(), ed25519.Ed25519PublicKey):
        raise ValueError("Certificate does not contain an Ed25519 signing key.")
    return cert


def open_bundle(bundle: dict, receiver_id: str, data_dir: Path, ca_cert_path: Path) -> bytes:
    manifest = bundle["manifest"]
    if manifest.get("version") != 1:
        raise ValueError("Unsupported bundle version.")
    if manifest.get("receiver_id") != receiver_id:
        raise ValueError(f"This bundle is for {manifest.get('receiver_id')}, not {receiver_id}.")
    sender = manifest["sender_id"]
    cert = _verify_certificate(bundle["sender_certificate_pem"], sender, data_dir, ca_cert_path)
    cert_cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    local_cert = x509.load_pem_x509_certificate((data_dir / f"{sender}_certificate.pem").read_bytes())
    if cert_cn != local_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value:
        raise ValueError("Sender certificate identity does not match this installation's registered identity.")
    signature = base64.b64decode(bundle["signature_b64"], validate=True)
    manifest_bytes = canonical(manifest)
    cert.public_key().verify(signature, manifest_bytes)
    ciphertext = base64.b64decode(manifest["ciphertext_b64"], validate=True)
    if sha256(ciphertext) != manifest["ciphertext_sha256"]:
        raise ValueError("Ciphertext hash mismatch; bundle data may have changed.")
    receiver_key = _load_private(_private_path(data_dir, receiver_id, "rsa"))
    symmetric_key = receiver_key.decrypt(base64.b64decode(manifest["wrapped_key_b64"], validate=True),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    nonce = base64.b64decode(manifest["nonce_b64"], validate=True)
    cipher_name = manifest["cipher"]
    cipher = AESGCM(symmetric_key) if cipher_name == "AES-256-GCM" else ChaCha20Poly1305(symmetric_key) if cipher_name == "ChaCha20-Poly1305" else None
    if cipher is None:
        raise ValueError("Unsupported authenticated cipher.")
    raw = cipher.decrypt(nonce, ciphertext, canonical(_aad_fields(manifest)))
    if sha256(raw) != manifest["plaintext_sha256"]:
        raise ValueError("Plaintext SHA-256 does not match the signed manifest.")
    return raw
