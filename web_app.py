"""Local browser UI for the CipherLink security project."""

from __future__ import annotations

import json
import errno
import mimetypes
import os
import re
import tempfile
import webbrowser
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import quote, unquote, urlparse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from security_project import audit, classical, crypto

ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "web"
DATA_DIR = ROOT / "project_data"
CA_CERT = DATA_DIR / "ca_cert.pem"
CA_KEY = DATA_DIR / "ca_private.pem"
MAX_BODY = 64 * 1024 * 1024
PORT = int(os.environ.get("CIPHERLINK_PORT", "8000"))
USERS = {
    "shahid": {"name": "Shahid Zahoor Khan", "roll": "FA23-BCS-001"},
    "haris": {"name": "Haris Ashraf Khan", "roll": "FA23-BCS-045"},
}


def safe_filename(value: str) -> str:
    name = PureWindowsPath(PurePosixPath(value).name).name
    name = re.sub(r"[^\w.() -]+", "_", name, flags=re.UNICODE).strip(" .")
    return name[:180] or "download"


class CipherLinkHandler(BaseHTTPRequestHandler):
    server_version = "CipherLink/1.0"

    def log_message(self, fmt, *args):
        print(f"[{self.log_date_time_string()}] {fmt % args}")

    def _json(self, value, status=200):
        raw = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _download(self, raw: bytes, filename: str, content_type="application/octet-stream", extra=None):
        filename = safe_filename(filename)
        encoded = quote(filename, safe="")
        ascii_filename = filename.encode("ascii", "ignore").decode("ascii") or "download"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Content-Disposition", f"attachment; filename=\"{ascii_filename}\"; filename*=UTF-8''{encoded}")
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, str(value))
        self.end_headers()
        self.wfile.write(raw)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > MAX_BODY:
            raise ValueError("Request is empty or larger than the 64 MiB limit.")
        return self.rfile.read(length)

    def _json_body(self):
        return json.loads(self._read_body().decode("utf-8"))

    def _multipart(self):
        content_type = self.headers.get("Content-Type", "")
        body = self._read_body()
        message = BytesParser(policy=policy.default).parsebytes(
            b"MIME-Version: 1.0\r\nContent-Type: " + content_type.encode("ascii") + b"\r\n\r\n" + body
        )
        if not message.is_multipart():
            raise ValueError("Expected a multipart form upload.")
        values = {}
        for part in message.iter_parts():
            if part.get_content_disposition() != "form-data":
                continue
            name = part.get_param("name", header="content-disposition")
            if not name:
                continue
            payload = part.get_payload(decode=True) or b""
            filename = part.get_filename()
            values[name] = {"filename": filename, "data": payload} if filename is not None else payload.decode("utf-8")
        return values

    def do_GET(self):
        route = urlparse(self.path).path
        if route == "/api/status":
            ready = CA_CERT.exists()
            self._json({"ready": ready, "users": USERS, "cipher": ["AES-256-GCM", "ChaCha20-Poly1305"]})
            return
        if route == "/api/audit":
            path = DATA_DIR / "audit_chain.jsonl"
            valid, detail = audit.validate_chain(path)
            records = []
            if path.exists():
                for line in path.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        records.append(json.loads(line))
            self._json({"valid": valid, "detail": detail, "records": records})
            return
        self._serve_static(route)

    def _serve_static(self, route):
        if route == "/":
            route = "/index.html"
        relative = Path(unquote(route.lstrip("/")))
        target = (WEB_ROOT / relative).resolve()
        if WEB_ROOT.resolve() not in target.parents or not target.is_file():
            self._json({"error": "Not found."}, 404)
            return
        raw = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(target.name)[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        route = urlparse(self.path).path
        try:
            if route == "/api/initialize":
                crypto.initialize_project(DATA_DIR, USERS, CA_CERT, CA_KEY)
                self._json({"message": "Local identities are ready."})
            elif route == "/api/encrypt":
                self._encrypt()
            elif route == "/api/decrypt":
                self._decrypt()
            elif route == "/api/classical":
                self._classical()
            elif route == "/api/audit/validate":
                valid, detail = audit.validate_chain(DATA_DIR / "audit_chain.jsonl")
                self._json({"valid": valid, "detail": detail})
            elif route == "/api/demo/ecdh":
                self._ecdh()
            elif route == "/api/demo/elgamal":
                self._elgamal()
            elif route == "/api/demo/math":
                self._math()
            elif route == "/api/demo/security":
                self._security()
            elif route == "/api/demo/substitution":
                self._substitution()
            else:
                self._json({"error": "Not found."}, 404)
        except Exception as exc:
            self._json({"error": str(exc)}, 400)

    def _encrypt(self):
        if not CA_CERT.exists():
            raise ValueError("Initialize local identities first.")
        form = self._multipart()
        upload = form.get("file")
        sender, receiver, cipher = form.get("sender"), form.get("receiver"), form.get("cipher")
        if not isinstance(upload, dict) or not upload["filename"]:
            raise ValueError("Choose a file to encrypt.")
        if sender not in USERS or receiver not in USERS or sender == receiver:
            raise ValueError("Choose two different registered identities.")
        if cipher not in ("AES-256-GCM", "ChaCha20-Poly1305"):
            raise ValueError("Choose a supported authenticated cipher.")
        bundle, digest = crypto.create_bundle(upload["data"], safe_filename(upload["filename"]), sender,
                                              receiver, cipher, DATA_DIR, CA_CERT)
        audit.append_record(DATA_DIR / "audit_chain.jsonl", sender, receiver,
                            safe_filename(upload["filename"]), digest)
        name = safe_filename(upload["filename"]) + ".sfs"
        self._download(json.dumps(bundle, indent=2).encode("utf-8"), name, "application/json",
                       {"X-Plaintext-SHA256": digest})

    def _decrypt(self):
        if not CA_CERT.exists():
            raise ValueError("Initialize local identities first.")
        form = self._multipart()
        upload, receiver = form.get("bundle"), form.get("receiver")
        if not isinstance(upload, dict) or receiver not in USERS:
            raise ValueError("Choose a bundle and a registered recipient.")
        bundle = json.loads(upload["data"].decode("utf-8"))
        raw = crypto.open_bundle(bundle, receiver, DATA_DIR, CA_CERT)
        manifest = bundle["manifest"]
        name = safe_filename(manifest.get("file_name", "decrypted-file"))
        self._download(raw, name, "application/octet-stream", {
            "X-Verified-Sender": manifest.get("sender_id", "unknown"),
            "X-Verified-SHA256": crypto.sha256(raw),
            "X-Verification": "certificate, signature, authentication and SHA-256 passed",
        })

    def _classical(self):
        value = self._json_body()
        text, method, key = value.get("text", ""), value.get("method", "Caesar"), value.get("key", "")
        encrypted = classical.encrypt(text, method, key)
        decrypted = classical.decrypt(encrypted, method, key)
        self._json({"encrypted": encrypted, "decrypted": decrypted, "passed": text == decrypted})

    def _ecdh(self):
        alice = ec.generate_private_key(ec.SECP256R1())
        bob = ec.generate_private_key(ec.SECP256R1())
        info = b"semester-project ECDH demo"
        a_raw = alice.exchange(ec.ECDH(), bob.public_key())
        b_raw = bob.exchange(ec.ECDH(), alice.public_key())
        derive = lambda raw: HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(raw)
        a_key, b_key = derive(a_raw), derive(b_raw)
        self._json({"alice": a_key.hex(), "bob": b_key.hex(), "match": a_key == b_key})

    def _elgamal(self):
        p, g, private, message, ephemeral = 467, 2, 127, 123, 53
        public = pow(g, private, p)
        c1, c2 = pow(g, ephemeral, p), (message * pow(public, ephemeral, p)) % p
        shared = pow(c1, private, p)
        recovered = c2 * crypto.mod_inverse(shared, p) % p
        self._json({"p": p, "g": g, "public": public, "ciphertext": [c1, c2], "recovered": recovered,
                    "passed": recovered == message})

    def _math(self):
        inverse = crypto.mod_inverse(17, 3120)
        self._json({"gcd": crypto.gcd(252, 198), "modular_exponent": pow(7, 128, 13),
                    "inverse": inverse, "check": (17 * inverse) % 3120})

    def _security(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
        encrypted = AESGCM(key).encrypt(nonce, b"sample project data", b"demo")
        checks = []
        for trial_key, trial_data in ((os.urandom(32), encrypted), (key, bytes([encrypted[0] ^ 1]) + encrypted[1:])):
            try:
                AESGCM(trial_key).decrypt(nonce, trial_data, b"demo")
                checks.append(False)
            except Exception:
                checks.append(True)
        signer = crypto.generate_ed25519_private()
        sig = signer.sign(b"original manifest")
        try:
            signer.public_key().verify(sig, b"changed manifest")
            checks.append(False)
        except Exception:
            checks.append(True)
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "audit_chain.jsonl"
            audit.append_record(path, "shahid", "haris", "sample.txt", "a" * 64)
            record = json.loads(path.read_text(encoding="utf-8"))
            record["file_name"] = "altered.txt"
            path.write_text(json.dumps(record) + "\n", encoding="utf-8")
            chain_valid, _detail = audit.validate_chain(path)
            checks.append(not chain_valid)
        self._json({"checks": checks, "passed": all(checks)})

    def _substitution(self):
        file_key = os.urandom(32)
        attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        receiver = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        options = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        wrapped = attacker.public_key().encrypt(file_key, options)
        recovered = attacker.decrypt(wrapped, options)
        try:
            receiver.decrypt(wrapped, options)
            receiver_rejected = False
        except ValueError:
            receiver_rejected = True
        self._json({"attacker_recovers_key": recovered == file_key, "receiver_rejects": receiver_rejected})

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()


def main():
    server = None
    # Windows may reserve individual ports; try a small localhost-only range.
    for port in range(PORT, PORT + 21):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), CipherLinkHandler)
            break
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EADDRINUSE):
                raise
    if server is None:
        raise RuntimeError(f"Could not bind CipherLink to localhost ports {PORT}–{PORT + 20}. Set CIPHERLINK_PORT to another available port and retry.")
    active_port = server.server_address[1]
    url = f"http://127.0.0.1:{active_port}/"
    print(f"CipherLink web app is running at {url} (Ctrl+C to stop)")
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCipherLink stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
