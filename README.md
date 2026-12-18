# CipherLink

**Secure File Sharing & Authentication**

**Information Security & Cryptography · BS Computer Science, Semester 7 · 30 marks**

**Team members**

- Shahid Zahoor Khan — FA23-BCS-001
- Haris Ashraf Khan — FA23-BCS-045

This local web application demonstrates authenticated file sharing between two registered users. It uses AES-GCM or ChaCha20-Poly1305 to encrypt files, RSA-OAEP to protect each random file key, SHA-256 for integrity, Ed25519 signatures, locally issued test certificates, ECDH, an educational ElGamal example, classical ciphers, and a hash-linked audit log. The browser interface connects only to a server bound to `127.0.0.1`.

## Requirements

- Python 3.10 or newer
- `cryptography` Python package

## Run

On Windows, double-click `run.bat`. It creates a project virtual environment if needed, checks the required package, starts the local web server, and opens CipherLink in your browser at `http://127.0.0.1:8000`.

Or run these commands manually:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python web_app.py
```

### Encrypt and decrypt from one page

1. Open **File transfer** and click **Initialize identities** once if setup is required.
2. Select the sender, recipient, and AES-GCM or ChaCha20-Poly1305 cipher.
3. In **Encrypt a file**, select the file and click **Encrypt and download bundle**. Save the signed `.sfs` bundle.
4. In **Verify a bundle**, select the addressed recipient and bundle.
5. Click **Verify and decrypt**. The browser downloads plaintext only after the certificate, signature, AEAD tag, and SHA-256 checks pass.

Use **Classical lab**, **Public key lab**, and **Audit** for the remaining demonstrations. Stop the local server with Ctrl+C in the terminal.

## Verification

Run the reproducible end-to-end checks from PowerShell:

```powershell
python verify_project.py
```

The script creates temporary keys and certificates, tests both authenticated ciphers, verifies complete sender-to-receiver round trips, checks wrong-key/modified-ciphertext/recipient/signature failures, exercises both classical ciphers and the ElGamal round trip, demonstrates RSA key substitution, and confirms that an edited audit record is detected. All temporary data is removed at the end. The web UI includes wrong-key, modified-ciphertext and invalid-signature demonstrations.

## Screenshots for the course submission

Use Windows Snipping Tool during the demonstration and save the screenshots in a `screenshots/` folder. Capture: the file transfer page; a verified received file; the classical cipher round trip; ECDH and ElGamal results; the negative security checks; and the audit chain. Include one sentence under each screenshot in the report describing the result shown.

## What the prototype demonstrates

1. Browser-based interface for local file sharing between registered identities.
2. Caesar and Vigenère educational cipher demonstrations.
3. File encryption with AES-256-GCM or ChaCha20-Poly1305 and fresh random 96-bit nonces.
4. SHA-256 comparison after decryption.
5. RSA-3072 key pairs and RSA-OAEP with SHA-256 to wrap a fresh symmetric key.
6. P-256 ECDH with HKDF-SHA256.
7. Ed25519 signatures and test certificates issued by a local RSA CA.
8. JSON-lines audit blocks linked by SHA-256 hashes.
9. GCD, modular exponentiation and modular inverse examples, plus wrong-key, altered-ciphertext, invalid-signature and tampered-audit-record checks.
10. Small-parameter ElGamal encryption/decryption and an RSA public-key substitution demonstration.

## Files and generated data

- `web_app.py`: local HTTP server and API for the browser UI.
- `web/`: responsive HTML, CSS, and JavaScript interface.
- `verify_project.py`: reproducible end-to-end and negative verification checks.
- `security_project/crypto.py`: encryption, key exchange material, signatures and certificates.
- `security_project/audit.py`: local hash-chain records and validation.
- `security_project/classical.py`: educational ciphers.
- `report.md`: project write-up and demonstration checklist.
- `viva_preparation.md`: project explanation and likely viva questions in simple language.
- `presentation_output/CipherLink_Presentation_10_Slides.pptx`: 10-slide project presentation.
- `sample_input.txt`: small file for a demo run.
- `project_data/`: generated private keys, certificates and audit chain. This directory is ignored by Git; keep it private and do not use real confidential data.

## Security scope

This is an academic, single-machine prototype. The local CA is created by this program and is not an independently authenticated organization. The chain is tamper-evident but not tamper-proof: an attacker who can rewrite the entire file can rebuild the chain. Key storage is local and unencrypted, so this is not a production file-sharing service. Classical ciphers and small math values are educational only. Never reuse a nonce with the same key; this application generates a new random key and nonce for each transfer.
