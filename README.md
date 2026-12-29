# Academic certificate issuing and verification

CENG625 course project, Fall 2026-2027, by Mohammad Saad and Mohammad Hadi Bakeer.

A registrar signs certificates and transcripts. A graduate encrypts one for a chosen
employer or university. That verifier, and nobody else, can open it and gets one of
four answers: **Valid**, **Tampered**, **Revoked** or **Not addressed to you**.

- The document is encrypted with AES-256-GCM, using a new key for every envelope.
- The AES key is encrypted with the verifier's RSA-3072 public key (OAEP).
- Certificates, the verifier directory and the revocation list are signed by the
  registrar with RSA-3072 (PSS, SHA-256).

## Install

You need Python 3.12 or later.

```
python -m venv .venv
.venv\Scripts\activate          # Windows
source .venv/bin/activate       # Linux or macOS
pip install -r requirements.txt
```

## Run

```
python run_demo.py
```

This starts the apps and opens the demo guide in your browser. The guide lists every step
of the setup and the live demonstration, with links. Keep the terminal window open, and
press Ctrl+C in it to stop.

| Page | Address |
| --- | --- |
| Demo guide | http://127.0.0.1:5005 |
| Registrar | http://127.0.0.1:5001 |
| Graduate | http://127.0.0.1:5002 |
| Verifier Acme | http://127.0.0.1:5003 |
| Verifier Globex | http://127.0.0.1:5004 |
| Attacker | http://127.0.0.1:5005/attacker |

Each app keeps its own files under `data/`. To start over, stop the program and delete
the `data` folder.

### First-time setup

1. **Registrar:** choose a password to create the key pair. Copy the fingerprint shown.
2. **Acme and Globex:** choose a password for each, then paste the registrar's fingerprint.
3. **Graduate:** paste the registrar's fingerprint.
4. **Registrar:** reload the page, compare the verifiers' fingerprints and approve both.

### Normal use

1. **Registrar:** fill in the form, press *Sign and issue*, and download the signed file.
2. **Graduate:** add that file, choose Acme, and download the envelope.
3. **Acme:** upload the envelope. The answer is *Valid*.
4. **Globex:** upload the same envelope. The answer is *Not addressed to you*.
5. **Registrar:** open the certificate and revoke it. Acme now gets *Revoked*.

### Attacks

Before revoking the certificate, upload the signed file and the envelope on the Attacker
page. It makes four attack files. Upload each to the verifier it names. All of them give
*Tampered*.

| Attack | What the attacker did | What catches it |
| --- | --- | --- |
| 1 | Flipped one bit of the ciphertext | GCM tag |
| 2 | Raised the GPA and made a new envelope | Registrar's signature |
| 3 | Raised the GPA and signed with their own key | Registrar's signature |
| 4 | Readdressed Acme's envelope to Globex | RSA-OAEP decryption |

## Configuration

Each app can also be started alone, for example a third verifier:

```
python -m certsys.verifier --id initech --name "Initech" --port 5006 --data data/initech
```

`--registrar` sets the registrar's address for the graduate and verifier apps.

## Test

```
python -m pytest
```

## Code

| File | Contents |
| --- | --- |
| `certsys/keys.py` | RSA key generation, password-protected storage, fingerprints |
| `certsys/signing.py` | RSA-PSS signatures over JSON |
| `certsys/envelope.py` | Hybrid encryption with AES-GCM and RSA-OAEP |
| `certsys/verification.py` | The checks behind the four answers |
| `certsys/trust.py` | Checking the registrar's key and signed lists |
| `certsys/registrar.py`, `holder.py`, `verifier.py` | The three web apps |
| `certsys/demo.py` | The demo guide and the attacker page |
| `certsys/web.py` | CSRF protection, SQLite and the key password page |

## Limits

This is a prototype that runs on one computer with Flask's development server and
plain HTTP. Use HTTPS and a production server for anything real. Never commit the `data`
folder: it holds the databases and the encrypted private keys. Keep it out of
synced folders such as OneDrive too, because the databases are not encrypted.
"# certificate-system" 
