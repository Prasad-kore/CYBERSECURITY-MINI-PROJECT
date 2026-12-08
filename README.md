# CYBERSHIELD – Secure File Encryption and Decryption System

**CYBERSHIELD** is a full-stack cybersecurity web application built with **Python Flask**, **SQLite**, and the **Python `cryptography` library**. It protects confidential files using **AES-256-GCM authenticated encryption** and verifies end-to-end file integrity using **SHA-256 cryptographic hashing**.

---

## Project Objective

Confidential documents (academic records, financial statements, medical reports, source code, and identity documents) are vulnerable to unauthorized disclosure and silent tampering. CyberShield ensures:

1. **Confidentiality** via **AES-256-GCM** encryption using fresh cryptographically random 256-bit keys.
2. **Authenticity & Tamper Detection** via GCM's 128-bit authentication tag before plaintext is ever released.
3. **File Integrity Verification** by comparing pre-encryption and post-decryption **SHA-256** digests.
4. **Zero-Key-Storage Architecture** — encryption keys and file contents are **never** stored in SQLite or application logs.

---

## Key Features

- **User Authentication & Session Security**
  - Registration and login with salted **scrypt** password hashing (`werkzeug.security`).
  - Password strength validation, HTTP-only session cookies, and CSRF token verification.
- **AES-256-GCM File Encryption (`encryption.py`)**
  - Validates file extensions (strict allowlist) and file sizes (up to 16 MB).
  - Computes pre-encryption **SHA-256** digest.
  - Generates a fresh 256-bit random key (`AESGCM.generate_key(bit_length=256)`) and 96-bit random nonce (`os.urandom(12)`).
  - Encrypts file payload + authenticated metadata header (`CYSH1` format) and allows downloading the `.enc` file.
  - Displays the 64-character hex key **once** in the browser (never persisted on server).
- **AES-256-GCM File Decryption (`decryption.py`)**
  - Accepts `.enc` files and the 64-character hex decryption key.
  - Verifies the 128-bit GCM authentication tag over the header, nonce, and ciphertext.
  - Rejects wrong keys or modified/corrupted files cleanly without exposing sensitive internals.
- **File Integrity Verification (`integrity.py`)**
  - Automatically computes post-decryption SHA-256 and compares it in constant time (`hmac.compare_digest`) against the pre-encryption SHA-256.
  - Includes a standalone Integrity Verification tool to hash files, validate against a known SHA-256 digest, or compare two files byte-for-byte.
- **Security Operations Dashboard & Activity History (`database.py`)**
  - Tracks Total Files Encrypted, Total Files Decrypted, Total Operations, Integrity Verified Count, 7-day operation trends, and searchable audit history in SQLite.
- **Security Awareness Module**
  - Explains AES-256-GCM, SHA-256 hashing, file integrity, cryptographic key management, and confidential data protection, complete with an interactive live SHA-256 Avalanche Effect demo.

---

## Project Structure

```text
CN 2/
├── app.py                  # Flask application, routes, auth, CSRF, upload validation
├── encryption.py           # AES-256-GCM encryption & CSPRNG key generation
├── decryption.py           # AES-256-GCM decryption & tag verification
├── integrity.py            # SHA-256 digest generation & constant-time comparison
├── database.py             # SQLite schema, user store, stats, and audit activity logs
├── requirements.txt        # Python package dependencies
├── README.md               # Documentation & setup instructions
├── templates/              # Jinja2 HTML templates (dark navy cybersecurity UI)
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── encrypt.html
│   ├── decrypt.html
│   ├── integrity.html
│   ├── history.html
│   ├── awareness.html
│   └── error.html
├── static/
│   ├── css/style.css       # Dark navy + blue/green responsive theme
│   └── js/app.js           # Drag-and-drop uploads, AJAX requests, live SHA-256 demo
├── uploads/                # Temporary upload staging (auto-deleted immediately)
└── encrypted_files/        # Ephemeral encrypted download staging (auto-purged)
```

---

## Security Controls Implemented

- **Authenticated Encryption (AEAD):** Uses AES-256-GCM with `MAGIC_HEADER + nonce` bound as Additional Authenticated Data (AAD).
- **No Hardcoded Keys:** Session secret is read from `CYBERSHIELD_SECRET_KEY` or generated dynamically with `secrets.token_bytes(32)` into `instance/.flask_session_key`. Encryption keys are generated per file using CSPRNG and returned once to the user.
- **No Plaintext Passwords:** Passwords are hashed using salted `scrypt` via Werkzeug.
- **Path Traversal Defense:** Rejects `..`, `/`, `\`, and null bytes in filenames, applies `werkzeug.utils.secure_filename`, writes temp files using random UUIDs, and verifies canonical paths stay inside target directories.
- **Temporary File Cleanup:** Files placed in `uploads/` are deleted immediately inside `finally:` blocks after processing; decrypted plaintext bytes are streamed from memory and never saved to disk.
- **Safe Error Handling & Logging:** Encryption keys and decrypted contents are never logged; decryption failures return generic user-safe alerts without stack traces.

---

## How to Run Locally

### 1. Prerequisites
- Python **3.10+** installed (`python --version`)
- `pip` package manager

### 2. Install Dependencies
Open a terminal inside the project directory and run:

```bash
pip install -r requirements.txt
```

### 3. Start the Application
```bash
python app.py
```

By default, CyberShield runs locally at:
- **URL:** `http://127.0.0.1:5000`

*(Optional environment variables: `CYBERSHIELD_HOST`, `CYBERSHIELD_PORT`, `CYBERSHIELD_SECRET_KEY`, `CYBERSHIELD_DB_PATH`.)*

### 4. Using CyberShield
1. Open `http://127.0.0.1:5000` in your browser and register a new user account.
2. Sign in to reach the **Security Operations Dashboard**.
3. Go to **Encrypt File**, drag & drop any document, click **Encrypt File Now**, copy/save the generated 64-character AES-256 key, and download the `.enc` file.
4. Go to **Decrypt File**, upload the `.enc` file, paste your key, and click **Verify Tag & Decrypt File** to see GCM tag validation, pre/post SHA-256 hash comparison, and download the restored original file.

---

## How It Works (Simple Explanation for BTech Project Presentation)

Think of **CyberShield** as a high-security digital safe with a tamper-proof wax seal:

1. **Taking a Fingerprint Before Locking (Pre-Encryption SHA-256):**
   Before locking your file, CyberShield calculates its **SHA-256 hash** — a unique 64-character digital fingerprint. Even changing one comma in a 10-page document changes this fingerprint completely.
2. **Locking with a Unique Random Key (AES-256-GCM Encryption):**
   CyberShield creates a brand-new random **256-bit key** (64 hexadecimal characters) and locks both the file and its original fingerprint inside an `.enc` vault package using **AES-256-GCM**. Along with scrambling the data, GCM attaches a **128-bit Authentication Tag** (like an unforgeable tamper seal).
3. **Never Keeping the Key on the Server:**
   CyberShield hands the key to you **once** and deletes all temporary copies of your uploaded file. Even if someone breaks into the server or SQLite database later, there are **no keys** and **no file contents** stored there.
4. **Checking the Seal & Unlocking (Decryption & Tag Verification):**
   When you upload the `.enc` file and enter your key, AES-256-GCM first checks the 128-bit Authentication Tag.
   - If the key is **wrong**, or if an attacker modified even **one single byte** of the `.enc` file, the tag check fails immediately and CyberShield blocks decryption.
   - If the tag is valid, CyberShield unlocks the file.
5. **Confirming Byte-for-Byte Integrity (Post-Decryption SHA-256):**
   CyberShield computes the SHA-256 hash of the newly unlocked file and compares it with the original pre-encryption SHA-256 hash. When both match, you receive proof of **100% File Integrity Verified**.
