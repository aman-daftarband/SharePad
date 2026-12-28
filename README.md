# 🔐 SharePad – Secure Encrypted Online Notepad

**Write. Encrypt. Share. Collaborate.**

SharePad is a privacy-focused, end-to-end encrypted online notepad and collaborative text-sharing platform built with **Python**, **Flask**, **Flask-SQLAlchemy**, **Flask-SocketIO**, **Yjs**, **CodeMirror**, and **Web Crypto API**.

The browser encrypts note titles, tags, content, and file attachments using **AES-256-GCM** before sending anything to the server. The Flask backend only stores ciphertext and cryptographic metadata—never plaintext notes or encryption keys.

---

## ✨ Implemented Features

- **End-to-End Encryption (Browser-Side)**:
  - **AES-256-GCM** authenticated encryption via the browser's `crypto.subtle` Web Crypto API.
  - **Key-Link Mode**: Generates a 256-bit random key and keeps it in the URL fragment (`#k=...`), which browsers never send to the server.
  - **Passphrase Mode**: Supports **Argon2id** (`hash-wasm`) and **PBKDF2-SHA256** (600,000 iterations) with a 16-byte random salt.
  - **Encrypted Titles, Tags & Attachments**: Note titles, tags/folders, and file/image attachments (up to **25 MB**) are encrypted client-side with fresh 12-byte IVs.
  - Secret keys are never stored in `localStorage` or transmitted to the backend.
- **Advanced Editor & Version History**:
  - **CodeMirror** editor with line numbers, line wrapping, `Ctrl+F` search/replace, and syntax mode selector (`Markdown`, `Plain Text`, `Python`, `JavaScript`, `HTML`, `CSS`).
  - **💾 Save** button, `Ctrl+S` / `Cmd+S` shortcut, debounced autosave, and optimistic concurrency control (`expected_version` / HTTP `409`).
  - **Visual Version Diff**: Decrypts historical revisions in the browser and displays a line-by-line `+`/`-` diff before restoring.
  - Live sanitized Markdown preview (Marked.js + DOMPurify), word/character counter, fullscreen mode, dark/light themes, and export to `.txt`, `.md`, or **PDF**.
- **Encrypted File & Image Attachments**:
  - Encrypt files/images client-side before upload (max **25 MB**) and decrypt inline or download from the **📎 Files** modal.
- **Real-Time Collaboration (CRDT + WebSockets)**:
  - **Yjs CRDT** conflict-free concurrent editing: binary deltas are encrypted with AES-256-GCM and relayed via **Flask-SocketIO** (`crdt_update`, `crdt_remote_update`, `crdt_sync_request`), with fallback to `pad_update` and live collaborator presence (`presence_update`).
  - Optional **Redis** message queue (`REDIS_URL`) for multi-worker scaling.
- **Granular & Account-to-Account Sharing**:
  - Unique `read` or `edit` share links with optional expiration and instant revocation.
  - **Asymmetric ECDH (P-256) Sharing**: Registered users can generate an encrypted ECDH keypair in `/settings` and share pads directly with `@username` without `#k=...` URLs.
  - Auto-expiring pads and **self-destructing pads** (deleted after first non-owner read).
- **Offline-First PWA**:
  - Service Worker (`/sw.js`) + `manifest.json` + IndexedDB (`sharepad_offline`) caches visited encrypted pads for offline opening/passphrase decryption and queues offline edits to sync automatically when back online.
- **Accounts, 2FA & Dashboard**:
  - Session auth (`/register`, `/login`, `/settings`) with **TOTP 2FA** (QR code setup + 8 one-time backup recovery codes).
  - Dashboard with favorites, recent pads, **Shared With Me**, and client-side search across decrypted titles, decrypted tags, and Pad IDs.

---

## 🛠️ Technology Stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.12+, Flask 3.1.0 |
| ORM & Migrations | Flask-SQLAlchemy 3.1.1, Flask-Migrate 4.1.0 (Alembic) |
| Real-Time | Flask-SocketIO 5.5.1 (`threading` + `simple-websocket`), Yjs 13.6.20 |
| Database | SQLite (dev) / PostgreSQL 16 (production) |
| Cache / PubSub | Redis 7 (optional Socket.IO message queue) |
| Frontend | HTML5, CSS3, Vanilla JS ES6+, CodeMirror 5, Marked.js, DOMPurify, QRCode.js |
| Cryptography | Web Crypto API (AES-256-GCM, PBKDF2-SHA256, ECDH P-256), `hash-wasm` (Argon2id) |
| Deployment | Docker, Docker Compose, Gunicorn 23.0.0, Nginx |
| Testing | Pytest 8.3.4 (13 tests) |

---

## 📂 Project Structure

```text
SharePad/
├── app/
│   ├── __init__.py              # App factory, blueprints, CSP & security headers, CSRF hook
│   ├── config.py                # Config, DevelopmentConfig, TestingConfig, ProductionConfig
│   ├── extensions.py            # SQLAlchemy, Migrate, and SocketIO instances
│   ├── pages.py                 # HTML page routes & /sw.js
│   ├── auth/
│   │   ├── routes.py            # /api/auth/* (auth, settings, 2FA, ECDH keys)
│   │   └── services.py          # Registration, authentication, session helpers
│   ├── collaboration/
│   │   ├── events.py            # Socket.IO room, CRDT & encrypted update handlers
│   │   └── services.py          # Active room membership tracking
│   ├── models/
│   │   ├── user.py              # User model (auth, 2FA, backup codes, ECDH keys)
│   │   ├── pad.py               # Pad, Favorite, AuditEvent models
│   │   ├── permission.py        # PadPermission & PadUserShare models
│   │   ├── version.py           # PadVersion model
│   │   └── attachment.py        # PadAttachment model
│   ├── pads/
│   │   ├── permissions.py       # Access & role resolution (owner/user-share/token)
│   │   ├── routes.py            # /api/pads/*, /api/pads/*/attachments, /api/dashboard
│   │   └── services.py          # Pad creation, updates, version conflict checks
│   ├── security/
│   │   ├── csrf.py              # Per-session X-CSRF-Token validation
│   │   ├── rate_limit.py        # Sliding-window in-memory rate limiter
│   │   ├── totp.py              # RFC 6238 TOTP & one-time backup codes
│   │   └── validation.py        # Base64/base64url & crypto metadata validation
│   ├── sharing/
│   │   ├── routes.py            # /api/pads/<pad_id>/share & /share-user endpoints
│   │   └── services.py          # Share token generation & revocation
│   ├── static/
│   │   ├── manifest.json        # PWA manifest
│   │   ├── sw.js                # Service Worker for offline caching
│   │   ├── css/style.css        # Responsive UI, CodeMirror, Diff & theme styles
│   │   └── js/
│   │       ├── app.js           # Auto X-CSRF-Token fetch wrapper, theme, toasts
│   │       ├── crypto.js        # AES-256-GCM, Argon2id, PBKDF2-SHA256, ECDH P-256
│   │       ├── offline.js       # IndexedDB offline pad cache & save sync queue
│   │       └── editor.js        # CodeMirror, Yjs CRDT, diff, attachments, sharing
│   └── templates/
│       ├── base.html
│       ├── index.html
│       ├── editor.html
│       ├── dashboard.html
│       ├── login.html
│       ├── register.html
│       └── settings.html
├── migrations/                  # Alembic migration scripts
├── tests/
│   ├── conftest.py              # Pytest fixtures & encrypted payload helper
│   ├── test_auth.py             # Auth & settings tests
│   ├── test_pads_and_e2ee.py    # Pad CRUD, validation, expiration, self-destruct
│   ├── test_sharing_and_collab.py # Permissions, sharing, Socket.IO & CRDT sync
│   ├── test_security_and_2fa.py # TOTP 2FA, CSP header, CSRF enforcement
│   └── test_advanced_features.py # Backup codes, tags, Argon2id, attachments, ECDH, PWA
├── Dockerfile
├── docker-compose.yml           # Web (Gunicorn) + PostgreSQL + Redis + Nginx
├── nginx.conf                   # Reverse proxy with WebSocket support
├── LICENSE
├── requirements.txt
└── run.py
```

---

## 🗄️ Database Schema

| Table | Purpose |
| --- | --- |
| `users` | Accounts, `totp_secret`, `totp_enabled`, `totp_backup_codes`, `ecdh_public_key`, encrypted ECDH private key |
| `pads` | Encrypted content, `title_ciphertext`, `tags_ciphertext`, `iv`, `salt`, `kdf_algo`, `kdf_iterations`, `version`, `expires_at` |
| `pad_permissions` | Share link tokens (`share_token`, `permission`, `expires_at`, `is_revoked`) |
| `pad_user_shares` | ECDH wrapped key shares (`recipient_id`, `wrapped_key_ciphertext`, `wrapped_key_iv`, `sender_public_key`, `permission`) |
| `pad_versions` | Encrypted historical revisions (`version_number`, `ciphertext`, `iv`, `salt`) |
| `pad_attachments` | Encrypted file/image blobs (`attachment_id`, `filename_ciphertext`, `mime_type`, `ciphertext`, `iv`, `size_bytes`) |
| `favorites` | User-favorited pads |
| `audit_events` | Non-sensitive security event log |

---

## 💻 Installation & Running

### Local Development (Windows PowerShell)

```powershell
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
flask db upgrade
python run.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000).

### Production Stack (Docker Compose)

```bash
docker compose up --build -d
```

Starts **Gunicorn**, **PostgreSQL 16**, **Redis 7**, and **Nginx** on port `80`.

---

## 🔌 Routes & API Reference

### HTML & PWA Routes

- `GET /` – Landing page & encrypted pad creator
- `GET /pad/<pad_id>` – Encrypted pad editor
- `GET /dashboard` – User dashboard (requires login)
- `GET /login` – Sign-in page (supports 2FA & backup codes)
- `GET /register` – Registration page
- `GET /settings` – Password, TOTP 2FA QR/backup codes & ECDH keypair settings
- `GET /sw.js` – Service Worker

### REST API

| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/api/auth/register` | Register account |
| `POST` | `/api/auth/login` | Login (supports `totp_code` / backup code) |
| `POST` | `/api/auth/logout` | Logout |
| `GET` | `/api/auth/me` | Current user info |
| `PUT` | `/api/auth/settings` | Update theme or password |
| `POST` | `/api/auth/2fa/setup` | Generate TOTP secret & `otpauth://` URI |
| `POST` | `/api/auth/2fa/enable` | Verify TOTP & generate 8 backup codes |
| `POST` | `/api/auth/2fa/disable` | Disable 2FA |
| `PUT` / `GET` | `/api/auth/keys` | Save or retrieve own ECDH keypair |
| `GET` | `/api/auth/public-key/<username>` | Fetch recipient's ECDH public key |
| `POST` | `/api/pads` | Create encrypted pad |
| `GET` / `PUT` / `DELETE` | `/api/pads/<pad_id>` | Retrieve, update, or delete pad |
| `POST` | `/api/pads/<pad_id>/duplicate` | Duplicate encrypted pad |
| `POST` | `/api/pads/<pad_id>/favorite` | Toggle favorite |
| `GET` / `POST` | `/api/pads/<pad_id>/versions` | List or save encrypted revisions |
| `GET` / `POST` | `/api/pads/<pad_id>/attachments` | List or upload encrypted attachments (max 25 MB) |
| `DELETE` | `/api/pads/<pad_id>/attachments/<id>` | Delete attachment |
| `POST` / `GET` | `/api/pads/<pad_id>/share` | Create or list share links |
| `DELETE` | `/api/pads/<pad_id>/share/<share_id>` | Revoke share link |
| `POST` | `/api/pads/<pad_id>/share-user` | Share pad directly via ECDH wrapped key |
| `GET` | `/api/pads/<pad_id>/wrapped-key` | Retrieve ECDH wrapped key for recipient |
| `GET` | `/api/dashboard` | Recent, favorite, and `shared_with_me` metadata |

### Socket.IO Events

- `join_pad` / `leave_pad` – Join or leave pad room (`presence_update`).
- `crdt_update` / `crdt_remote_update` / `crdt_sync_request` – Encrypted Yjs CRDT delta sync.
- `pad_update` / `pad_remote_update` – Full-payload encrypted sync fallback.

---

## 🧪 Testing

```powershell
.\venv\Scripts\python -m pytest -v
```

All **13 tests** across `tests/` verify auth, 2FA + backup codes, CSRF/CSP, pad CRUD, Argon2id/tags metadata, 25 MB attachment validation, ECDH sharing, Socket.IO + Yjs CRDT relay, and PWA routes.

---

## 📜 License

Licensed under the MIT License. See [LICENSE](file:///c:/SharePad/LICENSE) for details.
