# Blackbox Vault

Private encrypted self-hosted cloud storage for local-first file archives, OSINT evidence, and sensitive personal data.

Blackbox Vault gives you a TeraBox-like upload/download experience while keeping files encrypted on your own machine or server.

It now has two editions:

1. **Flask Edition** — Python backend for local/VPS self-hosting.
2. **Web Edition** — static GitHub Pages app with 3D animation and browser-side encryption.

## Features

- Web upload, download, search, and delete UI
- AES-256-GCM encryption at rest
- Per-file encryption keys derived from your master password
- Encrypted filenames, MIME types, tags, and notes
- SQLite metadata database
- Session-based login with hashed session tokens
- SHA-256 integrity hashes for every file
- Manifest export for archive/evidence tracking
- Local-only by default: binds to `127.0.0.1`
- **GitHub Pages Web Edition** with Three.js 3D animation
- Browser-side encryption using WebCrypto
- Encrypted IndexedDB storage
- Encrypted backup export/import
- No VPS required for the static web edition

## Security model

- The master password is never stored.
- If the master password is lost, encrypted files cannot be recovered.
- Files are encrypted before being written to disk or browser storage.
- In Web Edition, encryption happens inside the browser using WebCrypto.
- Web Edition stores encrypted files in IndexedDB and can export encrypted backups.
- Metadata that could reveal file identity is encrypted.
- Session tokens are stored as SHA-256 hashes.
- The default bind address is localhost only.

This project is intended for lawful private storage and archival. It is not designed for concealing illegal activity or bypassing authorization.

## Quick start

```sh
git clone https://github.com/your-user/blackbox-vault.git
cd blackbox-vault
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Open:

```text
http://127.0.0.1:8787
```

On Alpine/iSH:

```sh
apk add py3-cryptography py3-flask
python3 app.py
```

## GitHub Pages Web Edition

The Web Edition is designed for free hosting with no VPS.

Files are located in:

```text
docs/
```

To host it on GitHub Pages:

1. Push this repository to GitHub.
2. Go to repository **Settings → Pages**.
3. Choose **Deploy from a branch**.
4. Select branch `main` and folder `/docs`.
5. Save.

GitHub Pages will give you a URL like:

```text
https://YOUR_USERNAME.github.io/blackbox-vault/
```

Web Edition features:

- 3D animated vault interface using Three.js
- Master password setup/login
- File encryption in the browser with WebCrypto
- Encrypted IndexedDB storage
- Encrypted backup export/import
- Manifest export
- No backend server required

Important limitation: Web Edition is not a full unlimited cloud like TeraBox. It is a private browser vault. For cross-device sync, you would eventually need backend storage or a paid hosting/database service.

## Configuration

Copy `.env.example` if you want custom settings:

```sh
cp .env.example .env
```

Useful environment variables:

| Variable | Default | Description |
| --- | --- | --- |
| `VAULT_HOME` | `./data` | Directory containing encrypted files and metadata |
| `HOST` | `127.0.0.1` | Bind address |
| `PORT` | `8787` | Web UI/API port |
| `SESSION_HOURS` | `12` | Login session lifetime |
| `VAULT_SECURE_COOKIE` | `0` | Set to `1` only behind HTTPS |

Example private location:

```sh
VAULT_HOME="$HOME/.blackbox-vault" python3 app.py
```

## Project structure

```text
.
├── app.py                         # Flask Edition backend
├── templates/index.html           # Flask Edition web UI
├── docs/
│   ├── index.html                 # GitHub Pages Web Edition UI
│   ├── styles.css                 # Animated glassmorphism styling
│   └── app.js                     # WebCrypto encrypted vault logic
├── requirements.txt               # Python dependencies
├── pyproject.toml                 # Project metadata
├── run.sh                         # Local launcher
├── .github/workflows/syntax.yml   # GitHub Actions syntax check
├── LICENSE
├── SECURITY.md
└── README.md
```

## API

- `POST /api/setup` — initialize vault with master password
- `POST /api/login` — login
- `POST /api/logout` — logout
- `GET /api/status` — vault status
- `GET /api/files` — list encrypted metadata after login
- `POST /api/files` — upload file (`multipart/form-data`, fields: `file`, optional `tags`, `note`)
- `GET /api/files/<id>/download` — download decrypted file
- `DELETE /api/files/<id>` — delete file
- `GET /api/manifest` — export manifest JSON

## Development checks

```sh
python3 -m py_compile app.py
```

## Backups

Back up `VAULT_HOME` if you want to preserve your Flask vault. For Web Edition, use the in-app **Backup** export and keep the JSON file safe. Remember: without the master password, backups cannot be decrypted.

## License

MIT — see [LICENSE](LICENSE).
