# Security Policy

Blackbox Vault is intended for lawful private file storage and archival.

## Supported use

- Local self-hosted encrypted file storage
- Private OSINT evidence/archive management
- Personal encrypted backups

## Not supported

This project is not intended for concealing illegal activity, evading lawful investigations, or bypassing authorization controls.

## Security model

- Files are encrypted at rest with AES-256-GCM in the Flask Edition.
- Web Edition encrypts files in the browser using WebCrypto AES-GCM.
- Each file uses a per-file encryption key derived/wrapped from the master password.
- Filenames, tags, notes, and MIME types are encrypted.
- The master password is never stored.
- Lost passwords cannot be recovered by the app.

## Recommendations

- Keep `VAULT_HOME` outside the Git repository.
- Do not commit `.env`, `data/`, logs, or vault backups.
- For Web Edition, never commit exported backup JSON files.
- Use HTTPS if exposing the app beyond localhost. GitHub Pages provides HTTPS automatically.
- Put a reverse proxy and strong network controls in front of any public Flask deployment.
- Back up your vault only if you also securely back up the master password.

## Reporting issues

For security issues, open a private report with:

- Affected version or commit
- Steps to reproduce
- Impact
- Suggested fix, if known
