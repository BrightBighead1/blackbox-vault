# Blackbox Vault Web Edition

This folder contains the GitHub Pages version of Blackbox Vault.

It is a static browser app with:

- Three.js 3D animated background
- Glassmorphism UI
- WebCrypto AES-GCM encryption
- Encrypted IndexedDB storage
- Encrypted backup export/import
- Manifest export

## GitHub Pages deployment

Push the repository to GitHub, then enable Pages from:

```text
Settings → Pages → Deploy from a branch → main → /docs
```

## Local preview

```sh
cd docs
python3 -m http.server 8788
```

Open:

```text
http://127.0.0.1:8788
```

## Notes

- Requires a modern browser with WebCrypto.
- GitHub Pages must be served over HTTPS for WebCrypto in production.
- Browser storage is limited by the browser/device.
- Export backups regularly if you want to preserve vault data.
