# Contributing

Contributions are welcome for security, usability, and maintainability improvements.

## Local development

Flask Edition:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Web Edition / GitHub Pages:

```sh
cd docs
python3 -m http.server 8788
```

Open:

```text
http://127.0.0.1:8788
```

## Before opening a pull request

- Run syntax check: `python3 -m py_compile app.py`
- Keep vault data out of commits.
- Do not add real credentials, keys, or sample private files.
- Document new configuration options in `README.md` and `.env.example`.

## Security-focused contributions

Please prioritize:

- Clear threat model documentation
- Safer defaults
- Minimal dependencies
- No plaintext leakage in logs or error messages
- Tests for encryption/decryption and auth behavior
