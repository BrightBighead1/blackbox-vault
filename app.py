#!/usr/bin/env python3
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from flask import Flask, Response, jsonify, make_response, render_template, request

APP_NAME = "Blackbox Vault"
BASE_DIR = Path(__file__).resolve().parent
VAULT_HOME = Path(os.environ.get("VAULT_HOME", BASE_DIR / "data")).expanduser().resolve()
DB_PATH = VAULT_HOME / "metadata.db"
SETTINGS_PATH = VAULT_HOME / "settings.json"
SESSIONS_PATH = VAULT_HOME / "sessions.json"
FILES_DIR = VAULT_HOME / "files"
CHUNK_SIZE = 1024 * 1024
MAGIC = b"PCV1"
COOKIE_NAME = "pcv_token"
SCRYPT_N = int(os.environ.get("SCRYPT_N", "16384"))
SCRYPT_R = int(os.environ.get("SCRYPT_R", "8"))
SCRYPT_P = int(os.environ.get("SCRYPT_P", "1"))

app = Flask(__name__)


def iso_now():
    return datetime.now(timezone.utc).isoformat()


def ensure_dirs():
    VAULT_HOME.mkdir(parents=True, exist_ok=True)
    FILES_DIR.mkdir(parents=True, exist_ok=True)


def atomic_write_json(path, data):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def read_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except json.JSONDecodeError:
        return default


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    ensure_dirs()
    with db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS files (
                file_id TEXT PRIMARY KEY,
                name_ct TEXT NOT NULL,
                mime_ct TEXT NOT NULL,
                tags_ct TEXT NOT NULL,
                note_ct TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size INTEGER NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_files_created_at ON files(created_at DESC)"
        )
        conn.commit()


def get_settings():
    return read_json(SETTINGS_PATH, {})


def is_initialized():
    return SETTINGS_PATH.exists() and DB_PATH.exists()


def derive_key_from_password(password, salt):
    return Scrypt(
        salt=salt,
        length=32,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
    ).derive(password.encode("utf-8"))


def master_key():
    settings = get_settings()
    salt = base64.b64decode(settings["master_salt"])
    return derive_key_from_password(current_password(), salt)


def current_password():
    pw = getattr(app, "_pcv_current_password", None)
    if pw is None:
        raise RuntimeError("No active password in this request")
    return pw


def verifier_for_key(key):
    return hmac.new(key, b"blackbox-vault-auth-v1", hashlib.sha256).hexdigest()


def derive_file_key(file_id):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=file_id.encode("utf-8"),
        info=b"blackbox-vault-file-v1",
    ).derive(master_key())


def derive_meta_key():
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"blackbox-vault-metadata",
        info=b"blackbox-vault-metadata-v1",
    ).derive(master_key())


def encrypt_text(value, key):
    aes = AESGCM(key)
    nonce = os.urandom(12)
    data = (value or "").encode("utf-8")
    ct = aes.encrypt(nonce, data, None)
    return base64.b64encode(nonce + ct).decode("ascii")


def decrypt_text(token, key):
    raw = base64.b64decode(token)
    nonce = raw[:12]
    ct = raw[12:]
    return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")


def encrypt_file(src_path, dst_path, file_id, original_sha256):
    key = derive_file_key(file_id)
    aad = f"{file_id}:{original_sha256}".encode("utf-8")
    encrypted_size = 0
    with open(src_path, "rb") as src, open(dst_path, "wb") as dst:
        dst.write(MAGIC)
        encrypted_size += 4
        while True:
            chunk = src.read(CHUNK_SIZE)
            if not chunk:
                break
            nonce = os.urandom(12)
            ct = AESGCM(key).encrypt(nonce, chunk, aad)
            dst.write(nonce)
            dst.write(len(ct).to_bytes(4, "big"))
            dst.write(ct)
            encrypted_size += 12 + 4 + len(ct)
    return encrypted_size


def decrypt_file_stream(file_id, original_sha256):
    key = derive_file_key(file_id)
    aad = f"{file_id}:{original_sha256}".encode("utf-8")
    path = FILES_DIR / f"{file_id}.pcv"
    with open(path, "rb") as src:
        magic = src.read(4)
        if magic != MAGIC:
            raise ValueError("bad vault file magic")
        while True:
            nonce = src.read(12)
            if not nonce:
                break
            if len(nonce) != 12:
                raise ValueError("truncated nonce")
            size_raw = src.read(4)
            if len(size_raw) != 4:
                raise ValueError("truncated chunk length")
            ct_len = int.from_bytes(size_raw, "big")
            ct = src.read(ct_len)
            if len(ct) != ct_len:
                raise ValueError("truncated ciphertext")
            try:
                yield AESGCM(key).decrypt(nonce, ct, aad)
            except InvalidTag as exc:
                raise ValueError("file authentication failed") from exc


def require_password_for_setup_login(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        payload = request.get_json(silent=True) if request.is_json else request.form.to_dict()
        password = (payload.get("password") or "").strip()
        if len(password) < 12:
            return jsonify({"error": "Master password must be at least 12 characters."}), 400
        app._pcv_current_password = password
        try:
            return fn(*args, **kwargs)
        finally:
            if not getattr(app, "_pcv_keep_password", False):
                app._pcv_current_password = None
            app._pcv_keep_password = False
    return wrapper


def valid_session():
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return False
    h = hashlib.sha256(token.encode("utf-8")).hexdigest()
    sessions = read_json(SESSIONS_PATH, {})
    session = sessions.get(h)
    if not session:
        return False
    if float(session.get("expires_at", 0)) < time.time():
        sessions.pop(h, None)
        atomic_write_json(SESSIONS_PATH, sessions)
        return False
    return True


def auth_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not valid_session() or not hasattr(app, "_pcv_current_password"):
            return jsonify({"error": "Unauthorized"}), 401
        return fn(*args, **kwargs)
    return wrapper


def file_row_to_public(row):
    key = derive_meta_key()
    return {
        "id": row["file_id"],
        "name": decrypt_text(row["name_ct"], key),
        "mime": decrypt_text(row["mime_ct"], key),
        "tags": decrypt_text(row["tags_ct"], key),
        "note": decrypt_text(row["note_ct"], key),
        "sha256": row["sha256"],
        "size": int(row["size"]),
        "created_at": datetime.fromtimestamp(float(row["created_at"]), timezone.utc).isoformat(),
    }


def list_files(query=""):
    with db() as conn:
        rows = conn.execute("SELECT * FROM files ORDER BY created_at DESC").fetchall()
    files = [file_row_to_public(row) for row in rows]
    q = (query or "").strip().lower()
    if q:
        files = [
            f for f in files
            if q in f["name"].lower() or q in f["tags"].lower() or q in f["note"].lower()
        ]
    return files


@app.get("/")
def index():
    return render_template("index.html", app_name=APP_NAME)


@app.post("/api/setup")
@require_password_for_setup_login
def setup():
    if is_initialized():
        return jsonify({"error": "Vault is already initialized."}), 409
    salt = os.urandom(16)
    key = derive_key_from_password(current_password(), salt)
    settings = {
        "version": 1,
        "master_salt": base64.b64encode(salt).decode("ascii"),
        "verifier": verifier_for_key(key),
        "created_at": iso_now(),
    }
    atomic_write_json(SETTINGS_PATH, settings)
    init_db()
    return jsonify({"ok": True})


@app.post("/api/login")
@require_password_for_setup_login
def login():
    if not is_initialized():
        return jsonify({"error": "Vault is not initialized."}), 409
    settings = get_settings()
    salt = base64.b64decode(settings["master_salt"])
    key = derive_key_from_password(current_password(), salt)
    expected = settings.get("verifier")
    if not hmac.compare_digest(verifier_for_key(key), expected):
        return jsonify({"error": "Invalid master password."}), 401

    app._pcv_current_password = current_password()
    app._pcv_keep_password = True
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    session_hours = int(os.environ.get("SESSION_HOURS", "12"))
    sessions = read_json(SESSIONS_PATH, {})
    sessions[token_hash] = {
        "created_at": time.time(),
        "expires_at": time.time() + session_hours * 3600,
    }
    atomic_write_json(SESSIONS_PATH, sessions)

    resp = make_response(jsonify({"ok": True}))
    secure_cookie = os.environ.get("VAULT_SECURE_COOKIE", "0") == "1"
    resp.set_cookie(
        COOKIE_NAME,
        token,
        max_age=session_hours * 3600,
        httponly=True,
        secure=secure_cookie,
        samesite="Lax",
    )
    return resp


@app.post("/api/logout")
def logout():
    token = request.cookies.get(COOKIE_NAME)
    if token:
        sessions = read_json(SESSIONS_PATH, {})
        sessions.pop(hashlib.sha256(token.encode("utf-8")).hexdigest(), None)
        atomic_write_json(SESSIONS_PATH, sessions)
    if hasattr(app, "_pcv_current_password"):
        app._pcv_current_password = None
    resp = make_response(jsonify({"ok": True}))
    resp.delete_cookie(COOKIE_NAME)
    return resp


@app.get("/api/status")
def status():
    return jsonify({
        "app": APP_NAME,
        "initialized": is_initialized(),
        "authenticated": valid_session(),
        "vault_home": str(VAULT_HOME),
    })


@app.get("/api/files")
@auth_required
def api_list_files():
    return jsonify({"files": list_files(request.args.get("q", ""))})


@app.post("/api/files")
@auth_required
def api_upload_file():
    if "file" not in request.files:
        return jsonify({"error": "No file field supplied."}), 400
    uploaded = request.files["file"]
    if not uploaded.filename:
        return jsonify({"error": "Empty filename."}), 400

    payload = request.form.to_dict()
    file_id = uuid.uuid4().hex
    tmp_path = VAULT_HOME / f"tmp-{file_id}.bin"
    out_path = FILES_DIR / f"{file_id}.pcv"

    try:
        uploaded.save(tmp_path)
        sha = hashlib.sha256()
        size = 0
        with open(tmp_path, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                sha.update(chunk)
                size += len(chunk)

        encrypted_size = encrypt_file(tmp_path, out_path, file_id, sha.hexdigest())
        meta_key = derive_meta_key()
        now = time.time()
        with db() as conn:
            conn.execute(
                """
                INSERT INTO files
                (file_id, name_ct, mime_ct, tags_ct, note_ct, sha256, size, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    file_id,
                    encrypt_text(uploaded.filename, meta_key),
                    encrypt_text(uploaded.content_type or "", meta_key),
                    encrypt_text(payload.get("tags", ""), meta_key),
                    encrypt_text(payload.get("note", ""), meta_key),
                    sha.hexdigest(),
                    size,
                    now,
                    now,
                ),
            )
            conn.commit()

        return jsonify({
            "ok": True,
            "id": file_id,
            "sha256": sha.hexdigest(),
            "size": size,
            "encrypted_size": encrypted_size,
        })
    except Exception as exc:
        for path in (tmp_path, out_path):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        return jsonify({"error": str(exc)}), 500
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


@app.get("/api/files/<file_id>/download")
@auth_required
def api_download_file(file_id):
    with db() as conn:
        row = conn.execute("SELECT * FROM files WHERE file_id = ?", (file_id,)).fetchone()
    if not row:
        return jsonify({"error": "File not found."}), 404
    public = file_row_to_public(row)
    try:
        return Response(
            decrypt_file_stream(file_id, row["sha256"]),
            headers={
                "Content-Disposition": f'attachment; filename="{public["name"]}"',
                "X-Blackbox-SHA256": row["sha256"],
            },
        )
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.delete("/api/files/<file_id>")
@auth_required
def api_delete_file(file_id):
    with db() as conn:
        row = conn.execute("SELECT * FROM files WHERE file_id = ?", (file_id,)).fetchone()
        if not row:
            return jsonify({"error": "File not found."}), 404
        conn.execute("DELETE FROM files WHERE file_id = ?", (file_id,))
        conn.commit()
    try:
        (FILES_DIR / f"{file_id}.pcv").unlink()
    except FileNotFoundError:
        pass
    return jsonify({"ok": True})


@app.get("/api/manifest")
@auth_required
def api_manifest():
    data = {
        "app": APP_NAME,
        "exported_at": iso_now(),
        "vault_home": str(VAULT_HOME),
        "files": list_files(""),
    }
    return jsonify(data)


if __name__ == "__main__":
    ensure_dirs()
    init_db()
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8787"))
    debug = os.environ.get("DEBUG", "0") == "1"
    print(f"{APP_NAME} listening on http://{host}:{port}")
    print(f"Vault home: {VAULT_HOME}")
    app.run(host=host, port=port, debug=debug)
