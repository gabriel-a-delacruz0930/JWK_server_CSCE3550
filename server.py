import base64
import hashlib
import json
import os
import sqlite3
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, request

DB_FILE = "totally_not_my_privateKeys.db"
app = Flask(__name__)
ph = PasswordHasher()

# Optional rate limiter state: ip -> deque of timestamps
request_log = defaultdict(deque)


def get_aes_key() -> bytes:
    """Derive a 32-byte AES-256 key from NOT_MY_KEY environment variable."""
    secret = os.environ.get("NOT_MY_KEY")
    if not secret:
        raise RuntimeError("NOT_MY_KEY environment variable is not set.")
    return hashlib.sha256(secret.encode("utf-8")).digest()


def encrypt_pem(pem_bytes: bytes) -> bytes:
    """Encrypt PEM bytes using AES-256-GCM (nonce prepended to ciphertext)."""
    aesgcm = AESGCM(get_aes_key())
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, pem_bytes, None)
    return nonce + ciphertext


def decrypt_pem(blob: bytes) -> bytes:
    """Decrypt AES-256-GCM blob back to PEM bytes."""
    aesgcm = AESGCM(get_aes_key())
    nonce = blob[:12]
    ciphertext = blob[12:]
    return aesgcm.decrypt(nonce, ciphertext, None)


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def generate_rsa_pem() -> bytes:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def init_db_and_keys() -> None:
    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS keys(
            kid INTEGER PRIMARY KEY AUTOINCREMENT,
            key BLOB NOT NULL,
            exp INTEGER NOT NULL
        );
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            email TEXT UNIQUE,
            date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP
        );
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS auth_logs(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_ip TEXT NOT NULL,
            request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            user_id INTEGER,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        """
    )

    now = int(time.time())

    # Ensure at least one expired key and one valid key exist
    cur.execute("SELECT COUNT(*) AS cnt FROM keys WHERE exp <= ?;", (now,))
    if cur.fetchone()["cnt"] == 0:
        expired_enc = encrypt_pem(generate_rsa_pem())
        cur.execute("INSERT INTO keys(key, exp) VALUES (?, ?);", (expired_enc, now - 3600))

    cur.execute("SELECT COUNT(*) AS cnt FROM keys WHERE exp > ?;", (now,))
    if cur.fetchone()["cnt"] == 0:
        valid_enc = encrypt_pem(generate_rsa_pem())
        cur.execute("INSERT INTO keys(key, exp) VALUES (?, ?);", (valid_enc, now + 3600))

    conn.commit()
    conn.close()


def b64url_uint(val: int) -> str:
    raw = val.to_bytes((val.bit_length() + 7) // 8, byteorder="big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def is_rate_limited(ip: str, limit: int = 10, window_sec: float = 1.0) -> bool:
    now = time.monotonic()
    q = request_log[ip]
    while q and now - q[0] >= window_sec:
        q.popleft()
    if len(q) >= limit:
        return True
    q.append(now)
    return False


@app.route("/.well-known/jwks.json", methods=["GET"])
def jwks():
    now = int(time.time())
    conn = get_db()
    rows = conn.execute("SELECT kid, key FROM keys WHERE exp > ?;", (now,)).fetchall()
    conn.close()

    keys_out = []
    for row in rows:
        pem_bytes = decrypt_pem(row["key"])
        priv_key = serialization.load_pem_private_key(pem_bytes, password=None)
        pub_numbers = priv_key.public_key().public_numbers()
        keys_out.append(
            {
                "kty": "RSA",
                "kid": str(row["kid"]),
                "use": "sig",
                "alg": "RS256",
                "n": b64url_uint(pub_numbers.n),
                "e": b64url_uint(pub_numbers.e),
            }
        )

    return jsonify({"keys": keys_out}), 200


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    email = data.get("email")

    if not username:
        return jsonify({"error": "username is required"}), 400

    raw_password = str(uuid.uuid4())
    password_hash = ph.hash(raw_password)

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users(username, password_hash, email) VALUES (?, ?, ?);",
            (username, password_hash, email),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"error": "username or email already exists"}), 409
    finally:
        if conn:
            conn.close()

    return jsonify({"password": raw_password}), 201


@app.route("/auth", methods=["POST"])
def auth():
    client_ip = request.remote_addr or "127.0.0.1"

    # Rate limit: max 10 requests/sec; do NOT log rejected requests
    if is_rate_limited(client_ip, limit=10, window_sec=1.0):
        return jsonify({"error": "Too Many Requests"}), 429

    expired_param = request.args.get("expired")
    now = int(time.time())

    conn = get_db()
    if expired_param is not None:
        row = conn.execute(
            "SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY kid DESC LIMIT 1;",
            (now,),
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid DESC LIMIT 1;",
            (now,),
        ).fetchone()

    if row is None:
        conn.close()
        return jsonify({"error": "No matching signing key found"}), 500

    # Resolve user_id if username is sent in JSON payload
    body = request.get_json(silent=True) or {}
    username = body.get("username")
    user_id = None
    if username:
        user_row = conn.execute(
            "SELECT id FROM users WHERE username = ?;", (username,)
        ).fetchone()
        if user_row:
            user_id = user_row["id"]
            conn.execute(
                "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?;",
                (user_id,),
            )

    pem_bytes = decrypt_pem(row["key"])
    exp_dt = datetime.fromtimestamp(row["exp"], tz=timezone.utc)
    payload = {
        "sub": username or "userABC",
        "iat": datetime.now(timezone.utc),
        "exp": exp_dt,
    }
    token = jwt.encode(
        payload,
        pem_bytes,
        algorithm="RS256",
        headers={"kid": str(row["kid"])},
    )

    conn.execute(
        "INSERT INTO auth_logs(request_ip, user_id) VALUES (?, ?);",
        (client_ip, user_id),
    )
    conn.commit()
    conn.close()

    return jsonify({"token": token}), 200


if __name__ == "__main__":
    init_db_and_keys()
    app.run(host="127.0.0.1", port=8080, debug=False)