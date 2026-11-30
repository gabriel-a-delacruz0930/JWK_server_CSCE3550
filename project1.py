import base64
import time
import uuid

import jwt
from Crypto.PublicKey import RSA
from fastapi import FastAPI

app = FastAPI()


def int_to_base64url(val: int) -> str:
    """Encode a non-negative integer as an unpadded base64url string."""
    if val < 0:
        raise ValueError("Value must be non-negative")
    byte_length = max(1, (val.bit_length() + 7) // 8)
    val_bytes = val.to_bytes(byte_length, "big")
    return base64.urlsafe_b64encode(val_bytes).rstrip(b"=").decode("utf-8")


class KeyStore:
    """Manages RSA signing key pairs and expiration checks in memory."""

    def __init__(self) -> None:
        """Initialize the key store with one valid key and one expired key."""
        self._keys = [
            self._create_key_pair(expires_in_seconds=3600),
            self._create_key_pair(expires_in_seconds=-3600),
        ]

    @staticmethod
    def _create_key_pair(expires_in_seconds: int) -> dict:
        """Generate a 2048-bit RSA key pair with a UUID kid and epoch expiry."""
        private_key = RSA.generate(2048)
        return {
            "kid": str(uuid.uuid4()),
            "private_key": private_key,
            "public_key": private_key.publickey(),
            "expiry": int(time.time()) + expires_in_seconds,
        }

    def active_keys(self, current_time: int) -> list[dict]:
        """Return all key entries whose expiration timestamp is in the future."""
        return [key for key in self._keys if key["expiry"] > current_time]

    def signing_key(self, expired: bool = False, current_time: int | None = None) -> dict:
        """Select an expired or active key to sign a token."""
        now = int(time.time()) if current_time is None else current_time
        if expired:
            for key in self._keys:
                if key["expiry"] <= now:
                    return key
            return self._keys[-1]

        for key in self._keys:
            if key["expiry"] > now:
                return key
        return self._keys[0]


key_store = KeyStore()


@app.get("/.well-known/jwks.json")
def get_jwks() -> dict:
    """Return active RSA public keys formatted as a JWKS document."""
    current_time = int(time.time())
    jwks_keys = []

    for key in key_store.active_keys(current_time):
        pub = key["public_key"]
        jwks_keys.append(
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": key["kid"],
                "n": int_to_base64url(pub.n),
                "e": int_to_base64url(pub.e),
            }
        )

    return {"keys": jwks_keys}


@app.post("/auth")
def authenticate(expired: bool = False) -> dict:
    """Issue a signed RS256 JWT using an active or expired RSA private key."""
    target_key = key_store.signing_key(expired=expired)

    # PyJWT expects a PEM-encoded private key for RS256 signing.
    pem_private_key = target_key["private_key"].export_key("PEM")
    headers = {"kid": target_key["kid"]}
    payload = {
        "sub": "fake-user",
        "exp": target_key["expiry"],
    }

    token = jwt.encode(payload, pem_private_key, algorithm="RS256", headers=headers)
    return {"token": token}