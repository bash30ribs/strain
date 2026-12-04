"""End-to-end encryption (HKDF-SHA256 + AES-256-GCM) and replay protection for Strain."""

from __future__ import annotations

import base64
import json
import os
import threading
import time
from collections import deque
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

E2EE_VERSION = 1
E2EE_SALT = b"strain-e2e-salt-v1"
E2EE_INFO = b"strain-e2e-aesgcm-v1"
E2EE_DEFAULT_AAD = "strain-e2e-v1"


class E2EEError(ValueError):
    """Raised when an E2EE frame fails decryption, validation, or replay checks."""


def derive_e2e_key(pairing_token: str) -> bytes:
    """Derive a deterministic 256-bit AES-GCM key from the pairing bearer token."""
    raw_tok = (pairing_token or "").strip().encode("utf-8")
    if len(raw_tok) < 16:
        raise E2EEError("Pairing token too short for E2EE key derivation.")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=E2EE_SALT,
        info=E2EE_INFO,
    )
    return hkdf.derive(raw_tok)


def b64_encode(raw: bytes) -> str:
    """Encode raw bytes using standard base64 ASCII string."""
    return base64.b64encode(raw).decode("ascii")


def b64_decode(text: str) -> bytes:
    """Decode standard base64 string strictly."""
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise E2EEError("Invalid base64 encoding in E2EE payload.") from exc


def encrypt_envelope(
    key: bytes,
    payload: dict[str, Any],
    *,
    aad: str = E2EE_DEFAULT_AAD,
) -> dict[str, Any]:
    """Encrypt a JSON-serializable dict using AES-256-GCM with a fresh 96-bit nonce."""
    nonce = os.urandom(12)
    plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad.encode("utf-8"))
    return {
        "v": E2EE_VERSION,
        "nonce": b64_encode(nonce),
        "aad": aad,
        "ct": b64_encode(ciphertext),
    }


def decrypt_envelope(
    key: bytes,
    envelope: dict[str, Any],
    *,
    expected_aad: str = E2EE_DEFAULT_AAD,
) -> dict[str, Any]:
    """Decrypt and authenticate an AES-256-GCM E2EE envelope."""
    if not isinstance(envelope, dict):
        raise E2EEError("E2EE envelope must be a JSON object.")
    if int(envelope.get("v") or 0) != E2EE_VERSION:
        raise E2EEError("Unsupported E2EE protocol version.")
    aad = str(envelope.get("aad") or "")
    if aad != expected_aad:
        raise E2EEError("Unexpected E2EE AAD context.")
    nonce_b64 = envelope.get("nonce")
    ct_b64 = envelope.get("ct")
    if not isinstance(nonce_b64, str) or not isinstance(ct_b64, str):
        raise E2EEError("Missing E2EE nonce or ciphertext.")
    nonce = b64_decode(nonce_b64)
    if len(nonce) != 12:
        raise E2EEError("E2EE nonce must be exactly 12 bytes.")
    ct = b64_decode(ct_b64)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ct, aad.encode("utf-8"))
    except InvalidTag as exc:
        raise E2EEError("E2EE authentication tag verification failed.") from exc
    try:
        parsed = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise E2EEError("Decrypted E2EE payload is not valid JSON.") from exc
    if not isinstance(parsed, dict):
        raise E2EEError("Decrypted E2EE payload must be a JSON object.")
    return parsed


class ReplayGuard:
    """Bounded replay window preventing reuse of E2EE nonces and stale messages."""

    def __init__(self, *, max_nonces: int = 4096, max_skew_seconds: float = 180.0) -> None:
        self._max_nonces = max_nonces
        self._max_skew = max_skew_seconds
        self._seen: set[str] = set()
        self._order: deque[str] = deque()
        self._lock = threading.Lock()

    def check_and_record(self, nonce_b64: str, timestamp_sec: float | int | None) -> None:
        if timestamp_sec is None:
            raise E2EEError("Missing timestamp in E2EE frame.")
        try:
            ts = float(timestamp_sec)
        except (TypeError, ValueError) as exc:
            raise E2EEError("Invalid timestamp in E2EE frame.") from exc
        now = time.time()
        if abs(now - ts) > self._max_skew:
            raise E2EEError("E2EE message timestamp expired outside allowed clock window.")
        with self._lock:
            if nonce_b64 in self._seen:
                raise E2EEError("Duplicate E2EE nonce rejected (replay protection).")
            if len(self._order) >= self._max_nonces:
                evicted = self._order.popleft()
                self._seen.discard(evicted)
            self._order.append(nonce_b64)
            self._seen.add(nonce_b64)
