"""Cryptographic QR token signing, verification, and SVG rendering via segno."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import secrets
from dataclasses import dataclass

import segno
from flask import current_app, has_app_context

TOKEN_VERSION = "GP1"


class QRVerificationError(ValueError):
    """Raised when a QR token is malformed or fails HMAC verification."""

    def __init__(self, message: str, *, code: str = "invalid_token") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class ParsedQRToken:
    """Decoded and HMAC-verified QR pass token."""

    version: str
    pass_code: str
    qr_nonce: str


def _resolve_secret_key(secret_key: str | None) -> bytes:
    """Resolve and validate the HMAC signing key."""
    key = secret_key
    if key is None and has_app_context():
        key = current_app.config.get("SECRET_KEY")
    if not key or not isinstance(key, str):
        raise ValueError("SECRET_KEY must be configured for QR token signing.")
    return key.encode("utf-8")


def _compute_hmac_hex(secret_bytes: bytes, message: str) -> str:
    """Compute an HMAC-SHA256 hex signature over a canonical token message."""
    return hmac.new(secret_bytes, message.encode("utf-8"), hashlib.sha256).hexdigest()


def generate_qr_nonce() -> str:
    """Generate a cryptographically random 192-bit URL-safe nonce."""
    return secrets.token_urlsafe(24)


def build_qr_token(
    pass_code: str,
    qr_nonce: str,
    *,
    secret_key: str | None = None,
) -> str:
    """Build an HMAC-SHA256 signed QR payload string for a gate pass."""
    clean_code = (pass_code or "").strip()
    clean_nonce = (qr_nonce or "").strip()
    if not clean_code or "." in clean_code:
        raise ValueError("Invalid pass_code for QR token generation.")
    if not clean_nonce or "." in clean_nonce:
        raise ValueError("Invalid qr_nonce for QR token generation.")

    secret_bytes = _resolve_secret_key(secret_key)
    message = f"{TOKEN_VERSION}.{clean_code}.{clean_nonce}"
    signature = _compute_hmac_hex(secret_bytes, message)
    return f"{message}.{signature}"


def verify_qr_token(
    raw_token: str,
    *,
    secret_key: str | None = None,
) -> ParsedQRToken:
    """Verify token syntax and HMAC-SHA256 signature in constant time."""
    if not isinstance(raw_token, str):
        raise QRVerificationError("QR token must be a string.", code="invalid_format")

    cleaned = raw_token.strip()
    parts = cleaned.split(".")
    if len(parts) != 4:
        raise QRVerificationError("Malformed QR token structure.", code="invalid_format")

    version, pass_code, qr_nonce, provided_sig = parts
    if version != TOKEN_VERSION or not pass_code or not qr_nonce or len(provided_sig) != 64:
        raise QRVerificationError("Unsupported or incomplete QR token.", code="invalid_format")

    secret_bytes = _resolve_secret_key(secret_key)
    expected_sig = _compute_hmac_hex(secret_bytes, f"{version}.{pass_code}.{qr_nonce}")
    if not hmac.compare_digest(expected_sig, provided_sig.lower()):
        raise QRVerificationError("QR token signature verification failed.", code="invalid_signature")

    return ParsedQRToken(version=version, pass_code=pass_code, qr_nonce=qr_nonce)


def render_qr_svg(qr_token: str, *, scale: int = 5) -> str:
    """Render a signed QR token as an inline-ready UTF-8 SVG string."""
    qr = segno.make(qr_token, error="m")
    buffer = io.BytesIO()
    qr.save(
        buffer,
        kind="svg",
        scale=max(1, int(scale)),
        xmldecl=False,
        svgclass="qr-code-svg",
        nl=False,
    )
    return buffer.getvalue().decode("utf-8")


def render_qr_data_uri(qr_token: str, *, scale: int = 5) -> str:
    """Render a signed QR token as a base64 SVG data URI safe for HTML <img> tags."""
    svg_bytes = render_qr_svg(qr_token, scale=scale).encode("utf-8")
    encoded = base64.b64encode(svg_bytes).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"
