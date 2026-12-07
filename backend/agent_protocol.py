"""Small, versioned primitives for machine enrollment and credentials."""

import hashlib
import re
import secrets


_FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")
_URL_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
INVITATION_TTL_SECONDS = 900


def validate_fingerprint(value):
    """Return a normalized SHA-256 fingerprint or reject malformed input."""
    if not isinstance(value, str) or not _FINGERPRINT.fullmatch(value.lower()):
        raise ValueError("invalid server certificate fingerprint")
    return value.lower()


def create_invitation_token(cert_fingerprint):
    """Bind a 256-bit one-time secret to the server leaf certificate pin."""
    fingerprint = validate_fingerprint(cert_fingerprint)
    return f"v1.{fingerprint}.{secrets.token_urlsafe(32)}"


def parse_invitation_token(token):
    """Parse an invitation without accepting alternate/ambiguous encodings."""
    if not isinstance(token, str) or len(token) > 128:
        raise ValueError("invalid invitation token")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "v1" or not _URL_TOKEN.fullmatch(parts[2]):
        raise ValueError("invalid invitation token")
    try:
        fingerprint = validate_fingerprint(parts[1])
    except ValueError:
        raise ValueError("invalid invitation token") from None
    return {"version": 1, "cert_fingerprint": fingerprint, "secret": parts[2]}


def invitation_digest(token):
    """Hash an invitation token for storage; never persist the bearer value."""
    parse_invitation_token(token)
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def generate_agent_credential():
    """Create a persistent machine credential with 256 bits of entropy."""
    return f"ag1.{secrets.token_urlsafe(32)}"


def credential_digest(secret):
    """Return a stable one-way digest for a generated agent credential."""
    if not isinstance(secret, str) or not secret.startswith("ag1.") or not _URL_TOKEN.fullmatch(secret[4:]):
        raise ValueError("invalid agent credential")
    return hashlib.sha256(secret.encode("ascii")).hexdigest()

