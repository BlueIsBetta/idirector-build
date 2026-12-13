"""Auth for iDIRECTORBuild by Billy Fouts.

Salted iterated HMAC-SHA256 password hashes (browser-safe), hashed session tokens, strict
email validation so SQL-injection-shaped input is denied with a
generic error before it ever reaches a query.
"""
import hashlib
import hmac
import re
import secrets

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
ROLES = ("admin", "member")


class AuthError(Exception):
    """Generic auth failure; never leaks SQL or account detail."""


def valid_email(email):
    return isinstance(email, str) and bool(EMAIL_RE.match(email.strip()))


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    key = bytes.fromhex(salt)
    digest = hmac.new(key, str(password).encode(), hashlib.sha256).digest()
    for _ in range(29999):
        digest = hmac.new(key, digest, hashlib.sha256).digest()
    return salt, digest.hex()


def check_password(password, salt, expected):
    _, digest = hash_password(password, salt)
    return hmac.compare_digest(digest, expected)


def new_token():
    return secrets.token_urlsafe(32)


def token_hash(token):
    return hashlib.sha256(str(token).encode()).hexdigest()


def require_role(user, role):
    if not user or user.get("role") != role:
        raise AuthError("forbidden")
    return True
