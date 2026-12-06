
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# PasswordHasher uses Argon2id by default.
_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    """Generate an Argon2id password hash."""
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a password against its stored hash."""
    try:
        return _hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def needs_rehash(password_hash: str) -> bool:
    """Check whether the hash uses outdated parameters."""
    return _hasher.check_needs_rehash(password_hash)
