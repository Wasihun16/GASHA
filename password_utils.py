
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError

# Create an Argon2 password hasher
ph = PasswordHasher()


def hash_password(password):
    """Convert a password into a secure Argon2 hash."""
    return ph.hash(password)


def verify_password(password, password_hash):
    """Check whether a password matches its stored hash."""
    try:
        return ph.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError):
        return False
