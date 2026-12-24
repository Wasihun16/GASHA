
import os
import base64

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_key():
    """Generate a secure 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_message(message, key):
    """Encrypt a message using AES-256-GCM."""

    aes = AESGCM(key)

    # Generate a unique 12-byte nonce for this encryption
    nonce = os.urandom(12)

    # Encrypt the message
    encrypted_data = aes.encrypt(
        nonce,
        message.encode("utf-8"),
        None
    )

    # Combine nonce and encrypted data
    combined = nonce + encrypted_data

    # Convert bytes into printable Base64 text
    return base64.b64encode(combined).decode("utf-8")


def decrypt_message(encrypted_message, key):
    """Decrypt and authenticate an AES-GCM message."""

    combined = base64.b64decode(encrypted_message)

    # Extract nonce
    nonce = combined[:12]

    # Extract encrypted data
    encrypted_data = combined[12:]

    aes = AESGCM(key)

    decrypted_data = aes.decrypt(
        nonce,
        encrypted_data,
        None
    )

    return decrypted_data.decode("utf-8")
