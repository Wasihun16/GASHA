
from crypto_utils import generate_key, encrypt_message, decrypt_message

# Generate a key
key = generate_key()

# Original message
message = "Welcome to GASHA Cybersecurity!"

# Encrypt
encrypted = encrypt_message(message, key)

# Decrypt
decrypted = decrypt_message(encrypted, key)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)

print("Success:", message == decrypted)
