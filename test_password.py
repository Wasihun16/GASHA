
from password_utils import hash_password, verify_password

password = "GashaDemoPassword123!"

# Generate the password hash
hashed = hash_password(password)

print("Original password:", password)
print("Argon2 hash:", hashed)

# Verify the correct password
print("Correct password:", verify_password(password, hashed))

# Verify an incorrect password
print("Wrong password:", verify_password("WrongPassword", hashed))
