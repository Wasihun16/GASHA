from password_utils import hash_password, verify_password
import base64
import binascii

from flask import Flask, render_template, request

from cryptography.exceptions import InvalidTag
from crypto_utils import generate_key, encrypt_message, decrypt_message

app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/encrypt", methods=["GET", "POST"])
def encrypt():
    encrypted_message = None
    secret_key = None
    

    if request.method == "POST":
        message = request.form.get("message", "")

        if message.strip():
            key = generate_key()

            encrypted_message = encrypt_message(message, key)

            secret_key = base64.b64encode(key).decode("utf-8")

    return render_template(
        "encrypt.html",
        encrypted_message=encrypted_message,
        secret_key=secret_key
    )


@app.route("/decrypt", methods=["POST"])
def decrypt():
    decrypted_message = None
    error = None

    encrypted_message = request.form.get("encrypted_message", "").strip()
    secret_key = request.form.get("secret_key", "").strip()

    try:
        key = base64.b64decode(secret_key, validate=True)
        encrypted_data = base64.b64decode(
            encrypted_message,
            validate=True
        )

        if len(key) != 32:
            raise ValueError("Invalid key length.")

        if len(encrypted_data) < 28:
            raise ValueError("Invalid encrypted message.")

        decrypted_message = decrypt_message(encrypted_message, key)

    except (ValueError, binascii.Error, InvalidTag):
        error = "Decryption failed. Check your encrypted message and secret key."

    return render_template(
        "encrypt.html",
        decrypted_message=decrypted_message,
        error=error
    )
@app.route("/password", methods=["GET", "POST"])
def password():
    hashed_password = None
    verification_result = None
    error = None

    if request.method == "POST":
        action = request.form.get("action")

        if action == "hash":
            entered_password = request.form.get("password", "")

            if entered_password:
                hashed_password = hash_password(entered_password)
            else:
                error = "Please enter a password."

        elif action == "verify":
            entered_password = request.form.get("password", "")
            stored_hash = request.form.get("stored_hash", "").strip()

            if entered_password and stored_hash:
                try:
                    verification_result = verify_password(
                        entered_password,
                        stored_hash
                    )
                except Exception:
                    verification_result = False
            else:
                error = "Enter both the password and its stored hash."

    return render_template(
        "password.html",
        hashed_password=hashed_password,
        verification_result=verification_result,
        error=error
    )

if __name__ == "__main__":
    app.run(debug=True)
