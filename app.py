
import os
import base64
import binascii
import hashlib
import hmac
import markdown
import bleach

from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    session,
    redirect,
    url_for,
    flash
)

from cryptography.exceptions import InvalidTag

from crypto_utils import (
    generate_key,
    encrypt_message,
    decrypt_message
)

from password_utils import (
    hash_password,
    verify_password
)

from database import (
    initialize_database,
    create_user,
    get_user
)

from ai_service import ask_gasha_ai


# =========================
# FLASK CONFIGURATION
# =========================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "GASHA_SECRET_KEY",
    "development-only-change-this-secret"
)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("GASHA_HTTPS", "false").lower() == "true"
)

# Maximum request size: 16 MB
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

# Initialize database
initialize_database()


# =========================
# LOGIN PROTECTION
# =========================

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:

            flash("Please log in first.")

            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# =========================
# HOME PAGE
# =========================

@app.route("/")
def home():

    return render_template("index.html")


# =========================
# ENCRYPTION
# =========================

@app.route("/encrypt", methods=["GET", "POST"])
@login_required
def encrypt():

    encrypted_message = None
    secret_key = None
    decrypted_message = None
    error = None

    if request.method == "POST":

        message = request.form.get("message", "")

        if message.strip():

            try:

                key = generate_key()

                encrypted_message = encrypt_message(
                    message,
                    key
                )

                secret_key = base64.b64encode(
                    key
                ).decode("utf-8")

            except Exception:

                error = "Encryption failed. Please try again."

        else:

            error = "Please enter a message to encrypt."

    return render_template(
        "encrypt.html",
        encrypted_message=encrypted_message,
        secret_key=secret_key,
        decrypted_message=decrypted_message,
        error=error
    )


# =========================
# DECRYPTION
# =========================

@app.route("/decrypt", methods=["POST"])
@login_required
def decrypt():

    decrypted_message = None
    error = None

    encrypted_message = request.form.get(
        "encrypted_message", ""
    ).strip()

    secret_key = request.form.get(
        "secret_key", ""
    ).strip()

    try:

        key = base64.b64decode(
            secret_key,
            validate=True
        )

        encrypted_data = base64.b64decode(
            encrypted_message,
            validate=True
        )

        if len(key) != 32:
            raise ValueError("Invalid key length.")

        if len(encrypted_data) < 28:
            raise ValueError("Invalid encrypted message.")

        decrypted_message = decrypt_message(
            encrypted_message,
            key
        )

    except (
        ValueError,
        binascii.Error,
        InvalidTag
    ):

        error = (
            "Decryption failed. Check your encrypted "
            "message and secret key."
        )

    return render_template(
        "encrypt.html",
        encrypted_message=None,
        secret_key=None,
        decrypted_message=decrypted_message,
        error=error
    )


# =========================
# FILE INTEGRITY
# =========================

@app.route("/integrity", methods=["GET", "POST"])
@login_required
def integrity():

    file_hash = None
    result = None
    error = None

    if request.method == "POST":

        uploaded_file = request.files.get("file")

        expected_hash = request.form.get(
            "expected_hash", ""
        ).strip()

        if not uploaded_file or not uploaded_file.filename:

            error = "Please select a file."

        else:

            try:

                sha256 = hashlib.sha256()

                while True:

                    chunk = uploaded_file.stream.read(4096)

                    if not chunk:
                        break

                    sha256.update(chunk)

                file_hash = sha256.hexdigest()

                if expected_hash:

                    if len(expected_hash) != 64:

                        result = "Invalid SHA-256 hash format."

                    elif hmac.compare_digest(
                        file_hash.lower(),
                        expected_hash.lower()
                    ):

                        result = (
                            "MATCH: File integrity verified."
                        )

                    else:

                        result = (
                            "MISMATCH: File contents differ "
                            "from the expected hash."
                        )

            except OSError:

                error = "Unable to read the uploaded file."

    return render_template(
        "integrity.html",
        file_hash=file_hash,
        result=result,
        error=error
    )


# =========================
# PASSWORD SECURITY
# =========================

@app.route("/password", methods=["GET", "POST"])
@login_required
def password():

    hashed_password = None
    verification_result = None
    error = None

    if request.method == "POST":

        action = request.form.get("action")

        if action == "hash":

            entered_password = request.form.get(
                "password", ""
            )

            if entered_password:

                try:

                    hashed_password = hash_password(
                        entered_password
                    )

                except Exception:

                    error = "Password hashing failed."

            else:

                error = "Please enter a password."

        elif action == "verify":

            entered_password = request.form.get(
                "password", ""
            )

            stored_hash = request.form.get(
                "stored_hash", ""
            ).strip()

            if entered_password and stored_hash:

                try:

                    verification_result = verify_password(
                        entered_password,
                        stored_hash
                    )

                except Exception:

                    verification_result = False

            else:

                error = (
                    "Enter both the password and "
                    "its stored hash."
                )

        else:

            error = "Invalid password security action."

    return render_template(
        "password.html",
        hashed_password=hashed_password,
        verification_result=verification_result,
        error=error
    )


# =========================
# USER REGISTRATION
# =========================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        if not username or not password:

            flash("Please complete all fields.")

        elif len(username) < 3:

            flash(
                "Username must contain at least 3 characters."
            )

        elif len(password) < 8:

            flash(
                "Password must contain at least 8 characters."
            )

        else:

            success = create_user(
                username,
                password
            )

            if success:

                flash(
                    "Account created successfully. Please log in."
                )

                return redirect(url_for("login"))

            flash("That username is already registered.")

    return render_template("register.html")


# =========================
# USER LOGIN
# =========================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        user = get_user(username)

        if user and verify_password(
            password,
            user["password_hash"]
        ):

            session.clear()

            session["user_id"] = user["id"]
            session["username"] = user["username"]

            return redirect(url_for("dashboard"))

        flash("Invalid username or password.")

    return render_template("login.html")


# =========================
# USER DASHBOARD
# =========================

@app.route("/dashboard")
@login_required
def dashboard():

    return render_template(
        "dashboard.html",
        username=session["username"]
    )


# =========================
# GASHA AI ASSISTANT
# =========================

@app.route("/ai-assistant", methods=["GET", "POST"])
@login_required
def ai_assistant():

    question = ""
    answer = None
    answer_html = None
    error = None

    if request.method == "POST":

        question = request.form.get(
            "question", ""
        ).strip()

        if not question:

            error = "Please enter your question."

        elif len(question) > 2000:

            error = (
                "Your question must not exceed 2000 characters."
            )

        else:

            try:

                answer = ask_gasha_ai(question)

                if answer:

                    # Convert Markdown to HTML
                    rendered_html = markdown.markdown(
                        answer,
                        extensions=["extra", "fenced_code"]
                    )

                    # Sanitize generated HTML
                    answer_html = bleach.clean(
                        rendered_html,
                        tags={
                            "p", "br", "strong", "b", "em", "i",
                            "h1", "h2", "h3", "h4", "h5", "h6",
                            "ul", "ol", "li", "blockquote",
                            "code", "pre", "hr", "a",
                            "table", "thead", "tbody", "tr",
                            "th", "td"
                        },
                        attributes={
                            "a": ["href", "title"],
                            "code": ["class"]
                        },
                        protocols={
                            "http", "https", "mailto"
                        },
                        strip=True
                    )

                else:

                    error = "GASHA AI could not generate a response."

            except Exception as exception:

                app.logger.exception(
                    "GASHA AI response processing failed"
                )

                error = (
                    "GASHA AI is temporarily unavailable. "
                    "Please try again later."
                )

    return render_template(
        "ai_assistant.html",
        question=question,
        answer=answer,
        answer_html=answer_html,
        error=error
    )


# =========================
# USER LOGOUT
# =========================

@app.route("/logout")
@login_required
def logout():

    session.clear()

    flash("You have logged out successfully.")

    return redirect(url_for("home"))


# =========================
# RUN APPLICATION
# =========================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
