"""CYBERSHIELD – Secure File Encryption and Decryption System.

Flask web application providing:
- User registration, login, salted password hashing, and session management
- AES-256-GCM authenticated file encryption with secure random 256-bit keys
- AES-256-GCM decryption with tag verification and error protection
- SHA-256 pre/post cryptographic file integrity verification
- Activity history audit logging (without storing keys or file contents)
- Cybersecurity awareness knowledge center
"""

from __future__ import annotations

import io
import logging
import os
import re
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta
from functools import wraps
from typing import Any, Callable, Dict, Optional, Tuple

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

import database
from decryption import DecryptionAuthError, DecryptionFormatError, decrypt_file
from encryption import encrypt_file
from integrity import compute_sha256_file, verify_file_integrity, verify_hashes

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
ENCRYPTED_FOLDER = os.path.join(BASE_DIR, "encrypted_files")
INSTANCE_FOLDER = os.path.join(BASE_DIR, "instance")

MAX_PLAINTEXT_SIZE = 16 * 1024 * 1024  # 16 MB
MAX_ENCRYPTED_SIZE = 20 * 1024 * 1024  # 20 MB (includes framing & GCM tag)
DOWNLOAD_TTL_SECONDS = 600  # 10 minutes

ALLOWED_ENCRYPT_EXTENSIONS = {
    ".txt", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".csv", ".json", ".xml", ".md", ".log", ".yaml", ".yml",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg",
    ".zip", ".tar", ".gz", ".py", ".c", ".cpp", ".java",
    ".html", ".css", ".js", ".sql", ".rtf", ".odt",
}
ALLOWED_DECRYPT_EXTENSIONS = {".enc"}

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("cybershield")

_DOWNLOAD_LOCK = threading.Lock()
_PENDING_ENCRYPTED_DOWNLOADS: Dict[str, Dict[str, Any]] = {}
_PENDING_DECRYPTED_DOWNLOADS: Dict[str, Dict[str, Any]] = {}


def _load_or_create_secret_key() -> bytes:
    """Load runtime session secret from env or create a random local instance key."""
    env_key = os.environ.get("CYBERSHIELD_SECRET_KEY")
    if env_key:
        return env_key.encode("utf-8")

    os.makedirs(INSTANCE_FOLDER, exist_ok=True)
    key_file = os.path.join(INSTANCE_FOLDER, ".flask_session_key")
    if os.path.exists(key_file):
        with open(key_file, "rb") as f:
            stored = f.read()
            if len(stored) >= 32:
                return stored

    generated = secrets.token_bytes(32)
    with open(key_file, "wb") as f:
        f.write(generated)
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return generated


def safe_join_directory(base_dir: str, filename: str) -> str:
    """Resolve a path strictly inside base_dir, raising ValueError on traversal."""
    real_base = os.path.realpath(base_dir)
    target = os.path.realpath(os.path.join(real_base, filename))
    if not target.startswith(real_base + os.sep):
        raise ValueError("Invalid file path detected.")
    return target


def validate_and_extract_filename(raw_filename: str, allowed_extensions: set[str]) -> Tuple[str, str]:
    """Validate uploaded filename for path traversal and allowed extension.

    Returns:
        Tuple of (sanitized_filename, lowercase_extension).
    """
    if not raw_filename or "\x00" in raw_filename:
        raise ValueError("Invalid or missing filename.")

    if ".." in raw_filename or "/" in raw_filename or "\\" in raw_filename:
        raise ValueError("Invalid filename: path traversal characters are not permitted.")

    safe_name = secure_filename(raw_filename)
    if not safe_name:
        raise ValueError("Filename contains unsupported characters.")

    _, ext = os.path.splitext(safe_name)
    ext_lower = ext.lower()
    if not ext_lower or ext_lower not in allowed_extensions:
        allowed_preview = ", ".join(sorted(allowed_extensions))
        raise ValueError(f"Unsupported file type '{ext_lower or 'none'}'. Allowed: {allowed_preview}")

    return safe_name, ext_lower


def cleanup_expired_downloads(user_id: Optional[int] = None) -> None:
    """Purge expired download artifacts or all downloads belonging to a logging-out user."""
    now = time.time()
    with _DOWNLOAD_LOCK:
        expired_enc = [
            token
            for token, item in _PENDING_ENCRYPTED_DOWNLOADS.items()
            if (user_id is not None and item["user_id"] == user_id)
            or (now - item["created_at"] > DOWNLOAD_TTL_SECONDS)
        ]
        for token in expired_enc:
            item = _PENDING_ENCRYPTED_DOWNLOADS.pop(token, None)
            if item and os.path.exists(item["path"]):
                try:
                    os.remove(item["path"])
                except OSError:
                    pass

        expired_dec = [
            token
            for token, item in _PENDING_DECRYPTED_DOWNLOADS.items()
            if (user_id is not None and item["user_id"] == user_id)
            or (now - item["created_at"] > DOWNLOAD_TTL_SECONDS)
        ]
        for token in expired_dec:
            _PENDING_DECRYPTED_DOWNLOADS.pop(token, None)


def _save_temp_upload(file_storage: Any, allowed_extensions: set[str], max_size: int) -> Tuple[str, str, int]:
    """Validate and save an uploaded file to uploads/ using a UUID temp filename."""
    safe_name, ext = validate_and_extract_filename(
        file_storage.filename or "", allowed_extensions
    )
    temp_name = f"{uuid.uuid4().hex}{ext}"
    temp_path = safe_join_directory(UPLOAD_FOLDER, temp_name)

    file_storage.save(temp_path)
    file_size = os.path.getsize(temp_path)

    if file_size <= 0:
        _remove_file_silently(temp_path)
        raise ValueError("Uploaded file is empty (0 bytes).")
    if file_size > max_size:
        _remove_file_silently(temp_path)
        max_mb = max_size // (1024 * 1024)
        raise ValueError(f"File exceeds the maximum allowed size of {max_mb} MB.")

    return temp_path, safe_name, file_size


def _remove_file_silently(path: Optional[str]) -> None:
    """Remove a temporary file if it exists without raising."""
    if path and os.path.exists(path):
        try:
            os.remove(path)
        except OSError:
            pass


def _validate_password_strength(password: str) -> Optional[str]:
    """Return an error string if password does not meet security policy."""
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must include at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return "Password must include at least one numeric digit."
    return None


def create_app(test_config: Optional[Dict[str, Any]] = None) -> Flask:
    """Application factory creating and configuring the CyberShield Flask app."""
    app = Flask(__name__)
    app.secret_key = _load_or_create_secret_key()
    app.config.update(
        MAX_CONTENT_LENGTH=MAX_ENCRYPTED_SIZE + (1024 * 1024),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=4),
        TEMPLATES_AUTO_RELOAD=True,
    )
    if test_config:
        app.config.update(test_config)

    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(ENCRYPTED_FOLDER, exist_ok=True)
    database.init_db(app.config.get("DB_PATH"))

    def db_path() -> Optional[str]:
        return app.config.get("DB_PATH")

    def get_csrf_token() -> str:
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    def verify_csrf() -> bool:
        expected = session.get("csrf_token")
        provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
        return bool(expected and provided and secrets.compare_digest(expected, provided))

    @app.context_processor
    def inject_globals() -> Dict[str, Any]:
        user = None
        user_id = session.get("user_id")
        if user_id:
            user = database.get_user_by_id(user_id, db_path=db_path())
        return {
            "csrf_token": get_csrf_token,
            "current_user": user,
            "max_file_mb": MAX_PLAINTEXT_SIZE // (1024 * 1024),
            "allowed_extensions_list": sorted(ALLOWED_ENCRYPT_EXTENSIONS),
        }

    @app.template_filter("format_bytes")
    def format_bytes_filter(value: Any) -> str:
        size = int(value or 0)
        if size <= 0:
            return "0 B"
        units = ["B", "KB", "MB", "GB"]
        idx = 0
        float_size = float(size)
        while float_size >= 1024 and idx < len(units) - 1:
            float_size /= 1024.0
            idx += 1
        return f"{float_size:.0f} {units[idx]}" if idx == 0 else f"{float_size:.2f} {units[idx]}"

    @app.template_filter("format_dt")
    def format_dt_filter(iso_str: Any) -> str:
        if not iso_str:
            return "—"
        try:
            dt = datetime.fromisoformat(str(iso_str))
            return dt.strftime("%Y-%m-%d %H:%M UTC")
        except ValueError:
            return str(iso_str)

    @app.after_request
    def apply_security_headers(response: Any) -> Any:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        if request.path.startswith(("/api/", "/download/", "/login", "/register")):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        return response

    def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            user_id = session.get("user_id")
            if not user_id or not database.get_user_by_id(user_id, db_path=db_path()):
                session.clear()
                if request.path.startswith("/api/"):
                    return jsonify({"ok": False, "error": "Authentication required."}), 401
                flash("Please sign in to access CyberShield.", "warning")
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped

    @app.errorhandler(RequestEntityTooLarge)
    def handle_file_too_large(_err: RequestEntityTooLarge) -> Any:
        msg = "Uploaded file exceeds the maximum permitted size limit."
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": msg}), 413
        flash(msg, "error")
        return redirect(url_for("dashboard"))

    @app.errorhandler(404)
    def handle_not_found(_err: Any) -> Any:
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "Resource not found."}), 404
        return render_template("error.html", code=404, message="The requested page does not exist."), 404

    @app.errorhandler(500)
    def handle_server_error(_err: Any) -> Any:
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "An unexpected internal error occurred."}), 500
        return render_template("error.html", code=500, message="An unexpected security processing error occurred."), 500

    # ------------------------------------------------------------------
    # Authentication Routes
    # ------------------------------------------------------------------

    @app.route("/")
    def index() -> Any:
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login() -> Any:
        if session.get("user_id") and database.get_user_by_id(session["user_id"], db_path=db_path()):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            if not verify_csrf():
                flash("Security token mismatch. Please refresh and try again.", "error")
                return render_template("login.html"), 403

            identifier = (request.form.get("identifier") or "").strip()
            password = request.form.get("password") or ""

            if not identifier or not password:
                flash("Please enter both your username/email and password.", "error")
                return render_template("login.html"), 400

            user = (
                database.get_user_by_email(identifier, db_path=db_path())
                if "@" in identifier
                else database.get_user_by_username(identifier, db_path=db_path())
            )

            if not user or not check_password_hash(user["password_hash"], password):
                logger.warning("Failed login attempt.")
                flash("Invalid credentials. Please verify your username/email and password.", "error")
                return render_template("login.html"), 401

            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            logger.info("User authenticated successfully (user_id=%s).", user["id"])
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/register", methods=["GET", "POST"])
    def register() -> Any:
        if session.get("user_id") and database.get_user_by_id(session["user_id"], db_path=db_path()):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            if not verify_csrf():
                flash("Security token mismatch. Please refresh and try again.", "error")
                return render_template("register.html"), 403

            username = (request.form.get("username") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""

            if not USERNAME_PATTERN.match(username):
                flash("Username must be 3–32 characters using letters, numbers, underscores, or hyphens.", "error")
                return render_template("register.html"), 400

            if not EMAIL_PATTERN.match(email):
                flash("Please enter a valid email address.", "error")
                return render_template("register.html"), 400

            pw_err = _validate_password_strength(password)
            if pw_err:
                flash(pw_err, "error")
                return render_template("register.html"), 400

            if password != confirm_password:
                flash("Passwords do not match.", "error")
                return render_template("register.html"), 400

            if database.get_user_by_username(username, db_path=db_path()):
                flash("This username is already taken.", "error")
                return render_template("register.html"), 409

            if database.get_user_by_email(email, db_path=db_path()):
                flash("An account with this email already exists.", "error")
                return render_template("register.html"), 409

            password_hash = generate_password_hash(password)
            user_id = database.create_user(username, email, password_hash, db_path=db_path())
            logger.info("New user registered (user_id=%s).", user_id)

            flash("Account created successfully! Please sign in.", "success")
            return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout() -> Any:
        if not verify_csrf():
            abort(403)
        user_id = session.get("user_id")
        cleanup_expired_downloads(user_id=user_id)
        session.clear()
        logger.info("User logged out (user_id=%s).", user_id)
        flash("You have been signed out securely.", "success")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------
    # Dashboard & Module Pages
    # ------------------------------------------------------------------

    @app.route("/dashboard")
    @login_required
    def dashboard() -> Any:
        stats = database.get_user_stats(session["user_id"], db_path=db_path())
        return render_template("dashboard.html", active_page="dashboard", stats=stats)

    @app.route("/encrypt")
    @login_required
    def encrypt_page() -> Any:
        return render_template("encrypt.html", active_page="encrypt")

    @app.route("/decrypt")
    @login_required
    def decrypt_page() -> Any:
        return render_template("decrypt.html", active_page="decrypt")

    @app.route("/integrity")
    @login_required
    def integrity_page() -> Any:
        return render_template("integrity.html", active_page="integrity")

    @app.route("/history")
    @login_required
    def history_page() -> Any:
        activities = database.get_user_activities(session["user_id"], limit=100, db_path=db_path())
        return render_template("history.html", active_page="history", activities=activities)

    @app.route("/awareness")
    @login_required
    def awareness_page() -> Any:
        return render_template("awareness.html", active_page="awareness")

    # ------------------------------------------------------------------
    # JSON API Endpoints
    # ------------------------------------------------------------------

    @app.route("/api/stats", methods=["GET"])
    @login_required
    def api_stats() -> Any:
        stats = database.get_user_stats(session["user_id"], db_path=db_path())
        return jsonify({"ok": True, "stats": stats})

    @app.route("/api/activities", methods=["GET"])
    @login_required
    def api_activities() -> Any:
        op_type = request.args.get("operation_type")
        status = request.args.get("status")
        search = request.args.get("search")
        activities = database.get_user_activities(
            user_id=session["user_id"],
            operation_type=op_type,
            status=status,
            search=search,
            limit=100,
            db_path=db_path(),
        )
        return jsonify({"ok": True, "activities": activities})

    @app.route("/api/encrypt", methods=["POST"])
    @login_required
    def api_encrypt() -> Any:
        if not verify_csrf():
            return jsonify({"ok": False, "error": "Invalid security token. Please refresh the page."}), 403

        cleanup_expired_downloads()
        user_id = session["user_id"]

        if "file" not in request.files:
            return jsonify({"ok": False, "error": "Please select a file to encrypt."}), 400

        uploaded_file = request.files["file"]
        if not uploaded_file or not uploaded_file.filename:
            return jsonify({"ok": False, "error": "No file selected."}), 400

        temp_input_path: Optional[str] = None
        safe_name = "unknown"
        file_size = 0

        try:
            temp_input_path, safe_name, file_size = _save_temp_upload(
                uploaded_file, ALLOWED_ENCRYPT_EXTENSIONS, MAX_PLAINTEXT_SIZE
            )

            download_token = uuid.uuid4().hex
            encrypted_disk_name = f"{download_token}.enc"
            output_path = safe_join_directory(ENCRYPTED_FOLDER, encrypted_disk_name)

            result = encrypt_file(
                input_path=temp_input_path,
                output_path=output_path,
                original_filename=safe_name,
                max_file_size=MAX_PLAINTEXT_SIZE,
            )

            with _DOWNLOAD_LOCK:
                _PENDING_ENCRYPTED_DOWNLOADS[download_token] = {
                    "user_id": user_id,
                    "path": output_path,
                    "download_name": f"{result.original_filename}.enc",
                    "created_at": time.time(),
                }

            database.log_activity(
                user_id=user_id,
                filename=result.original_filename,
                operation_type="ENCRYPT",
                status="SUCCESS",
                file_size=result.original_size,
                sha256_hash=result.pre_sha256,
                integrity_status="RECORDED",
                details="Encrypted using AES-256-GCM; pre-encryption SHA-256 recorded.",
                db_path=db_path(),
            )

            # Security requirement: never expose encryption key in logs
            logger.info(
                "Encryption succeeded (user_id=%s, file=%s, bytes=%s).",
                user_id,
                result.original_filename,
                result.original_size,
            )

            return jsonify(
                {
                    "ok": True,
                    "filename": result.original_filename,
                    "encrypted_filename": f"{result.original_filename}.enc",
                    "original_size": result.original_size,
                    "encrypted_size": result.encrypted_size,
                    "pre_sha256": result.pre_sha256,
                    "encryption_key": result.key_hex,
                    "algorithm": "AES-256-GCM",
                    "nonce_bits": 96,
                    "tag_bits": 128,
                    "timestamp_utc": result.timestamp_utc,
                    "download_url": url_for("download_encrypted", token=download_token),
                }
            )

        except ValueError as exc:
            database.log_activity(
                user_id=user_id,
                filename=safe_name,
                operation_type="ENCRYPT",
                status="FAILED",
                file_size=file_size,
                integrity_status="N/A",
                details="Encryption validation rejected.",
                db_path=db_path(),
            )
            return jsonify({"ok": False, "error": str(exc)}), 400
        except Exception:
            logger.exception("Encryption operation failed unexpectedly (user_id=%s).", user_id)
            database.log_activity(
                user_id=user_id,
                filename=safe_name,
                operation_type="ENCRYPT",
                status="FAILED",
                file_size=file_size,
                integrity_status="N/A",
                details="Encryption failed due to processing error.",
                db_path=db_path(),
            )
            return jsonify({"ok": False, "error": "Encryption could not be completed safely."}), 500
        finally:
            _remove_file_silently(temp_input_path)

    @app.route("/api/decrypt", methods=["POST"])
    @login_required
    def api_decrypt() -> Any:
        if not verify_csrf():
            return jsonify({"ok": False, "error": "Invalid security token. Please refresh the page."}), 403

        cleanup_expired_downloads()
        user_id = session["user_id"]

        if "file" not in request.files:
            return jsonify({"ok": False, "error": "Please upload an encrypted (.enc) file."}), 400

        uploaded_file = request.files["file"]
        key_input = request.form.get("decryption_key") or ""
        expected_hash = (request.form.get("expected_sha256") or "").strip()

        if not uploaded_file or not uploaded_file.filename:
            return jsonify({"ok": False, "error": "No encrypted file selected."}), 400

        if not key_input.strip():
            return jsonify({"ok": False, "error": "Please enter the 64-character decryption key."}), 400

        temp_input_path: Optional[str] = None
        safe_name = "encrypted_upload.enc"
        file_size = 0

        try:
            temp_input_path, safe_name, file_size = _save_temp_upload(
                uploaded_file, ALLOWED_DECRYPT_EXTENSIONS, MAX_ENCRYPTED_SIZE
            )

            result = decrypt_file(
                input_path=temp_input_path,
                key_input=key_input,
                expected_external_hash=expected_hash if expected_hash else None,
                max_file_size=MAX_ENCRYPTED_SIZE,
            )

            download_token = uuid.uuid4().hex
            with _DOWNLOAD_LOCK:
                _PENDING_DECRYPTED_DOWNLOADS[download_token] = {
                    "user_id": user_id,
                    "bytes": result.decrypted_bytes,
                    "download_name": result.original_filename,
                    "created_at": time.time(),
                }

            integrity_label = "VERIFIED" if result.integrity_verified else "FAILED"
            status_label = "SUCCESS" if result.integrity_verified else "FAILED"

            database.log_activity(
                user_id=user_id,
                filename=result.original_filename,
                operation_type="DECRYPT",
                status=status_label,
                file_size=result.original_size,
                sha256_hash=result.post_sha256,
                integrity_status=integrity_label,
                details=(
                    "AES-256-GCM tag valid and SHA-256 integrity verified."
                    if result.integrity_verified
                    else "Decrypted payload SHA-256 did not match expected hash."
                ),
                db_path=db_path(),
            )

            logger.info(
                "Decryption completed (user_id=%s, file=%s, integrity=%s).",
                user_id,
                result.original_filename,
                integrity_label,
            )

            return jsonify(
                {
                    "ok": True,
                    "filename": result.original_filename,
                    "original_size": result.original_size,
                    "pre_sha256": result.pre_sha256,
                    "post_sha256": result.post_sha256,
                    "gcm_tag_verified": True,
                    "integrity_verified": result.integrity_verified,
                    "external_hash_checked": result.external_hash_checked,
                    "external_hash_verified": result.external_hash_verified,
                    "encrypted_at": result.encrypted_at,
                    "download_url": url_for("download_decrypted", token=download_token),
                }
            )

        except (DecryptionAuthError, DecryptionFormatError, ValueError) as exc:
            database.log_activity(
                user_id=user_id,
                filename=safe_name,
                operation_type="DECRYPT",
                status="FAILED",
                file_size=file_size,
                integrity_status="FAILED",
                details="Authentication tag verification or input validation failed.",
                db_path=db_path(),
            )
            logger.warning("Decryption rejected (user_id=%s, file=%s).", user_id, safe_name)
            return jsonify({"ok": False, "error": str(exc)}), 400
        except Exception:
            logger.exception("Decryption operation failed unexpectedly (user_id=%s).", user_id)
            database.log_activity(
                user_id=user_id,
                filename=safe_name,
                operation_type="DECRYPT",
                status="FAILED",
                file_size=file_size,
                integrity_status="FAILED",
                details="Decryption failed due to processing error.",
                db_path=db_path(),
            )
            return jsonify({"ok": False, "error": "Decryption failed due to an unexpected error."}), 500
        finally:
            _remove_file_silently(temp_input_path)

    @app.route("/api/integrity/verify", methods=["POST"])
    @login_required
    def api_integrity_verify() -> Any:
        if not verify_csrf():
            return jsonify({"ok": False, "error": "Invalid security token. Please refresh the page."}), 403

        user_id = session["user_id"]
        mode = (request.form.get("mode") or "hash").strip().lower()

        if "file" not in request.files:
            return jsonify({"ok": False, "error": "Please upload a file to inspect."}), 400

        file_a = request.files["file"]
        if not file_a or not file_a.filename:
            return jsonify({"ok": False, "error": "No file selected."}), 400

        temp_a: Optional[str] = None
        temp_b: Optional[str] = None
        safe_a = "unknown"
        size_a = 0
        allowed_all = ALLOWED_ENCRYPT_EXTENSIONS | ALLOWED_DECRYPT_EXTENSIONS

        try:
            temp_a, safe_a, size_a = _save_temp_upload(file_a, allowed_all, MAX_ENCRYPTED_SIZE)

            if mode == "compare":
                file_b = request.files.get("file_b")
                if not file_b or not file_b.filename:
                    return jsonify({"ok": False, "error": "Please upload the second file for comparison."}), 400
                temp_b, safe_b, _ = _save_temp_upload(file_b, allowed_all, MAX_ENCRYPTED_SIZE)

                hash_a = compute_sha256_file(temp_a)
                hash_b = compute_sha256_file(temp_b)
                matched = verify_hashes(hash_a, hash_b)

                database.log_activity(
                    user_id=user_id,
                    filename=f"{safe_a} vs {safe_b}",
                    operation_type="INTEGRITY_CHECK",
                    status="SUCCESS" if matched else "FAILED",
                    file_size=size_a,
                    sha256_hash=hash_a,
                    integrity_status="VERIFIED" if matched else "FAILED",
                    details="Compared SHA-256 digests of two uploaded files.",
                    db_path=db_path(),
                )

                return jsonify(
                    {
                        "ok": True,
                        "mode": "compare",
                        "filename": safe_a,
                        "compare_filename": safe_b,
                        "expected_hash": hash_a,
                        "actual_hash": hash_b,
                        "verified": matched,
                        "file_size": size_a,
                    }
                )

            expected_hash = (request.form.get("expected_sha256") or "").strip()
            if expected_hash:
                res = verify_file_integrity(temp_a, expected_hash)
                verified = bool(res["verified"])
                database.log_activity(
                    user_id=user_id,
                    filename=safe_a,
                    operation_type="INTEGRITY_CHECK",
                    status="SUCCESS" if verified else "FAILED",
                    file_size=size_a,
                    sha256_hash=str(res["actual_hash"]),
                    integrity_status="VERIFIED" if verified else "FAILED",
                    details="Verified uploaded file against expected SHA-256 digest.",
                    db_path=db_path(),
                )
                return jsonify(
                    {
                        "ok": True,
                        "mode": "hash",
                        "filename": safe_a,
                        "file_size": size_a,
                        "expected_hash": res["expected_hash"],
                        "actual_hash": res["actual_hash"],
                        "verified": verified,
                    }
                )

            actual_hash = compute_sha256_file(temp_a)
            database.log_activity(
                user_id=user_id,
                filename=safe_a,
                operation_type="INTEGRITY_CHECK",
                status="SUCCESS",
                file_size=size_a,
                sha256_hash=actual_hash,
                integrity_status="RECORDED",
                details="Generated SHA-256 cryptographic fingerprint.",
                db_path=db_path(),
            )
            return jsonify(
                {
                    "ok": True,
                    "mode": "compute",
                    "filename": safe_a,
                    "file_size": size_a,
                    "actual_hash": actual_hash,
                    "verified": None,
                }
            )

        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        except Exception:
            logger.exception("Integrity check failed unexpectedly (user_id=%s).", user_id)
            return jsonify({"ok": False, "error": "Integrity check failed due to a processing error."}), 500
        finally:
            _remove_file_silently(temp_a)
            _remove_file_silently(temp_b)

    # ------------------------------------------------------------------
    # Secure Download Routes
    # ------------------------------------------------------------------

    @app.route("/download/encrypted/<token>", methods=["GET"])
    @login_required
    def download_encrypted(token: str) -> Any:
        user_id = session["user_id"]
        with _DOWNLOAD_LOCK:
            item = _PENDING_ENCRYPTED_DOWNLOADS.get(token)
            if not item or item["user_id"] != user_id:
                abort(404)
            file_path = item["path"]
            download_name = item["download_name"]

        real_encrypted_dir = os.path.realpath(ENCRYPTED_FOLDER)
        if not os.path.realpath(file_path).startswith(real_encrypted_dir + os.sep) or not os.path.exists(file_path):
            abort(404)

        with open(file_path, "rb") as f:
            payload = f.read()

        return send_file(
            io.BytesIO(payload),
            as_attachment=True,
            download_name=download_name,
            mimetype="application/octet-stream",
        )

    @app.route("/download/decrypted/<token>", methods=["GET"])
    @login_required
    def download_decrypted(token: str) -> Any:
        user_id = session["user_id"]
        with _DOWNLOAD_LOCK:
            item = _PENDING_DECRYPTED_DOWNLOADS.get(token)
            if not item or item["user_id"] != user_id:
                abort(404)
            payload = item["bytes"]
            download_name = item["download_name"]

        return send_file(
            io.BytesIO(payload),
            as_attachment=True,
            download_name=download_name,
            mimetype="application/octet-stream",
        )

    return app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("CYBERSHIELD_HOST", "127.0.0.1")
    port = int(os.environ.get("CYBERSHIELD_PORT", "5000"))
    app.run(host=host, port=port, debug=False)
