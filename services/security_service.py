import base64
import hashlib
import json
import os
import secrets
from functools import wraps
from typing import Optional

from cryptography.fernet import Fernet
from flask import abort, current_app, flash, g, redirect, request, session, url_for
from PIL import Image
from werkzeug.utils import secure_filename


def _get_fernet() -> Fernet:
    """Derive a deterministic Fernet key from Flask SECRET_KEY for encrypting stored QR tokens."""
    secret = current_app.config["SECRET_KEY"].encode("utf-8")
    digest = hashlib.sha256(secret).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_token(raw_token: str) -> str:
    return _get_fernet().encrypt(raw_token.encode("utf-8")).decode("utf-8")


def decrypt_token(encrypted_value: str) -> str:
    return _get_fernet().decrypt(encrypted_value.encode("utf-8")).decode("utf-8")


def hash_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of a QR token or identifier."""
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def hash_client_value(value: Optional[str]) -> Optional[str]:
    """Hash client IP or session identifier with app secret salt for privacy-preserving analytics."""
    if not value:
        return None
    salt = current_app.config["SECRET_KEY"]
    return hashlib.sha256(f"{salt}:{value}".encode("utf-8")).hexdigest()


def get_or_create_client_fingerprint() -> str:
    """Return a stable session-level fingerprint for duplicate scan pattern analysis."""
    fp = session.get("ps_client_fp")
    if not fp:
        fp = secrets.token_hex(16)
        session["ps_client_fp"] = fp
    return hashlib.sha256(fp.encode("utf-8")).hexdigest()


def compute_product_record_hash(
    manufacturer_id: int,
    product_uid: str,
    product_name: str,
    brand_name: str,
    category: str,
    model_number: str,
    batch_number: str,
    manufacturing_date_iso: str,
    manufacturing_location: str,
) -> str:
    """Deterministic SHA-256 hash of core immutable product registration attributes."""
    payload = {
        "manufacturer_id": int(manufacturer_id),
        "product_uid": product_uid.strip(),
        "product_name": product_name.strip(),
        "brand_name": brand_name.strip(),
        "category": category.strip(),
        "model_number": model_number.strip(),
        "batch_number": batch_number.strip(),
        "manufacturing_date": manufacturing_date_iso,
        "manufacturing_location": manufacturing_location.strip(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_journey_event_hash(
    product_uid: str,
    stage: str,
    organization_name: str,
    location: str,
    event_timestamp_iso: str,
    reference_number: str,
    status: str,
    corrects_event_id: Optional[int] = None,
) -> str:
    """Deterministic SHA-256 hash of a supply-chain journey event."""
    payload = {
        "product_uid": product_uid.strip(),
        "stage": stage.strip(),
        "organization_name": organization_name.strip(),
        "location": location.strip(),
        "event_timestamp": event_timestamp_iso,
        "reference_number": reference_number.strip(),
        "status": status.strip(),
        "corrects_event_id": corrects_event_id,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def save_validated_image(file_storage, subfolder: str) -> Optional[str]:
    """
    Validate uploaded image by extension, size, and Pillow decoding.
    Returns relative path under static/uploads (e.g., 'uploads/products/uuid_name.png') or None.
    Raises ValueError on invalid image.
    """
    if not file_storage or not file_storage.filename:
        return None

    filename = secure_filename(file_storage.filename)
    if "." not in filename:
        raise ValueError("Uploaded image must have a valid file extension (PNG, JPG, JPEG, WEBP).")

    ext = filename.rsplit(".", 1)[1].lower()
    allowed = current_app.config.get("ALLOWED_IMAGE_EXTENSIONS", {"png", "jpg", "jpeg", "webp"})
    if ext not in allowed:
        raise ValueError("Unsupported image format. Allowed formats: PNG, JPG, JPEG, WEBP.")

    file_storage.stream.seek(0, os.SEEK_END)
    size = file_storage.stream.tell()
    file_storage.stream.seek(0)
    max_len = current_app.config.get("MAX_CONTENT_LENGTH", 5 * 1024 * 1024)
    if size > max_len:
        raise ValueError("Image exceeds the 5 MB file size limit.")
    if size == 0:
        raise ValueError("Uploaded image file is empty.")

    # Verify the file is genuinely a readable image using Pillow
    try:
        img = Image.open(file_storage.stream)
        img.verify()
        file_storage.stream.seek(0)
    except Exception as exc:
        raise ValueError("Uploaded file is not a valid image.") from exc

    unique_name = f"{secrets.token_hex(12)}.{ext}"
    upload_root = current_app.config["UPLOAD_FOLDER"]
    target_dir = os.path.join(upload_root, subfolder)
    os.makedirs(target_dir, exist_ok=True)
    target_path = os.path.join(target_dir, unique_name)
    file_storage.save(target_path)

    return f"uploads/{subfolder}/{unique_name}"


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            if request.path.startswith("/api/"):
                return {"error": "Authentication required."}, 401
            flash("Please sign in to access this page.", "warning")
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def role_required(required_role: str):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                if request.path.startswith("/api/"):
                    return {"error": "Authentication required."}, 401
                flash("Please sign in to access this page.", "warning")
                return redirect(url_for("auth.login", next=request.path))
            if g.user.role != required_role:
                if request.path.startswith("/api/"):
                    return {"error": f"Access restricted to {required_role} accounts."}, 403
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator
