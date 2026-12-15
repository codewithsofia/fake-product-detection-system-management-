import json
import os
import re
import secrets
from urllib.parse import parse_qs, urlparse

import qrcode
from flask import current_app
from PIL import Image, ImageDraw, ImageFont

from models import QRCode, db
from services.security_service import decrypt_token, encrypt_token, hash_token


def _qr_storage_dir() -> str:
    path = os.path.join(current_app.config["PRIVATE_STORAGE_FOLDER"], "qr_codes")
    os.makedirs(path, exist_ok=True)
    return path


def _render_qr_png(payload: str, out_path: str, label_text: str) -> None:
    """Render a crisp QR code PNG with a subtle label footer for printing."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=4,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    qr_img = qr.make_image(fill_color="#0B1F3A", back_color="#FFFFFF").convert("RGB")

    # Add clean white footer strip with reference label
    w, h = qr_img.size
    footer_h = 44
    canvas = Image.new("RGB", (w, h + footer_h), "#FFFFFF")
    canvas.paste(qr_img, (0, 0))
    draw = ImageDraw.Draw(canvas)
    font = ImageFont.load_default()
    draw.line([(16, h + 4), (w - 16, h + 4)], fill="#CBD5E1", width=1)
    draw.text((20, h + 14), label_text[:44], fill="#0B1F3A", font=font)
    canvas.save(out_path, format="PNG")


def generate_product_qr_pair(product) -> tuple[QRCode, QRCode]:
    """
    Generate both a Visible QR code and a Hidden Authentication QR code for a registered product.
    Both are securely linked to the same product record.
    """
    base_url = current_app.config.get("APP_BASE_URL", "http://127.0.0.1:5000").rstrip("/")
    storage_dir = _qr_storage_dir()

    # 1. Visible QR: contains verification URL & visible reference code
    visible_ref = f"PSV-{secrets.token_hex(8).upper()}"
    visible_payload = f"{base_url}/verify?ref={visible_ref}"
    visible_filename = f"visible_{product.id}_{visible_ref}.png"
    _render_qr_png(
        visible_payload,
        os.path.join(storage_dir, visible_filename),
        f"ProductSure Visible | {product.product_uid}",
    )

    visible_qr = QRCode(
        product_id=product.id,
        qr_type="visible",
        reference_code=visible_ref,
        token_hash=hash_token(visible_ref),
        encrypted_token=encrypt_token(visible_payload),
        image_filename=visible_filename,
        is_active=True,
        total_scans=0,
    )

    # 2. Hidden Authentication QR: separate unguessable high-entropy token
    hidden_ref = f"PSH-REF-{secrets.token_hex(5).upper()}"
    hidden_secret_token = f"PSH-{secrets.token_urlsafe(32)}"
    hidden_filename = f"hidden_{product.id}_{hidden_ref}.png"
    _render_qr_png(
        hidden_secret_token,
        os.path.join(storage_dir, hidden_filename),
        f"CONFIDENTIAL HIDDEN AUTH | {product.product_uid}",
    )

    hidden_qr = QRCode(
        product_id=product.id,
        qr_type="hidden",
        reference_code=hidden_ref,
        token_hash=hash_token(hidden_secret_token),
        encrypted_token=encrypt_token(hidden_secret_token),
        image_filename=hidden_filename,
        is_active=True,
        total_scans=0,
    )

    db.session.add(visible_qr)
    db.session.add(hidden_qr)
    db.session.flush()
    return visible_qr, hidden_qr


def get_qr_image_path(qr_code: QRCode) -> str:
    """Return absolute path to stored QR PNG, regenerating it if missing on disk."""
    storage_dir = _qr_storage_dir()
    full_path = os.path.join(storage_dir, qr_code.image_filename)
    if not os.path.exists(full_path):
        payload = decrypt_token(qr_code.encrypted_token)
        label = (
            f"ProductSure Visible | {qr_code.product.product_uid}"
            if qr_code.qr_type == "visible"
            else f"CONFIDENTIAL HIDDEN AUTH | {qr_code.product.product_uid}"
        )
        _render_qr_png(payload, full_path, label)
    return full_path


def get_decrypted_qr_payload(qr_code: QRCode) -> str:
    """Only call in authenticated manufacturer endpoints."""
    return decrypt_token(qr_code.encrypted_token)


def extract_visible_reference(raw_input: str) -> str:
    """
    Extract normalized visible QR reference (PSV-...) from either a scanned URL,
    JSON string, or direct reference code.
    """
    text = (raw_input or "").strip()
    if not text:
        return ""

    # Check if URL with ?ref=...
    if text.startswith("http://") or text.startswith("https://"):
        parsed = urlparse(text)
        qs = parse_qs(parsed.query)
        if "ref" in qs and qs["ref"]:
            return qs["ref"][0].strip()

    # Check JSON payload
    if text.startswith("{"):
        try:
            data = json.loads(text)
            for key in ("ref", "visible_ref", "reference_code"):
                if data.get(key):
                    return str(data[key]).strip()
        except Exception:
            pass

    # Regex match PSV-... if embedded in text
    match = re.search(r"(PSV-[A-Z0-9]+)", text, re.IGNORECASE)
    if match:
        return match.group(1).upper()

    return text


def extract_hidden_token(raw_input: str) -> str:
    """Extract normalized hidden QR token from scanned payload."""
    text = (raw_input or "").strip()
    if not text:
        return ""
    if text.startswith("{"):
        try:
            data = json.loads(text)
            for key in ("hidden_token", "token", "auth_token"):
                if data.get(key):
                    return str(data[key]).strip()
        except Exception:
            pass
    return text
