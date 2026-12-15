import io
import os
import secrets
from datetime import datetime, timezone

import qrcode
from flask import current_app
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

from models import BlockchainRecord, Certificate, Product, db, utc_now


def _cert_storage_dir() -> str:
    path = os.path.join(current_app.config["PRIVATE_STORAGE_FOLDER"], "certificates")
    os.makedirs(path, exist_ok=True)
    return path


def issue_registration_certificate(product: Product) -> Certificate:
    """
    Issue a downloadable PDF Product Registration Certificate only after
    valid product registration and dual-QR authentication setup.
    """
    visible_qr = product.visible_qr
    hidden_qr = product.hidden_qr
    if not visible_qr or not hidden_qr or not visible_qr.is_active or not hidden_qr.is_active:
        raise ValueError(
            "Cannot issue certificate: product must have active visible and hidden authentication QR codes."
        )

    existing = Certificate.query.filter_by(
        product_id=product.id,
        certificate_type="registration_certificate",
        is_valid=True,
    ).first()
    if existing:
        # Refresh blockchain tx hash if newly confirmed
        bc = BlockchainRecord.query.filter_by(
            entity_type="product_registration", entity_id=product.id, status="confirmed"
        ).first()
        if bc and bc.tx_hash and existing.blockchain_tx_hash != bc.tx_hash:
            existing.blockchain_tx_hash = bc.tx_hash
            generate_certificate_pdf(existing)
            db.session.commit()
        return existing

    bc = BlockchainRecord.query.filter_by(
        entity_type="product_registration", entity_id=product.id, status="confirmed"
    ).first()

    cert_number = f"CERT-PS-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
    base_url = current_app.config.get("APP_BASE_URL", "http://127.0.0.1:5000").rstrip("/")
    verification_url = f"{base_url}/certificates?number={cert_number}"

    cert = Certificate(
        certificate_number=cert_number,
        product_id=product.id,
        manufacturer_id=product.manufacturer_id,
        certificate_type="registration_certificate",
        visible_qr_reference=visible_qr.reference_code,
        blockchain_tx_hash=bc.tx_hash if bc else None,
        verification_url=verification_url,
        issued_at=utc_now(),
        is_valid=True,
    )
    db.session.add(cert)
    db.session.flush()

    filename = generate_certificate_pdf(cert)
    cert.pdf_filename = filename
    db.session.commit()
    return cert


def generate_certificate_pdf(cert: Certificate) -> str:
    """Generate a professional corporate PDF authenticity certificate using ReportLab."""
    product = cert.product
    manufacturer = cert.manufacturer
    storage_dir = _cert_storage_dir()
    filename = f"{cert.certificate_number}.pdf"
    pdf_path = os.path.join(storage_dir, filename)

    c = canvas.Canvas(pdf_path, pagesize=A4)
    width, height = A4

    navy = colors.HexColor("#0B1F3A")
    accent = colors.HexColor("#1D4ED8")
    slate = colors.HexColor("#475569")
    light_bg = colors.HexColor("#F8FAFC")
    border_col = colors.HexColor("#CBD5E1")

    # Outer frame
    c.setStrokeColor(navy)
    c.setLineWidth(2)
    c.rect(14 * mm, 14 * mm, width - 28 * mm, height - 28 * mm)

    c.setStrokeColor(border_col)
    c.setLineWidth(0.75)
    c.rect(17 * mm, 17 * mm, width - 34 * mm, height - 34 * mm)

    # Top Navy Banner
    c.setFillColor(navy)
    c.rect(17 * mm, height - 49 * mm, width - 34 * mm, 32 * mm, fill=1, stroke=0)

    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 20)
    c.drawString(24 * mm, height - 31 * mm, "PRODUCTSURE")
    c.setFont("Helvetica", 10)
    c.drawString(24 * mm, height - 38 * mm, "Product Authentication & Verification System")

    c.setFont("Helvetica-Bold", 11)
    c.drawRightString(width - 24 * mm, height - 31 * mm, "DIGITAL AUTHENTICITY CERTIFICATE")
    c.setFont("Helvetica", 9)
    cert_label = (
        "TYPE: PRODUCT REGISTRATION CERTIFICATE"
        if cert.certificate_type == "registration_certificate"
        else "TYPE: PHYSICAL VERIFICATION PROOF"
    )
    c.drawRightString(width - 24 * mm, height - 38 * mm, cert_label)

    # Certificate Number Strip
    c.setFillColor(light_bg)
    c.setStrokeColor(border_col)
    c.rect(22 * mm, height - 63 * mm, width - 44 * mm, 10 * mm, fill=1, stroke=1)
    c.setFillColor(navy)
    c.setFont("Helvetica-Bold", 10)
    c.drawString(26 * mm, height - 59.5 * mm, f"Certificate No: {cert.certificate_number}")
    c.setFont("Helvetica", 9.5)
    c.drawRightString(
        width - 26 * mm,
        height - 59.5 * mm,
        f"Issue Date (UTC): {cert.issued_at.strftime('%Y-%m-%d %H:%M')}",
    )

    # Product & Manufacturer Details Table
    y = height - 74 * mm
    c.setFillColor(accent)
    c.setFont("Helvetica-Bold", 11)
    c.drawString(22 * mm, y, "REGISTERED PRODUCT & MANUFACTURER DETAILS")
    y -= 4 * mm
    c.setStrokeColor(accent)
    c.setLineWidth(1)
    c.line(22 * mm, y, width - 22 * mm, y)
    y -= 8 * mm

    rows = [
        ("Product Name", product.product_name),
        ("Product ID (UID)", product.product_uid),
        ("Brand Name", product.brand_name),
        ("Manufacturer", f"{manufacturer.company_name} ({manufacturer.country})"),
        ("Model / Category", f"{product.model_number}  |  {product.category}"),
        ("Batch Number", product.batch_number),
        ("Manufacturing Date", product.manufacturing_date.strftime("%Y-%m-%d")),
        ("Manufacturing Location", product.manufacturing_location),
        ("Visible QR Reference", cert.visible_qr_reference),
        ("Product Record Hash", product.record_hash),
        (
            "Blockchain Tx Reference",
            cert.blockchain_tx_hash if cert.blockchain_tx_hash else "Not yet confirmed on-chain",
        ),
        ("Verification URL", cert.verification_url),
    ]

    for label, value in rows:
        c.setFillColor(slate)
        c.setFont("Helvetica-Bold", 9.5)
        c.drawString(22 * mm, y, f"{label}:")
        c.setFillColor(navy)
        c.setFont("Helvetica", 9.5)
        text_val = str(value)
        if len(text_val) > 64:
            c.drawString(72 * mm, y, text_val[:64])
            y -= 4.8 * mm
            c.drawString(72 * mm, y, text_val[64:128])
        else:
            c.drawString(72 * mm, y, text_val)
        y -= 7.2 * mm
        c.setStrokeColor(colors.HexColor("#E2E8F0"))
        c.setLineWidth(0.5)
        c.line(22 * mm, y + 3 * mm, width - 22 * mm, y + 3 * mm)

    # Clear Distinction Notice Box
    y -= 6 * mm
    box_h = 30 * mm
    c.setFillColor(colors.HexColor("#EFF6FF"))
    c.setStrokeColor(accent)
    c.setLineWidth(1)
    c.rect(22 * mm, y - box_h + 6 * mm, width - 44 * mm, box_h, fill=1, stroke=1)

    c.setFillColor(navy)
    c.setFont("Helvetica-Bold", 9.5)
    c.drawString(26 * mm, y - 1 * mm, "IMPORTANT AUTHENTICATION DISTINCTION")
    c.setFillColor(slate)
    c.setFont("Helvetica", 8.5)
    notice_lines = [
        "1. This Registration Certificate confirms that the manufacturer officially registered the product ID, batch,",
        "   and dual-QR authentication setup in ProductSure.",
        "2. It does NOT by itself prove that an individual physical package in transit or on retail shelves is genuine.",
        "3. Physical unit authenticity is established only when a customer scans BOTH the visible QR code and the",
        "   concealed hidden authentication QR code inside the product packaging.",
    ]
    ny = y - 6.5 * mm
    for line in notice_lines:
        c.drawString(26 * mm, ny, line)
        ny -= 4.5 * mm

    # QR code for online certificate verification in bottom right
    qr = qrcode.QRCode(box_size=4, border=2)
    qr.add_data(cert.verification_url)
    qr.make(fit=True)
    qr_pil = qr.make_image(fill_color="#0B1F3A", back_color="#FFFFFF").convert("RGB")
    buf = io.BytesIO()
    qr_pil.save(buf, format="PNG")
    buf.seek(0)
    qr_reader = ImageReader(buf)

    c.drawImage(qr_reader, width - 54 * mm, 24 * mm, width=28 * mm, height=28 * mm)
    c.setFillColor(slate)
    c.setFont("Helvetica", 7.5)
    c.drawCentredString(width - 40 * mm, 20.5 * mm, "Scan to verify certificate")

    # Signature / System Stamp bottom left
    c.setFillColor(navy)
    c.setFont("Helvetica-Bold", 9)
    c.drawString(22 * mm, 32 * mm, "Issued by ProductSure Verification Registry")
    c.setFillColor(slate)
    c.setFont("Helvetica", 8)
    c.drawString(22 * mm, 27 * mm, f"Status: {'ACTIVE & VALID' if cert.is_valid else 'REVOKED'}")
    c.drawString(22 * mm, 22 * mm, "Hidden authentication tokens are never disclosed on certificates.")

    c.showPage()
    c.save()
    return filename


def get_certificate_pdf_path(cert: Certificate) -> str:
    storage_dir = _cert_storage_dir()
    filename = cert.pdf_filename or f"{cert.certificate_number}.pdf"
    full_path = os.path.join(storage_dir, filename)
    if not os.path.exists(full_path):
        filename = generate_certificate_pdf(cert)
        cert.pdf_filename = filename
        db.session.commit()
        full_path = os.path.join(storage_dir, filename)
    return full_path
