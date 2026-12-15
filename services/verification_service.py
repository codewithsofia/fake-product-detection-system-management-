from datetime import timedelta
from typing import Any, Dict, Optional

from models import Product, QRCode, ScanLog, SuspiciousActivity, db, utc_now
from services.blockchain_service import blockchain_service
from services.qr_service import extract_hidden_token, extract_visible_reference
from services.security_service import get_or_create_client_fingerprint, hash_client_value, hash_token


def _log_suspicious(
    product_id: Optional[int],
    scan_log_id: Optional[int],
    activity_type: str,
    severity: str,
    description: str,
) -> SuspiciousActivity:
    """Create or increment an open suspicious activity record for manufacturer review."""
    if product_id is not None:
        existing = SuspiciousActivity.query.filter_by(
            product_id=product_id,
            activity_type=activity_type,
            status="open",
        ).first()
        if existing:
            existing.occurrence_count += 1
            existing.scan_log_id = scan_log_id
            existing.description = description
            # Escalate severity if needed
            severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
            if severity_rank.get(severity, 1) > severity_rank.get(existing.severity, 1):
                existing.severity = severity
            db.session.flush()
            return existing

    alert = SuspiciousActivity(
        product_id=product_id,
        scan_log_id=scan_log_id,
        activity_type=activity_type,
        severity=severity,
        description=description,
        occurrence_count=1,
        status="open",
    )
    db.session.add(alert)
    db.session.flush()
    return alert


def lookup_visible_qr(raw_visible_input: str) -> Dict[str, Any]:
    """
    Step 1 of Physical Verification: validate the visible QR code and return public
    product details WITHOUT exposing the hidden authentication token.
    """
    visible_ref = extract_visible_reference(raw_visible_input)
    if not visible_ref:
        return {"found": False, "error": "Please scan or enter a valid visible QR reference."}

    qr = QRCode.query.filter_by(reference_code=visible_ref, qr_type="visible").first()
    if not qr or not qr.is_active:
        return {
            "found": False,
            "error": "Visible QR reference is not registered or has been deactivated.",
            "visible_ref": visible_ref,
        }

    product = qr.product
    return {
        "found": True,
        "visible_ref": visible_ref,
        "product": product.to_public_dict(),
    }


def verify_physical_dual_qr(
    raw_visible_input: str,
    raw_hidden_input: str,
    customer=None,
    user=None,
    scan_location: Optional[str] = None,
    ip_addr: Optional[str] = None,
) -> ScanLog:
    """
    Complete physical product verification validating both visible QR and hidden authentication QR
    against the same product, with nuanced duplicate scan detection.
    """
    visible_ref = extract_visible_reference(raw_visible_input)
    hidden_token = extract_hidden_token(raw_hidden_input)
    hidden_hash = hash_token(hidden_token) if hidden_token else None

    ip_hash = hash_client_value(ip_addr)
    session_fp = get_or_create_client_fingerprint()
    clean_location = (scan_location or "").strip()[:200] or None

    visible_qr = (
        QRCode.query.filter_by(reference_code=visible_ref, qr_type="visible").first() if visible_ref else None
    )

    # Case 1: Visible QR does not exist
    if not visible_qr or not visible_qr.is_active:
        scan = ScanLog(
            product_id=None,
            qr_code_id=None,
            customer_id=customer.id if customer else None,
            user_id=user.id if user else None,
            submitted_product_uid=None,
            submitted_visible_ref=visible_ref[:150] if visible_ref else None,
            submitted_hidden_token_hash=hidden_hash,
            verification_method="physical_dual_qr",
            verification_result="INVALID",
            result_summary=(
                "INVALID / FAKE WARNING: The visible QR code does not match any registered product "
                "in ProductSure."
            ),
            scan_location=clean_location,
            ip_hash=ip_hash,
            session_fingerprint=session_fp,
            repeated_scan_count=1,
        )
        db.session.add(scan)
        db.session.flush()
        _log_suspicious(
            product_id=None,
            scan_log_id=scan.id,
            activity_type="invalid_token",
            severity="high",
            description=f"Unregistered visible QR reference scanned: {visible_ref or '(empty)'}",
        )
        db.session.commit()
        return scan

    product = visible_qr.product
    hidden_qr = product.hidden_qr

    # Case 2: Hidden QR missing or does not match this product's hidden token hash
    if not hidden_token or not hidden_qr or not hidden_qr.is_active or hidden_hash != hidden_qr.token_hash:
        visible_qr.total_scans += 1
        # Check if submitted hidden token actually belongs to another product
        foreign_qr = QRCode.query.filter_by(token_hash=hidden_hash, qr_type="hidden").first() if hidden_hash else None
        reason = (
            "INVALID / FAKE WARNING: The hidden authentication QR belongs to a different product record. "
            "Packaging tampering or counterfeit label substitution detected."
            if foreign_qr
            else "INVALID / FAKE WARNING: The hidden authentication QR token is invalid or does not match this product."
        )
        scan = ScanLog(
            product_id=product.id,
            qr_code_id=hidden_qr.id if hidden_qr else visible_qr.id,
            customer_id=customer.id if customer else None,
            user_id=user.id if user else None,
            submitted_product_uid=product.product_uid,
            submitted_visible_ref=visible_ref,
            submitted_hidden_token_hash=hidden_hash,
            verification_method="physical_dual_qr",
            verification_result="INVALID",
            result_summary=reason,
            scan_location=clean_location,
            ip_hash=ip_hash,
            session_fingerprint=session_fp,
            repeated_scan_count=1,
        )
        db.session.add(scan)
        db.session.flush()
        _log_suspicious(
            product_id=product.id,
            scan_log_id=scan.id,
            activity_type="hidden_qr_mismatch",
            severity="critical" if foreign_qr else "high",
            description=(
                f"Hidden QR mismatch for product {product.product_uid}. "
                + ("Cross-product hidden token detected." if foreign_qr else "Invalid hidden token provided.")
            ),
        )
        db.session.commit()
        return scan

    # Case 3: Both QR codes cryptographically match the same product!
    visible_qr.total_scans += 1
    hidden_qr.total_scans += 1
    new_hidden_count = hidden_qr.total_scans

    # Count distinct sessions & recent scans in last 24h for intelligent duplicate detection
    since_24h = utc_now() - timedelta(hours=24)
    prior_valid_scans = ScanLog.query.filter(
        ScanLog.product_id == product.id,
        ScanLog.verification_method == "physical_dual_qr",
        ScanLog.verification_result.in_(["VERIFIED", "SUSPICIOUS"]),
    ).all()

    distinct_sessions = {s.session_fingerprint for s in prior_valid_scans if s.session_fingerprint}
    distinct_sessions.add(session_fp)
    recent_24h_count = sum(1 for s in prior_valid_scans if s.scanned_at >= since_24h) + 1
    distinct_locations = {s.scan_location.lower() for s in prior_valid_scans if s.scan_location}
    if clean_location:
        distinct_locations.add(clean_location.lower())

    confirmed_counterfeit = SuspiciousActivity.query.filter_by(
        product_id=product.id, status="confirmed_counterfeit"
    ).first()

    # Determine final state without blindly classifying every repeated scan as counterfeit
    if confirmed_counterfeit:
        result = "SUSPICIOUS"
        summary = (
            "SUSPICIOUS: This product identifier has an unresolved confirmed counterfeit alert issued by "
            "the manufacturer. Do not rely on this unit without manufacturer confirmation."
        )
    elif product.status == "recalled":
        result = "SUSPICIOUS"
        summary = (
            "SUSPICIOUS / RECALLED: Both QR codes match the registered product, but the manufacturer has "
            "marked this batch/product as RECALLED."
        )
    elif len(distinct_locations) >= 3 and new_hidden_count >= 3:
        result = "SUSPICIOUS"
        summary = (
            f"SUSPICIOUS: Hidden authentication QR has been verified {new_hidden_count} times across "
            f"{len(distinct_locations)} different locations. Potential duplicate or cloned packaging."
        )
    elif len(distinct_sessions) >= 3 or recent_24h_count >= 5 or new_hidden_count >= 5:
        result = "SUSPICIOUS"
        summary = (
            f"SUSPICIOUS: Unusual repeated hidden QR activity detected ({new_hidden_count} total scans across "
            f"{len(distinct_sessions)} distinct sessions). A single re-scan can be benign, but widespread reuse "
            "indicates potential QR cloning. Please verify with the manufacturer or report this unit."
        )
    elif new_hidden_count >= 2:
        result = "VERIFIED"
        summary = (
            f"VERIFIED: Authentic product confirmed via dual-QR authentication. Note: this hidden QR has been "
            f"scanned {new_hidden_count} times. Repeated scans alone do not prove a product is counterfeit "
            "(for example, if you previously scanned this item yourself)."
        )
    else:
        result = "VERIFIED"
        summary = (
            "VERIFIED: Authentic product confirmed. Both the visible QR code and the concealed hidden "
            "authentication QR match the manufacturer's registered record."
        )

    scan = ScanLog(
        product_id=product.id,
        qr_code_id=hidden_qr.id,
        customer_id=customer.id if customer else None,
        user_id=user.id if user else None,
        submitted_product_uid=product.product_uid,
        submitted_visible_ref=visible_ref,
        submitted_hidden_token_hash=hidden_hash,
        verification_method="physical_dual_qr",
        verification_result=result,
        result_summary=summary,
        scan_location=clean_location,
        ip_hash=ip_hash,
        session_fingerprint=session_fp,
        repeated_scan_count=new_hidden_count,
    )
    db.session.add(scan)
    db.session.flush()

    # Flag suspicious patterns when thresholds are crossed, or low-severity informational repeat log
    if result == "SUSPICIOUS" and not confirmed_counterfeit and product.status == "active":
        act_type = "concurrent_location_anomaly" if len(distinct_locations) >= 3 else "repeated_scan"
        _log_suspicious(
            product_id=product.id,
            scan_log_id=scan.id,
            activity_type=act_type,
            severity="high",
            description=(
                f"Hidden QR for {product.product_uid} reached {new_hidden_count} scans across "
                f"{len(distinct_sessions)} sessions / {len(distinct_locations)} locations."
            ),
        )
    elif new_hidden_count >= 2 and len(distinct_sessions) >= 2:
        _log_suspicious(
            product_id=product.id,
            scan_log_id=scan.id,
            activity_type="repeated_scan",
            severity="low",
            description=(
                f"Informational: Hidden QR for {product.product_uid} scanned {new_hidden_count} times "
                f"across {len(distinct_sessions)} sessions (below counterfeit escalation threshold)."
            ),
        )

    db.session.commit()
    return scan


def verify_online_product(
    query_input: str,
    method: str,
    customer=None,
    user=None,
    scan_location: Optional[str] = None,
    ip_addr: Optional[str] = None,
) -> ScanLog:
    """
    Verify an online product listing using either its visible QR code ('online_qr')
    or its manual Product ID ('online_product_id').
    Clearly distinguishes registration confirmation from physical hidden-QR verification.
    """
    raw = (query_input or "").strip()
    ip_hash = hash_client_value(ip_addr)
    session_fp = get_or_create_client_fingerprint()
    clean_location = (scan_location or "").strip()[:200] or None

    if method == "online_qr":
        # Prevent leaking product info if someone accidentally pastes a hidden token into online QR check
        if raw.startswith("PSH-"):
            scan = ScanLog(
                product_id=None,
                qr_code_id=None,
                customer_id=customer.id if customer else None,
                user_id=user.id if user else None,
                submitted_visible_ref=None,
                verification_method="online_qr",
                verification_result="INVALID",
                result_summary=(
                    "INVALID: Online verification only accepts the public visible QR code. "
                    "Use Physical Product Verification to validate a hidden authentication QR code."
                ),
                scan_location=clean_location,
                ip_hash=ip_hash,
                session_fingerprint=session_fp,
                repeated_scan_count=1,
            )
            db.session.add(scan)
            db.session.commit()
            return scan

        visible_ref = extract_visible_reference(raw)
        qr = QRCode.query.filter_by(reference_code=visible_ref, qr_type="visible").first() if visible_ref else None
        if not qr or not qr.is_active:
            scan = ScanLog(
                product_id=None,
                qr_code_id=None,
                customer_id=customer.id if customer else None,
                user_id=user.id if user else None,
                submitted_visible_ref=visible_ref[:150] if visible_ref else None,
                verification_method="online_qr",
                verification_result="INVALID",
                result_summary=(
                    "INVALID / FAKE WARNING: The scanned online QR code does not match any registered "
                    "product in ProductSure."
                ),
                scan_location=clean_location,
                ip_hash=ip_hash,
                session_fingerprint=session_fp,
                repeated_scan_count=1,
            )
            db.session.add(scan)
            db.session.flush()
            _log_suspicious(
                product_id=None,
                scan_log_id=scan.id,
                activity_type="invalid_token",
                severity="medium",
                description=f"Invalid online QR reference scanned: {visible_ref or '(empty)'}",
            )
            db.session.commit()
            return scan

        product = qr.product
        qr.total_scans += 1
        scan_count = qr.total_scans
        qr_id = qr.id
        sub_ref = visible_ref
    else:
        # Manual Product ID lookup
        product = Product.query.filter_by(product_uid=raw).first() if raw else None
        if not product:
            scan = ScanLog(
                product_id=None,
                qr_code_id=None,
                customer_id=customer.id if customer else None,
                user_id=user.id if user else None,
                submitted_product_uid=raw[:100] if raw else None,
                verification_method="online_product_id",
                verification_result="INVALID",
                result_summary=(
                    f"INVALID / FAKE WARNING: No registered product found with Product ID '{raw}'."
                ),
                scan_location=clean_location,
                ip_hash=ip_hash,
                session_fingerprint=session_fp,
                repeated_scan_count=1,
            )
            db.session.add(scan)
            db.session.flush()
            _log_suspicious(
                product_id=None,
                scan_log_id=scan.id,
                activity_type="invalid_token",
                severity="medium",
                description=f"Lookup attempted for unregistered Product ID: {raw or '(empty)'}",
            )
            db.session.commit()
            return scan

        visible_qr = product.visible_qr
        qr_id = visible_qr.id if visible_qr else None
        sub_ref = visible_qr.reference_code if visible_qr else None
        if visible_qr:
            visible_qr.total_scans += 1
            scan_count = visible_qr.total_scans
        else:
            scan_count = 1

    confirmed_alert = SuspiciousActivity.query.filter_by(
        product_id=product.id, status="confirmed_counterfeit"
    ).first()
    open_high_alert = SuspiciousActivity.query.filter(
        SuspiciousActivity.product_id == product.id,
        SuspiciousActivity.status.in_(["open", "investigating"]),
        SuspiciousActivity.severity.in_(["high", "critical"]),
    ).first()

    if confirmed_alert or product.status == "recalled":
        result = "SUSPICIOUS"
        summary = (
            "SUSPICIOUS: Product ID is registered, but there is an active recall or confirmed counterfeit "
            "alert on this identifier. Exercise caution before purchasing."
        )
    elif open_high_alert:
        result = "SUSPICIOUS"
        summary = (
            "SUSPICIOUS: Product registration exists, but unusual/duplicate QR activity has been flagged "
            "for this product. Verify the hidden QR code upon delivery."
        )
    else:
        result = "VERIFIED"
        summary = (
            "VERIFIED (REGISTRATION CONFIRMED): This product ID is officially registered by the manufacturer. "
            "Important: Online verification confirms product registration only, not the physical authenticity "
            "of an undelivered item. Scan the hidden QR code after delivery for full physical verification."
        )

    scan = ScanLog(
        product_id=product.id,
        qr_code_id=qr_id,
        customer_id=customer.id if customer else None,
        user_id=user.id if user else None,
        submitted_product_uid=product.product_uid,
        submitted_visible_ref=sub_ref,
        verification_method=method,
        verification_result=result,
        result_summary=summary,
        scan_location=clean_location,
        ip_hash=ip_hash,
        session_fingerprint=session_fp,
        repeated_scan_count=scan_count,
    )
    db.session.add(scan)
    db.session.commit()
    return scan


def get_verification_context(scan_log: ScanLog) -> Dict[str, Any]:
    """Assemble full non-sensitive verification view data for a ScanLog."""
    product = scan_log.product
    if not product:
        return {
            "scan": scan_log,
            "product": None,
            "journey": [],
            "blockchain": None,
            "certificate": None,
        }

    bc_integrity = blockchain_service.verify_product_integrity(product)
    cert = product.certificates.filter_by(is_valid=True).order_by(db.desc("issued_at")).first()
    return {
        "scan": scan_log,
        "product": product,
        "journey": product.journey_events,
        "blockchain": bc_integrity,
        "certificate": cert,
    }
