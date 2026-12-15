from datetime import datetime

from flask import Blueprint, abort, flash, g, redirect, render_template, request, send_file, url_for
from sqlalchemy import func

from models import (
    BlockchainRecord,
    Certificate,
    Product,
    ProductJourney,
    ProductReport,
    QRCode,
    ScanLog,
    SuspiciousActivity,
    db,
)
from services.blockchain_service import blockchain_service
from services.certificate_service import get_certificate_pdf_path, issue_registration_certificate
from services.qr_service import generate_product_qr_pair, get_decrypted_qr_payload, get_qr_image_path
from services.security_service import (
    compute_journey_event_hash,
    compute_product_record_hash,
    role_required,
    save_validated_image,
)

manufacturer_bp = Blueprint("manufacturer", __name__, url_prefix="/manufacturer")


def _get_mfg():
    mfg = g.user.manufacturer_profile
    if not mfg:
        abort(403)
    return mfg


@manufacturer_bp.route("/dashboard")
@role_required("manufacturer")
def dashboard():
    mfg = _get_mfg()
    product_ids_subq = db.session.query(Product.id).filter(Product.manufacturer_id == mfg.id)

    total_products = Product.query.filter_by(manufacturer_id=mfg.id).count()
    total_qrs = QRCode.query.filter(QRCode.product_id.in_(product_ids_subq)).count()
    total_verified_scans = ScanLog.query.filter(
        ScanLog.product_id.in_(product_ids_subq),
        ScanLog.verification_result == "VERIFIED",
    ).count()
    suspicious_scans = ScanLog.query.filter(
        ScanLog.product_id.in_(product_ids_subq),
        ScanLog.verification_result.in_(["SUSPICIOUS", "INVALID"]),
    ).count()
    open_alerts_count = SuspiciousActivity.query.filter(
        SuspiciousActivity.product_id.in_(product_ids_subq),
        SuspiciousActivity.status.in_(["open", "investigating"]),
    ).count()

    recent_products = (
        Product.query.filter_by(manufacturer_id=mfg.id)
        .order_by(Product.created_at.desc())
        .limit(5)
        .all()
    )
    recent_scans = (
        ScanLog.query.filter(ScanLog.product_id.in_(product_ids_subq))
        .order_by(ScanLog.scanned_at.desc())
        .limit(8)
        .all()
    )
    bc_status = blockchain_service.get_network_status()

    return render_template(
        "manufacturer/dashboard.html",
        manufacturer=mfg,
        total_products=total_products,
        total_qrs=total_qrs,
        total_verified_scans=total_verified_scans,
        suspicious_scans=suspicious_scans,
        open_alerts_count=open_alerts_count,
        recent_products=recent_products,
        recent_scans=recent_scans,
        bc_status=bc_status,
    )


@manufacturer_bp.route("/profile", methods=["GET", "POST"])
@role_required("manufacturer")
def profile():
    mfg = _get_mfg()
    if request.method == "POST":
        company_name = request.form.get("company_name", "").strip()
        industry = request.form.get("industry", "").strip()
        website = request.form.get("website", "").strip()
        country = request.form.get("country", "").strip()
        address = request.form.get("address", "").strip()
        contact_email = request.form.get("contact_email", "").strip().lower()
        contact_phone = request.form.get("contact_phone", "").strip()
        full_name = request.form.get("full_name", "").strip()

        if not all([company_name, industry, country, address, contact_email, contact_phone, full_name]):
            flash("Please complete all required company profile fields.", "danger")
            return render_template("manufacturer/profile.html", manufacturer=mfg)

        mfg.company_name = company_name
        mfg.industry = industry
        mfg.website = website or None
        mfg.country = country
        mfg.address = address
        mfg.contact_email = contact_email
        mfg.contact_phone = contact_phone
        g.user.full_name = full_name
        db.session.commit()
        flash("Company profile updated successfully.", "success")
        return redirect(url_for("manufacturer.profile"))

    return render_template("manufacturer/profile.html", manufacturer=mfg)


@manufacturer_bp.route("/products/new", methods=["GET", "POST"])
@role_required("manufacturer")
def add_product():
    mfg = _get_mfg()
    form_data = {}
    if request.method == "POST":
        form_data = request.form.to_dict()
        product_name = request.form.get("product_name", "").strip()
        brand_name = request.form.get("brand_name", "").strip()
        product_uid = request.form.get("product_uid", "").strip()
        category = request.form.get("category", "").strip()
        model_number = request.form.get("model_number", "").strip()
        batch_number = request.form.get("batch_number", "").strip()
        mfg_date_str = request.form.get("manufacturing_date", "").strip()
        exp_date_str = request.form.get("expiry_date", "").strip()
        manufacturing_location = request.form.get("manufacturing_location", "").strip()
        description = request.form.get("description", "").strip()

        errors = []
        if not all([product_name, brand_name, product_uid, category, model_number, batch_number, mfg_date_str, manufacturing_location, description]):
            errors.append("All required product fields must be provided.")
        if Product.query.filter_by(product_uid=product_uid).first():
            errors.append(f"Product ID '{product_uid}' is already registered. Product IDs must be unique.")

        mfg_date = None
        exp_date = None
        try:
            mfg_date = datetime.strptime(mfg_date_str, "%Y-%m-%d").date()
        except ValueError:
            errors.append("Manufacturing date must be a valid YYYY-MM-DD date.")

        if exp_date_str:
            try:
                exp_date = datetime.strptime(exp_date_str, "%Y-%m-%d").date()
                if mfg_date and exp_date <= mfg_date:
                    errors.append("Expiry date must be after the manufacturing date.")
            except ValueError:
                errors.append("Expiry date must be a valid YYYY-MM-DD date.")

        image_path = None
        image_file = request.files.get("product_image")
        if image_file and image_file.filename:
            try:
                image_path = save_validated_image(image_file, "products")
            except ValueError as exc:
                errors.append(str(exc))

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template("manufacturer/add_product.html", form_data=form_data)

        record_hash = compute_product_record_hash(
            manufacturer_id=mfg.id,
            product_uid=product_uid,
            product_name=product_name,
            brand_name=brand_name,
            category=category,
            model_number=model_number,
            batch_number=batch_number,
            manufacturing_date_iso=mfg_date.isoformat(),
            manufacturing_location=manufacturing_location,
        )

        product = Product(
            manufacturer_id=mfg.id,
            product_uid=product_uid,
            product_name=product_name,
            brand_name=brand_name,
            category=category,
            model_number=model_number,
            batch_number=batch_number,
            manufacturing_date=mfg_date,
            expiry_date=exp_date,
            manufacturing_location=manufacturing_location,
            description=description,
            image_path=image_path,
            status="active",
            record_hash=record_hash,
        )
        db.session.add(product)
        db.session.flush()

        # Generate Visible + Hidden QR codes atomically
        generate_product_qr_pair(product)

        # Create initial Manufacturer journey event
        init_ts = datetime.combine(mfg_date, datetime.min.time())
        ev_hash = compute_journey_event_hash(
            product_uid=product.product_uid,
            stage="Manufacturer",
            organization_name=mfg.company_name,
            location=manufacturing_location,
            event_timestamp_iso=init_ts.isoformat(),
            reference_number=f"BATCH-{batch_number}",
            status="Completed",
        )
        init_event = ProductJourney(
            product_id=product.id,
            stage="Manufacturer",
            organization_name=mfg.company_name,
            location=manufacturing_location,
            event_timestamp=init_ts,
            reference_number=f"BATCH-{batch_number}",
            status="Completed",
            notes="Initial manufacturing and dual-QR authentication setup recorded.",
            is_immutable=True,
            created_by_user_id=g.user.id,
            record_hash=ev_hash,
        )
        db.session.add(init_event)
        db.session.flush()

        # Anchor product registration and initial journey event on blockchain
        bc_prod = blockchain_service.anchor_product_registration(product)
        blockchain_service.anchor_journey_event(product, init_event)
        db.session.commit()

        if bc_prod.status == "confirmed":
            flash(
                f"Product '{product.product_name}' registered with dual QR codes and confirmed on blockchain (Tx: {bc_prod.tx_hash[:14]}...).",
                "success",
            )
        else:
            flash(
                f"Product '{product.product_name}' registered with dual QR codes. Blockchain anchor status: {bc_prod.status} ({bc_prod.error_message or 'node unavailable'}).",
                "warning",
            )
        return redirect(url_for("manufacturer.product_detail", product_id=product.id))

    return render_template("manufacturer/add_product.html", form_data=form_data)


@manufacturer_bp.route("/products")
@role_required("manufacturer")
def manage_products():
    mfg = _get_mfg()
    search = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    status = request.args.get("status", "").strip()

    query = Product.query.filter_by(manufacturer_id=mfg.id)
    if search:
        like = f"%{search}%"
        query = query.filter(
            db.or_(
                Product.product_name.ilike(like),
                Product.product_uid.ilike(like),
                Product.brand_name.ilike(like),
                Product.batch_number.ilike(like),
            )
        )
    if category:
        query = query.filter_by(category=category)
    if status:
        query = query.filter_by(status=status)

    products = query.order_by(Product.created_at.desc()).all()
    categories = [
        row[0]
        for row in db.session.query(Product.category)
        .filter_by(manufacturer_id=mfg.id)
        .distinct()
        .order_by(Product.category)
        .all()
    ]
    return render_template(
        "manufacturer/manage_products.html",
        products=products,
        categories=categories,
        search=search,
        selected_category=category,
        selected_status=status,
    )


@manufacturer_bp.route("/products/<int:product_id>", methods=["GET", "POST"])
@role_required("manufacturer")
def product_detail(product_id: int):
    mfg = _get_mfg()
    product = Product.query.filter_by(id=product_id, manufacturer_id=mfg.id).first_or_404()

    if request.method == "POST":
        # Permitted updates only (description, status, expiry_date, image) — core hashed IDs remain immutable
        description = request.form.get("description", "").strip()
        status = request.form.get("status", product.status).strip()
        exp_date_str = request.form.get("expiry_date", "").strip()

        if status not in ("active", "recalled", "discontinued"):
            flash("Invalid product status.", "danger")
            return redirect(url_for("manufacturer.product_detail", product_id=product.id))

        if description:
            product.description = description
        product.status = status

        if exp_date_str:
            try:
                exp_date = datetime.strptime(exp_date_str, "%Y-%m-%d").date()
                if exp_date <= product.manufacturing_date:
                    flash("Expiry date must be after manufacturing date.", "danger")
                    return redirect(url_for("manufacturer.product_detail", product_id=product.id))
                product.expiry_date = exp_date
            except ValueError:
                flash("Invalid expiry date format.", "danger")
                return redirect(url_for("manufacturer.product_detail", product_id=product.id))

        image_file = request.files.get("product_image")
        if image_file and image_file.filename:
            try:
                product.image_path = save_validated_image(image_file, "products")
            except ValueError as exc:
                flash(str(exc), "danger")
                return redirect(url_for("manufacturer.product_detail", product_id=product.id))

        db.session.commit()
        flash("Permitted product information updated.", "success")
        return redirect(url_for("manufacturer.product_detail", product_id=product.id))

    bc_integrity = blockchain_service.verify_product_integrity(product)
    scans = product.scan_logs.order_by(ScanLog.scanned_at.desc()).limit(15).all()
    cert = product.certificates.filter_by(is_valid=True).order_by(Certificate.issued_at.desc()).first()
    hidden_payload = get_decrypted_qr_payload(product.hidden_qr) if product.hidden_qr else None
    visible_payload = get_decrypted_qr_payload(product.visible_qr) if product.visible_qr else None

    return render_template(
        "manufacturer/product_detail.html",
        product=product,
        blockchain=bc_integrity,
        scans=scans,
        certificate=cert,
        visible_payload=visible_payload,
        hidden_payload=hidden_payload,
    )


@manufacturer_bp.route("/products/<int:product_id>/anchor", methods=["POST"])
@role_required("manufacturer")
def retry_blockchain_anchor(product_id: int):
    mfg = _get_mfg()
    product = Product.query.filter_by(id=product_id, manufacturer_id=mfg.id).first_or_404()
    bc_rec = blockchain_service.anchor_product_registration(product)
    for ev in product.journey_events:
        blockchain_service.anchor_journey_event(product, ev)
    db.session.commit()

    if bc_rec.status == "confirmed":
        flash(f"Product anchored on blockchain (Tx: {bc_rec.tx_hash}).", "success")
    else:
        flash(f"Blockchain anchoring failed: {bc_rec.error_message}", "danger")
    return redirect(url_for("manufacturer.product_detail", product_id=product.id))


@manufacturer_bp.route("/qr-codes")
@role_required("manufacturer")
def qr_codes():
    mfg = _get_mfg()
    products = Product.query.filter_by(manufacturer_id=mfg.id).order_by(Product.created_at.desc()).all()
    selected_id = request.args.get("product_id", type=int)
    selected_product = None
    visible_payload = None
    hidden_payload = None
    if selected_id:
        selected_product = Product.query.filter_by(id=selected_id, manufacturer_id=mfg.id).first()
    elif products:
        selected_product = products[0]

    if selected_product:
        visible_payload = get_decrypted_qr_payload(selected_product.visible_qr) if selected_product.visible_qr else None
        hidden_payload = get_decrypted_qr_payload(selected_product.hidden_qr) if selected_product.hidden_qr else None

    return render_template(
        "manufacturer/qr_codes.html",
        products=products,
        selected_product=selected_product,
        visible_payload=visible_payload,
        hidden_payload=hidden_payload,
    )


@manufacturer_bp.route("/qr/<int:product_id>/image/<string:qr_type>")
@role_required("manufacturer")
def serve_qr_image(product_id: int, qr_type: str):
    """Protected manufacturer-only route to view/download visible or hidden QR PNG."""
    if qr_type not in ("visible", "hidden"):
        abort(404)
    mfg = _get_mfg()
    product = Product.query.filter_by(id=product_id, manufacturer_id=mfg.id).first_or_404()
    qr = product.visible_qr if qr_type == "visible" else product.hidden_qr
    if not qr:
        abort(404)

    img_path = get_qr_image_path(qr)
    as_download = request.args.get("download") == "1"
    return send_file(
        img_path,
        mimetype="image/png",
        as_attachment=as_download,
        download_name=f"{product.product_uid}_{qr_type}_qr.png",
    )


@manufacturer_bp.route("/journey", methods=["GET", "POST"])
@role_required("manufacturer")
def journey_management():
    mfg = _get_mfg()
    products = Product.query.filter_by(manufacturer_id=mfg.id).order_by(Product.created_at.desc()).all()
    selected_product_id = request.args.get("product_id", type=int) or (products[0].id if products else None)
    selected_product = (
        Product.query.filter_by(id=selected_product_id, manufacturer_id=mfg.id).first()
        if selected_product_id
        else None
    )

    if request.method == "POST":
        prod_id = request.form.get("product_id", type=int)
        product = Product.query.filter_by(id=prod_id, manufacturer_id=mfg.id).first_or_404()
        stage = request.form.get("stage", "").strip()
        organization_name = request.form.get("organization_name", "").strip()
        location = request.form.get("location", "").strip()
        event_dt_str = request.form.get("event_timestamp", "").strip()
        reference_number = request.form.get("reference_number", "").strip()
        status = request.form.get("status", "").strip()
        notes = request.form.get("notes", "").strip()
        corrects_event_id = request.form.get("corrects_event_id", type=int)

        if stage not in ("Manufacturer", "Distributor", "Retailer", "Customer"):
            flash("Invalid journey stage.", "danger")
            return redirect(url_for("manufacturer.journey_management", product_id=product.id))
        if status not in ("Completed", "In Transit", "Handed Over", "Correction"):
            flash("Invalid journey status.", "danger")
            return redirect(url_for("manufacturer.journey_management", product_id=product.id))
        if not all([organization_name, location, event_dt_str, reference_number]):
            flash("Organization, location, date/time, and reference number are required.", "danger")
            return redirect(url_for("manufacturer.journey_management", product_id=product.id))

        try:
            event_dt = datetime.strptime(event_dt_str, "%Y-%m-%dT%H:%M")
        except ValueError:
            try:
                event_dt = datetime.strptime(event_dt_str, "%Y-%m-%d %H:%M")
            except ValueError:
                flash("Invalid event date and time format.", "danger")
                return redirect(url_for("manufacturer.journey_management", product_id=product.id))

        if corrects_event_id:
            target = ProductJourney.query.filter_by(id=corrects_event_id, product_id=product.id).first()
            if not target:
                flash("Referenced event to correct was not found.", "danger")
                return redirect(url_for("manufacturer.journey_management", product_id=product.id))
            status = "Correction"

        ev_hash = compute_journey_event_hash(
            product_uid=product.product_uid,
            stage=stage,
            organization_name=organization_name,
            location=location,
            event_timestamp_iso=event_dt.isoformat(),
            reference_number=reference_number,
            status=status,
            corrects_event_id=corrects_event_id,
        )

        event = ProductJourney(
            product_id=product.id,
            stage=stage,
            organization_name=organization_name,
            location=location,
            event_timestamp=event_dt,
            reference_number=reference_number,
            status=status,
            notes=notes or None,
            is_immutable=True,
            corrects_event_id=corrects_event_id,
            created_by_user_id=g.user.id,
            record_hash=ev_hash,
        )
        db.session.add(event)
        db.session.flush()
        bc_ev = blockchain_service.anchor_journey_event(product, event)
        db.session.commit()

        msg = "Journey event recorded."
        if bc_ev.status == "confirmed":
            msg += f" Confirmed on blockchain (Tx: {bc_ev.tx_hash[:14]}...)."
        flash(msg, "success")
        return redirect(url_for("manufacturer.journey_management", product_id=product.id))

    events = selected_product.journey_events if selected_product else []
    event_verifications = (
        {ev.id: blockchain_service.verify_journey_integrity(selected_product, ev) for ev in events}
        if selected_product
        else {}
    )
    return render_template(
        "manufacturer/journey.html",
        products=products,
        selected_product=selected_product,
        events=events,
        event_verifications=event_verifications,
    )


@manufacturer_bp.route("/certificates", methods=["GET", "POST"])
@role_required("manufacturer")
def certificates():
    mfg = _get_mfg()
    if request.method == "POST":
        product_id = request.form.get("product_id", type=int)
        product = Product.query.filter_by(id=product_id, manufacturer_id=mfg.id).first_or_404()
        try:
            cert = issue_registration_certificate(product)
            flash(f"Certificate {cert.certificate_number} generated and ready for download.", "success")
        except ValueError as exc:
            flash(str(exc), "danger")
        return redirect(url_for("manufacturer.certificates"))

    products = Product.query.filter_by(manufacturer_id=mfg.id).order_by(Product.created_at.desc()).all()
    certs = Certificate.query.filter_by(manufacturer_id=mfg.id).order_by(Certificate.issued_at.desc()).all()
    return render_template("manufacturer/certificates.html", products=products, certificates=certs)


@manufacturer_bp.route("/certificates/<string:cert_number>/download")
@role_required("manufacturer")
def download_certificate(cert_number: str):
    mfg = _get_mfg()
    cert = Certificate.query.filter_by(certificate_number=cert_number, manufacturer_id=mfg.id).first_or_404()
    pdf_path = get_certificate_pdf_path(cert)
    return send_file(
        pdf_path,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{cert.certificate_number}.pdf",
    )


@manufacturer_bp.route("/scans", methods=["GET", "POST"])
@role_required("manufacturer")
def scan_activity():
    mfg = _get_mfg()
    product_ids_subq = db.session.query(Product.id).filter(Product.manufacturer_id == mfg.id)

    if request.method == "POST":
        action_type = request.form.get("action_type", "")
        if action_type == "update_alert":
            alert_id = request.form.get("alert_id", type=int)
            new_status = request.form.get("status", "").strip()
            notes = request.form.get("manufacturer_notes", "").strip()
            alert = SuspiciousActivity.query.filter(
                SuspiciousActivity.id == alert_id,
                SuspiciousActivity.product_id.in_(product_ids_subq),
            ).first_or_404()
            if new_status in ("open", "investigating", "resolved_benign", "confirmed_counterfeit"):
                alert.status = new_status
            alert.manufacturer_notes = notes or alert.manufacturer_notes
            db.session.commit()
            flash("Suspicious activity alert updated.", "success")
        elif action_type == "update_report":
            report_id = request.form.get("report_id", type=int)
            new_status = request.form.get("status", "").strip()
            response_text = request.form.get("manufacturer_response", "").strip()
            report = ProductReport.query.filter(
                ProductReport.id == report_id,
                ProductReport.product_id.in_(product_ids_subq),
            ).first_or_404()
            if new_status in ("submitted", "under_review", "resolved"):
                report.status = new_status
            report.manufacturer_response = response_text or report.manufacturer_response
            db.session.commit()
            flash("Customer product report updated.", "success")
        return redirect(url_for("manufacturer.scan_activity"))

    scans = (
        ScanLog.query.filter(ScanLog.product_id.in_(product_ids_subq))
        .order_by(ScanLog.scanned_at.desc())
        .limit(100)
        .all()
    )

    total_scans = ScanLog.query.filter(ScanLog.product_id.in_(product_ids_subq)).count()
    successful_scans = ScanLog.query.filter(
        ScanLog.product_id.in_(product_ids_subq), ScanLog.verification_result == "VERIFIED"
    ).count()
    failed_scans = ScanLog.query.filter(
        ScanLog.product_id.in_(product_ids_subq), ScanLog.verification_result == "INVALID"
    ).count()
    repeated_scans = ScanLog.query.filter(
        ScanLog.product_id.in_(product_ids_subq), ScanLog.repeated_scan_count > 1
    ).count()
    suspicious_scans = ScanLog.query.filter(
        ScanLog.product_id.in_(product_ids_subq), ScanLog.verification_result == "SUSPICIOUS"
    ).count()

    alerts = (
        SuspiciousActivity.query.filter(SuspiciousActivity.product_id.in_(product_ids_subq))
        .order_by(SuspiciousActivity.detected_at.desc())
        .all()
    )
    reports = (
        ProductReport.query.filter(ProductReport.product_id.in_(product_ids_subq))
        .order_by(ProductReport.created_at.desc())
        .all()
    )

    return render_template(
        "manufacturer/scan_activity.html",
        scans=scans,
        total_scans=total_scans,
        successful_scans=successful_scans,
        failed_scans=failed_scans,
        repeated_scans=repeated_scans,
        suspicious_scans=suspicious_scans,
        alerts=alerts,
        reports=reports,
    )
