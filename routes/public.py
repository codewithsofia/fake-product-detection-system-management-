from flask import Blueprint, abort, flash, g, redirect, render_template, request, send_file, url_for

from models import Certificate, ContactInquiry, Product, ProductReport, ScanLog, db
from services.blockchain_service import blockchain_service
from services.certificate_service import get_certificate_pdf_path
from services.security_service import save_validated_image
from services.verification_service import (
    get_verification_context,
    lookup_visible_qr,
    verify_online_product,
    verify_physical_dual_qr,
)

public_bp = Blueprint("public", __name__)


def _current_customer_and_user():
    user = g.user
    customer = user.customer_profile if (user and user.role == "customer") else None
    return customer, user


@public_bp.route("/")
def home():
    bc_status = blockchain_service.get_network_status()
    return render_template("public/home.html", bc_status=bc_status)


@public_bp.route("/about")
def about():
    return render_template("public/about.html")


@public_bp.route("/how-it-works")
def how_it_works():
    return render_template("public/how_it_works.html")


@public_bp.route("/verify")
def verify_hub():
    prefill_ref = request.args.get("ref", "").strip()
    prefill_product = None
    if prefill_ref:
        lookup = lookup_visible_qr(prefill_ref)
        if lookup.get("found"):
            prefill_product = lookup["product"]
    return render_template(
        "public/verify_hub.html",
        prefill_ref=prefill_ref,
        prefill_product=prefill_product,
    )


@public_bp.route("/verify/physical", methods=["GET", "POST"])
def verify_physical():
    prefill_ref = request.args.get("ref", "").strip()
    if request.method == "POST":
        visible_input = request.form.get("visible_qr", "").strip()
        hidden_input = request.form.get("hidden_qr", "").strip()
        scan_location = request.form.get("scan_location", "").strip()
        location_consent = request.form.get("location_consent") == "on"

        if not visible_input:
            flash("Please scan or enter the visible QR code first.", "danger")
            return render_template("public/verify_physical.html", prefill_ref=visible_input)
        if not hidden_input:
            flash("Please scan or enter the hidden authentication QR code.", "danger")
            return render_template("public/verify_physical.html", prefill_ref=visible_input)

        customer, user = _current_customer_and_user()
        scan_log = verify_physical_dual_qr(
            raw_visible_input=visible_input,
            raw_hidden_input=hidden_input,
            customer=customer,
            user=user,
            scan_location=scan_location if location_consent else None,
            ip_addr=request.remote_addr,
        )
        return redirect(url_for("public.verification_result", scan_log_id=scan_log.id))

    return render_template("public/verify_physical.html", prefill_ref=prefill_ref)


@public_bp.route("/verify/online", methods=["GET", "POST"])
def verify_online():
    if request.method == "POST":
        method = request.form.get("method", "online_product_id").strip()
        if method not in ("online_qr", "online_product_id"):
            method = "online_product_id"
        query_input = (
            request.form.get("online_qr_input", "").strip()
            if method == "online_qr"
            else request.form.get("product_uid", "").strip()
        )
        if not query_input:
            flash("Please enter a Product ID or scan an online QR code.", "danger")
            return render_template("public/verify_online.html")

        customer, user = _current_customer_and_user()
        scan_log = verify_online_product(
            query_input=query_input,
            method=method,
            customer=customer,
            user=user,
            scan_location=None,
            ip_addr=request.remote_addr,
        )
        return redirect(url_for("public.verification_result", scan_log_id=scan_log.id))

    return render_template("public/verify_online.html")


@public_bp.route("/verify/result/<int:scan_log_id>")
def verification_result(scan_log_id: int):
    scan_log = db.session.get(ScanLog, scan_log_id)
    if not scan_log:
        abort(404)
    ctx = get_verification_context(scan_log)
    return render_template("public/verification_result.html", **ctx)


@public_bp.route("/products/<string:product_uid>")
def product_details(product_uid: str):
    product = Product.query.filter_by(product_uid=product_uid).first_or_404()
    bc_integrity = blockchain_service.verify_product_integrity(product)
    cert = product.certificates.filter_by(is_valid=True).order_by(Certificate.issued_at.desc()).first()
    return render_template(
        "public/product_details.html",
        product=product,
        blockchain=bc_integrity,
        certificate=cert,
    )


@public_bp.route("/journey/<string:product_uid>")
def product_journey(product_uid: str):
    product = Product.query.filter_by(product_uid=product_uid).first_or_404()
    events = product.journey_events
    event_verifications = {
        ev.id: blockchain_service.verify_journey_integrity(product, ev) for ev in events
    }
    return render_template(
        "public/product_journey.html",
        product=product,
        events=events,
        event_verifications=event_verifications,
    )


@public_bp.route("/certificates", methods=["GET"])
def certificates_lookup():
    cert_number = request.args.get("number", "").strip()
    cert = None
    bc_integrity = None
    searched = bool(cert_number)
    if cert_number:
        cert = Certificate.query.filter_by(certificate_number=cert_number).first()
        if cert:
            bc_integrity = blockchain_service.verify_product_integrity(cert.product)
    return render_template(
        "public/certificates.html",
        cert_number=cert_number,
        certificate=cert,
        blockchain=bc_integrity,
        searched=searched,
    )


@public_bp.route("/certificates/<string:cert_number>/download")
def download_certificate(cert_number: str):
    cert = Certificate.query.filter_by(certificate_number=cert_number, is_valid=True).first_or_404()
    pdf_path = get_certificate_pdf_path(cert)
    return send_file(
        pdf_path,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{cert.certificate_number}.pdf",
    )


@public_bp.route("/report", methods=["GET", "POST"])
def report_product():
    prefill_uid = request.args.get("product_uid", "").strip()
    if request.method == "POST":
        product_uid = request.form.get("product_uid", "").strip()
        product_name = request.form.get("product_name", "").strip()
        issue_description = request.form.get("issue_description", "").strip()
        contact_email = request.form.get("contact_email", "").strip()
        contact_phone = request.form.get("contact_phone", "").strip()

        if not all([product_uid, product_name, issue_description, contact_email]):
            flash("Product ID, product name, issue description, and contact email are required.", "danger")
            return render_template("public/report_product.html", prefill_uid=product_uid)

        image_path = None
        image_file = request.files.get("evidence_image")
        if image_file and image_file.filename:
            try:
                image_path = save_validated_image(image_file, "reports")
            except ValueError as exc:
                flash(str(exc), "danger")
                return render_template("public/report_product.html", prefill_uid=product_uid)

        matched_product = Product.query.filter_by(product_uid=product_uid).first()
        report = ProductReport(
            product_id=matched_product.id if matched_product else None,
            reported_product_uid=product_uid,
            reported_product_name=product_name,
            reporter_user_id=g.user.id if g.user else None,
            issue_description=issue_description,
            image_path=image_path,
            contact_email=contact_email,
            contact_phone=contact_phone or None,
            status="submitted",
        )
        db.session.add(report)
        db.session.commit()
        flash("Thank you. Your suspicious product report has been submitted for investigation.", "success")
        return redirect(url_for("public.report_product", submitted=report.id))

    submitted_id = request.args.get("submitted")
    return render_template("public/report_product.html", prefill_uid=prefill_uid, submitted_id=submitted_id)


@public_bp.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        organization = request.form.get("organization", "").strip()
        subject = request.form.get("subject", "").strip()
        message = request.form.get("message", "").strip()

        if not all([name, email, subject, message]):
            flash("Please fill in your name, email, subject, and message.", "danger")
            return render_template("public/contact.html")

        inquiry = ContactInquiry(
            name=name,
            email=email,
            organization=organization or None,
            subject=subject,
            message=message,
        )
        db.session.add(inquiry)
        db.session.commit()
        flash("Your inquiry has been recorded. Our verification operations team will review it.", "success")
        return redirect(url_for("public.contact"))

    return render_template("public/contact.html")
