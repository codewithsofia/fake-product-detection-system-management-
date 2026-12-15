from flask import Blueprint, abort, g, redirect, render_template, url_for

from models import ProductReport, ScanLog
from services.security_service import role_required

customer_bp = Blueprint("customer", __name__, url_prefix="/customer")


@customer_bp.route("/dashboard")
@role_required("customer")
def dashboard():
    customer = g.user.customer_profile
    if not customer:
        abort(403)

    total_scans = ScanLog.query.filter_by(user_id=g.user.id).count()
    verified_count = ScanLog.query.filter_by(user_id=g.user.id, verification_result="VERIFIED").count()
    flagged_count = ScanLog.query.filter(
        ScanLog.user_id == g.user.id,
        ScanLog.verification_result.in_(["SUSPICIOUS", "INVALID"]),
    ).count()
    reports_count = ProductReport.query.filter_by(reporter_user_id=g.user.id).count()
    recent_scans = (
        ScanLog.query.filter_by(user_id=g.user.id)
        .order_by(ScanLog.scanned_at.desc())
        .limit(8)
        .all()
    )

    return render_template(
        "customer/dashboard.html",
        customer=customer,
        total_scans=total_scans,
        verified_count=verified_count,
        flagged_count=flagged_count,
        reports_count=reports_count,
        recent_scans=recent_scans,
    )


@customer_bp.route("/history")
@role_required("customer")
def scan_history():
    scans = (
        ScanLog.query.filter_by(user_id=g.user.id)
        .order_by(ScanLog.scanned_at.desc())
        .all()
    )
    reports = (
        ProductReport.query.filter_by(reporter_user_id=g.user.id)
        .order_by(ProductReport.created_at.desc())
        .all()
    )
    return render_template("customer/scan_history.html", scans=scans, reports=reports)


@customer_bp.route("/verify/physical")
@role_required("customer")
def physical_verify_alias():
    return redirect(url_for("public.verify_physical"))


@customer_bp.route("/verify/online")
@role_required("customer")
def online_verify_alias():
    return redirect(url_for("public.verify_online"))


@customer_bp.route("/certificates")
@role_required("customer")
def certificates_alias():
    return redirect(url_for("public.certificates_lookup"))


@customer_bp.route("/report")
@role_required("customer")
def report_alias():
    return redirect(url_for("public.report_product"))
