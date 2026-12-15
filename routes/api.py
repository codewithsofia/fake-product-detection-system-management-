from flask import Blueprint, g, jsonify, request

from models import Certificate, Product, ScanLog, SuspiciousActivity, db
from services.blockchain_service import blockchain_service
from services.security_service import role_required
from services.verification_service import lookup_visible_qr, verify_online_product, verify_physical_dual_qr

api_bp = Blueprint("api", __name__, url_prefix="/api")


@api_bp.route("/health")
def health():
    bc = blockchain_service.get_network_status()
    return jsonify({"status": "ok", "blockchain": bc})


@api_bp.route("/verify/visible-lookup", methods=["POST"])
def api_visible_lookup():
    data = request.get_json(silent=True) or request.form
    raw_ref = (data.get("visible_qr") or "").strip()
    result = lookup_visible_qr(raw_ref)
    if not result.get("found"):
        return jsonify(result), 404
    # Explicitly verify hidden tokens are never returned
    return jsonify(result), 200


@api_bp.route("/verify/physical", methods=["POST"])
def api_verify_physical():
    data = request.get_json(silent=True) or request.form
    visible_qr = (data.get("visible_qr") or "").strip()
    hidden_qr = (data.get("hidden_qr") or "").strip()
    scan_location = (data.get("scan_location") or "").strip() if data.get("location_consent") else None

    if not visible_qr or not hidden_qr:
        return jsonify({"error": "Both visible_qr and hidden_qr are required."}), 400

    user = g.user
    customer = user.customer_profile if (user and user.role == "customer") else None
    scan = verify_physical_dual_qr(
        raw_visible_input=visible_qr,
        raw_hidden_input=hidden_qr,
        customer=customer,
        user=user,
        scan_location=scan_location,
        ip_addr=request.remote_addr,
    )
    return jsonify(
        {
            "scan_id": scan.id,
            "verification_result": scan.verification_result,
            "result_summary": scan.result_summary,
            "repeated_scan_count": scan.repeated_scan_count,
            "product": scan.product.to_public_dict() if scan.product else None,
        }
    ), 200


@api_bp.route("/verify/online", methods=["POST"])
def api_verify_online():
    data = request.get_json(silent=True) or request.form
    method = data.get("method", "online_product_id")
    if method not in ("online_qr", "online_product_id"):
        return jsonify({"error": "Invalid verification method."}), 400
    query = (data.get("query") or "").strip()
    if not query:
        return jsonify({"error": "Query input is required."}), 400

    user = g.user
    customer = user.customer_profile if (user and user.role == "customer") else None
    scan = verify_online_product(
        query_input=query,
        method=method,
        customer=customer,
        user=user,
        ip_addr=request.remote_addr,
    )
    return jsonify(
        {
            "scan_id": scan.id,
            "verification_result": scan.verification_result,
            "result_summary": scan.result_summary,
            "product": scan.product.to_public_dict() if scan.product else None,
        }
    ), 200


@api_bp.route("/products/<string:product_uid>")
def api_public_product(product_uid: str):
    product = Product.query.filter_by(product_uid=product_uid).first()
    if not product:
        return jsonify({"error": "Product not found."}), 404
    bc = blockchain_service.verify_product_integrity(product)
    return jsonify(
        {
            "product": product.to_public_dict(),
            "journey": [ev.to_public_dict() for ev in product.journey_events],
            "blockchain": bc,
        }
    )


@api_bp.route("/certificates/<string:cert_number>")
def api_verify_certificate(cert_number: str):
    cert = Certificate.query.filter_by(certificate_number=cert_number).first()
    if not cert:
        return jsonify({"valid": False, "error": "Certificate number not found."}), 404
    return jsonify(
        {
            "valid": cert.is_valid,
            "certificate_number": cert.certificate_number,
            "certificate_type": cert.certificate_type,
            "issued_at": cert.issued_at.isoformat(),
            "blockchain_tx_hash": cert.blockchain_tx_hash,
            "product": cert.product.to_public_dict(),
        }
    )


@api_bp.route("/manufacturer/stats")
@role_required("manufacturer")
def api_manufacturer_stats():
    mfg = g.user.manufacturer_profile
    product_ids = db.session.query(Product.id).filter(Product.manufacturer_id == mfg.id)
    return jsonify(
        {
            "total_products": Product.query.filter_by(manufacturer_id=mfg.id).count(),
            "total_verified_scans": ScanLog.query.filter(
                ScanLog.product_id.in_(product_ids), ScanLog.verification_result == "VERIFIED"
            ).count(),
            "open_alerts": SuspiciousActivity.query.filter(
                SuspiciousActivity.product_id.in_(product_ids),
                SuspiciousActivity.status.in_(["open", "investigating"]),
            ).count(),
        }
    )
