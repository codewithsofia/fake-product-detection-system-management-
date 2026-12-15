import re
import time

import pytest

from app import create_app
from config import Config
from models import BlockchainRecord, Certificate, Product, ProductJourney, ScanLog, SuspiciousActivity, User, db
from services.qr_service import get_decrypted_qr_payload


def _extract_csrf(html_text: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    if not match:
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html_text)
    assert match, "CSRF token not found in response"
    return match.group(1)


@pytest.fixture(scope="module")
def app():
    test_app = create_app(Config)
    test_app.config["TESTING"] = True
    return test_app


@pytest.fixture()
def client(app):
    return app.test_client()


def test_public_pages_render(client):
    for path in ["/", "/about", "/how-it-works", "/verify", "/verify/physical", "/verify/online", "/certificates", "/report", "/contact", "/login", "/register/manufacturer", "/register/customer"]:
        resp = client.get(path)
        assert resp.status_code == 200, f"Expected 200 for {path}, got {resp.status_code}"


def test_full_end_to_end_flows(app, client):
    suffix = str(int(time.time() * 1000))[-6:]
    mfg_email = f"mfg_{suffix}@test.productsure.local"
    cust_email = f"cust_{suffix}@test.productsure.local"
    product_uid = f"PS-E2E-{suffix}"

    # 1. Register Manufacturer
    reg_page = client.get("/register/manufacturer")
    csrf = _extract_csrf(reg_page.get_data(as_text=True))
    resp = client.post(
        "/register/manufacturer",
        data={
            "csrf_token": csrf,
            "company_name": f"Apex Diagnostics {suffix}",
            "registration_number": f"REG-{suffix}",
            "industry": "Biotech",
            "country": "Germany",
            "address": "101 Innovation Strasse, Munich",
            "full_name": "Dr. Lukas Weber",
            "email": mfg_email,
            "password": "StrongPassword!2026",
            "confirm_password": "StrongPassword!2026",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert f"Apex Diagnostics {suffix}" in resp.get_data(as_text=True)

    # RBAC check: manufacturer cannot access customer dashboard
    resp_forbidden = client.get("/customer/dashboard")
    assert resp_forbidden.status_code == 403

    # 2. Register Product + Generate Dual QRs + Anchor Blockchain
    add_page = client.get("/manufacturer/products/new")
    csrf = _extract_csrf(add_page.get_data(as_text=True))
    resp = client.post(
        "/manufacturer/products/new",
        data={
            "csrf_token": csrf,
            "product_name": f"BioSensor Pro {suffix}",
            "brand_name": "ApexMed",
            "product_uid": product_uid,
            "category": "Diagnostics",
            "model_number": "APX-500",
            "batch_number": f"B-{suffix}",
            "manufacturing_date": "2026-11-01",
            "expiry_date": "2028-11-01",
            "manufacturing_location": "Munich Plant 2",
            "description": "Precision diagnostic module with tamper-evident dual QR security.",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert product_uid in body

    # Duplicate product_uid must be rejected
    add_page2 = client.get("/manufacturer/products/new")
    csrf = _extract_csrf(add_page2.get_data(as_text=True))
    dup_resp = client.post(
        "/manufacturer/products/new",
        data={
            "csrf_token": csrf,
            "product_name": "Duplicate Test",
            "brand_name": "ApexMed",
            "product_uid": product_uid,
            "category": "Diagnostics",
            "model_number": "APX-500",
            "batch_number": "B-DUP",
            "manufacturing_date": "2026-11-01",
            "manufacturing_location": "Munich",
            "description": "Duplicate check.",
        },
        follow_redirects=True,
    )
    assert "already registered" in dup_resp.get_data(as_text=True)

    with app.app_context():
        product = Product.query.filter_by(product_uid=product_uid).first()
        assert product is not None
        assert product.visible_qr is not None
        assert product.hidden_qr is not None
        visible_ref = product.visible_qr.reference_code
        hidden_token = get_decrypted_qr_payload(product.hidden_qr)
        assert hidden_token.startswith("PSH-")
        bc_rec = BlockchainRecord.query.filter_by(
            entity_type="product_registration", entity_id=product.id
        ).first()
        assert bc_rec is not None
        assert bc_rec.status == "confirmed", f"Expected blockchain confirmed, got {bc_rec.status}: {bc_rec.error_message}"
        assert bc_rec.tx_hash.startswith("0x")
        product_id = product.id

    # Verify manufacturer can download both QR PNGs
    for qtype in ("visible", "hidden"):
        qr_img_resp = client.get(f"/manufacturer/qr/{product_id}/image/{qtype}?download=1")
        assert qr_img_resp.status_code == 200
        assert qr_img_resp.data[:4] == b"\x89PNG"

    # 3. Add Product Journey Event & Correction Event
    j_page = client.get(f"/manufacturer/journey?product_id={product_id}")
    csrf = _extract_csrf(j_page.get_data(as_text=True))
    j_resp = client.post(
        f"/manufacturer/journey?product_id={product_id}",
        data={
            "csrf_token": csrf,
            "product_id": product_id,
            "stage": "Distributor",
            "organization_name": "EuroMed Logistics GmbH",
            "location": "Frankfurt Hub, Germany",
            "event_timestamp": "2026-11-05T10:30",
            "reference_number": f"SHP-{suffix}",
            "status": "Completed",
            "notes": "Dispatched to regional warehouse.",
        },
        follow_redirects=True,
    )
    assert j_resp.status_code == 200
    assert "EuroMed Logistics GmbH" in j_resp.get_data(as_text=True)

    # 4. Generate Digital PDF Certificate
    cert_page = client.get("/manufacturer/certificates")
    csrf = _extract_csrf(cert_page.get_data(as_text=True))
    c_resp = client.post(
        "/manufacturer/certificates",
        data={"csrf_token": csrf, "product_id": product_id},
        follow_redirects=True,
    )
    assert c_resp.status_code == 200
    with app.app_context():
        cert = Certificate.query.filter_by(product_id=product_id).first()
        assert cert is not None
        cert_number = cert.certificate_number

    pdf_resp = client.get(f"/certificates/{cert_number}/download")
    assert pdf_resp.status_code == 200
    assert pdf_resp.data[:4] == b"%PDF"

    # Logout manufacturer
    csrf = _extract_csrf(client.get("/manufacturer/dashboard").get_data(as_text=True))
    client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)

    # 5. Public API Security Check: Hidden token must NEVER appear in public responses
    pub_api = client.get(f"/api/products/{product_uid}")
    assert pub_api.status_code == 200
    pub_json = pub_api.get_data(as_text=True)
    assert hidden_token not in pub_json
    assert pub_api.get_json()["blockchain"]["on_chain_verified"] is True

    # 6. Anonymous Customer Verification (no login required)
    vis_page = client.get("/verify/physical")
    csrf = _extract_csrf(vis_page.get_data(as_text=True))

    # 6a. First valid dual-QR scan -> VERIFIED
    v_resp = client.post(
        "/verify/physical",
        data={
            "csrf_token": csrf,
            "visible_qr": visible_ref,
            "hidden_qr": hidden_token,
        },
        follow_redirects=True,
    )
    assert v_resp.status_code == 200
    v_text = v_resp.get_data(as_text=True)
    assert "VERIFIED" in v_text
    assert "Verified On-Chain" in v_text

    # 6b. Second valid scan -> Still VERIFIED (not falsely classified as counterfeit)
    csrf = _extract_csrf(client.get("/verify/physical").get_data(as_text=True))
    v2_resp = client.post(
        "/verify/physical",
        data={"csrf_token": csrf, "visible_qr": visible_ref, "hidden_qr": hidden_token},
        follow_redirects=True,
    )
    assert "VERIFIED" in v2_resp.get_data(as_text=True)

    # 6c. Wrong hidden QR -> INVALID / FAKE WARNING
    csrf = _extract_csrf(client.get("/verify/physical").get_data(as_text=True))
    bad_resp = client.post(
        "/verify/physical",
        data={"csrf_token": csrf, "visible_qr": visible_ref, "hidden_qr": "PSH-FORGED-TOKEN"},
        follow_redirects=True,
    )
    assert "INVALID / FAKE WARNING" in bad_resp.get_data(as_text=True)

    # 6d. Excessive repeated scans (3+ more -> 5 total) -> SUSPICIOUS
    for _ in range(3):
        csrf = _extract_csrf(client.get("/verify/physical").get_data(as_text=True))
        rep_resp = client.post(
            "/verify/physical",
            data={"csrf_token": csrf, "visible_qr": visible_ref, "hidden_qr": hidden_token},
            follow_redirects=True,
        )
    assert "SUSPICIOUS" in rep_resp.get_data(as_text=True)

    # 7. Online Product ID Verification
    csrf = _extract_csrf(client.get("/verify/online").get_data(as_text=True))
    on_resp = client.post(
        "/verify/online",
        data={"csrf_token": csrf, "method": "online_product_id", "product_uid": product_uid},
        follow_redirects=True,
    )
    assert on_resp.status_code == 200
    assert product_uid in on_resp.get_data(as_text=True)

    # 8. Customer Registration, Saved Scan History, & Product Report
    c_reg = client.get("/register/customer")
    csrf = _extract_csrf(c_reg.get_data(as_text=True))
    c_reg_resp = client.post(
        "/register/customer",
        data={
            "csrf_token": csrf,
            "full_name": "Claire Bennett",
            "email": cust_email,
            "phone": "+49-123456",
            "city": "Berlin",
            "country": "Germany",
            "password": "CustPassword!2026",
            "confirm_password": "CustPassword!2026",
        },
        follow_redirects=True,
    )
    assert c_reg_resp.status_code == 200
    assert "Customer Portal" in c_reg_resp.get_data(as_text=True)

    # Logged-in customer runs online scan -> saved in Scan History
    csrf = _extract_csrf(client.get("/verify/online").get_data(as_text=True))
    client.post(
        "/verify/online",
        data={"csrf_token": csrf, "method": "online_qr", "online_qr_input": visible_ref},
        follow_redirects=True,
    )
    hist_resp = client.get("/customer/history")
    assert product_uid in hist_resp.get_data(as_text=True)

    # Submit Suspicious Product Report
    rep_page = client.get("/report")
    csrf = _extract_csrf(rep_page.get_data(as_text=True))
    rep_sub = client.post(
        "/report",
        data={
            "csrf_token": csrf,
            "product_uid": product_uid,
            "product_name": f"BioSensor Pro {suffix}",
            "issue_description": "Tamper seal appeared opened prior to delivery.",
            "contact_email": cust_email,
        },
        follow_redirects=True,
    )
    assert "has been logged" in rep_sub.get_data(as_text=True)

    # 9. Verify REST API endpoints & hidden token non-exposure
    api_health = client.get("/api/health").get_json()
    assert api_health["status"] == "ok"
    assert api_health["blockchain"]["connected"] is True

    api_cert = client.get(f"/api/certificates/{cert_number}")
    assert api_cert.status_code == 200
    assert api_cert.get_json()["valid"] is True
    assert hidden_token not in api_cert.get_data(as_text=True)

    # Logout customer & verify role mismatch on common login page
    csrf = _extract_csrf(client.get("/customer/dashboard").get_data(as_text=True))
    client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)

    login_page = client.get("/login")
    csrf = _extract_csrf(login_page.get_data(as_text=True))
    mismatch = client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "role": "customer",
            "email": mfg_email,
            "password": "StrongPassword!2026",
        },
        follow_redirects=True,
    )
    assert "registered as a Manufacturer account" in mismatch.get_data(as_text=True)

    # Valid manufacturer login -> inspect scan activity & update alert
    csrf = _extract_csrf(client.get("/login?role=manufacturer").get_data(as_text=True))
    mfg_login = client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "role": "manufacturer",
            "email": mfg_email,
            "password": "StrongPassword!2026",
        },
        follow_redirects=True,
    )
    assert mfg_login.status_code == 200
    assert "Manufacturer Overview" in mfg_login.get_data(as_text=True)

    # Log a journey correction event
    with app.app_context():
        orig_ev = ProductJourney.query.filter_by(product_id=product_id).order_by(ProductJourney.id.desc()).first()
        orig_ev_id = orig_ev.id

    csrf = _extract_csrf(client.get(f"/manufacturer/journey?product_id={product_id}").get_data(as_text=True))
    corr_resp = client.post(
        f"/manufacturer/journey?product_id={product_id}",
        data={
            "csrf_token": csrf,
            "product_id": product_id,
            "corrects_event_id": orig_ev_id,
            "stage": "Distributor",
            "organization_name": "EuroMed Logistics GmbH",
            "location": "Frankfurt Terminal 4, Germany",
            "event_timestamp": "2026-11-05T11:00",
            "reference_number": f"SHP-{suffix}-CORR",
            "status": "Correction",
            "notes": "Updated terminal bay reference without altering original record.",
        },
        follow_redirects=True,
    )
    assert corr_resp.status_code == 200
    assert "Correction" in corr_resp.get_data(as_text=True)

    scan_page = client.get("/manufacturer/scans")
    assert scan_page.status_code == 200
    assert product_uid in scan_page.get_data(as_text=True)
