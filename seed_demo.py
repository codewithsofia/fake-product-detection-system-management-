"""
Optional demonstration data seeder for ProductSure.
Creates clearly labeled demonstration accounts, products, dual QR codes,
journey events, blockchain anchors (when Hardhat node is running), and certificates.
"""
from datetime import date, datetime, timedelta

from app import create_app
from models import Customer, Manufacturer, Product, ProductJourney, User, db
from services.blockchain_service import blockchain_service
from services.certificate_service import issue_registration_certificate
from services.qr_service import generate_product_qr_pair
from services.security_service import compute_journey_event_hash, compute_product_record_hash


def seed_demonstration_data():
    app = create_app()
    with app.app_context():
        mfg_email = "manufacturer@demo.productsure.local"
        cust_email = "customer@demo.productsure.local"

        if User.query.filter_by(email=mfg_email).first():
            print("Demonstration data already exists.")
            return

        # 1. Demo Manufacturer
        mfg_user = User(
            email=mfg_email,
            role="manufacturer",
            full_name="Aarav Mehta (Demo)",
            phone="+1-555-0140",
            is_active=True,
        )
        mfg_user.set_password("DemoMfg@2026")
        db.session.add(mfg_user)
        db.session.flush()

        mfg = Manufacturer(
            user_id=mfg_user.id,
            company_name="MedCore Precision Instruments (Demo)",
            registration_number="DEMO-REG-90124",
            industry="Medical Devices",
            website="https://example.org",
            country="United States",
            address="420 Harbor Science Parkway, Boston, MA",
            contact_email=mfg_email,
            contact_phone="+1-555-0140",
            verification_status="verified",
        )
        db.session.add(mfg)

        # 2. Demo Customer
        cust_user = User(
            email=cust_email,
            role="customer",
            full_name="Elena Rostova (Demo)",
            phone="+1-555-0199",
            is_active=True,
        )
        cust_user.set_password("DemoCust@2026")
        db.session.add(cust_user)
        db.session.flush()

        cust = Customer(user_id=cust_user.id, city="Chicago", country="United States")
        db.session.add(cust)
        db.session.flush()

        # 3. Demo Products
        demo_products = [
            {
                "product_uid": "PS-DEMO-OXI-2026-001",
                "product_name": "PulseOx Pro Clinical Oximeter (Demo)",
                "brand_name": "MedCore",
                "category": "Medical Diagnostics",
                "model_number": "MC-POX-400",
                "batch_number": "BATCH-2026-A1",
                "mfg_date": date(2026, 10, 15),
                "exp_date": date(2029, 10, 15),
                "location": "Boston Manufacturing Facility, USA",
                "description": "Clinical-grade fingertip pulse oximeter (demonstration product record).",
            },
            {
                "product_uid": "PS-DEMO-THERM-2026-002",
                "product_name": "ThermoScan IR-900 Thermometer (Demo)",
                "brand_name": "MedCore",
                "category": "Medical Diagnostics",
                "model_number": "MC-IR-900",
                "batch_number": "BATCH-2026-B4",
                "mfg_date": date(2026, 11, 2),
                "exp_date": None,
                "location": "Boston Manufacturing Facility, USA",
                "description": "Non-contact infrared thermometer with dual-QR packaging protection (demonstration product record).",
            },
        ]

        for item in demo_products:
            r_hash = compute_product_record_hash(
                manufacturer_id=mfg.id,
                product_uid=item["product_uid"],
                product_name=item["product_name"],
                brand_name=item["brand_name"],
                category=item["category"],
                model_number=item["model_number"],
                batch_number=item["batch_number"],
                manufacturing_date_iso=item["mfg_date"].isoformat(),
                manufacturing_location=item["location"],
            )
            product = Product(
                manufacturer_id=mfg.id,
                product_uid=item["product_uid"],
                product_name=item["product_name"],
                brand_name=item["brand_name"],
                category=item["category"],
                model_number=item["model_number"],
                batch_number=item["batch_number"],
                manufacturing_date=item["mfg_date"],
                expiry_date=item["exp_date"],
                manufacturing_location=item["location"],
                description=item["description"],
                status="active",
                record_hash=r_hash,
            )
            db.session.add(product)
            db.session.flush()

            generate_product_qr_pair(product)

            # Journey stages: Manufacturer -> Distributor -> Retailer
            base_dt = datetime.combine(item["mfg_date"], datetime.min.time()) + timedelta(hours=9)
            stages = [
                ("Manufacturer", mfg.company_name, item["location"], base_dt, f"MFG-{item['batch_number']}", "Completed"),
                ("Distributor", "Northeast MedSupply Logistics", "Newark, NJ, USA", base_dt + timedelta(days=3), f"DIST-{item['batch_number']}", "Completed"),
                ("Retailer", "CarePoint Pharmacy Group", "Chicago, IL, USA", base_dt + timedelta(days=7), f"RET-{item['batch_number']}", "Completed"),
            ]
            blockchain_service.anchor_product_registration(product)
            for st, org, loc, dt, ref, status in stages:
                eh = compute_journey_event_hash(
                    product_uid=product.product_uid,
                    stage=st,
                    organization_name=org,
                    location=loc,
                    event_timestamp_iso=dt.isoformat(),
                    reference_number=ref,
                    status=status,
                )
                ev = ProductJourney(
                    product_id=product.id,
                    stage=st,
                    organization_name=org,
                    location=loc,
                    event_timestamp=dt,
                    reference_number=ref,
                    status=status,
                    notes="Demonstration supply-chain checkpoint.",
                    is_immutable=True,
                    created_by_user_id=mfg_user.id,
                    record_hash=eh,
                )
                db.session.add(ev)
                db.session.flush()
                blockchain_service.anchor_journey_event(product, ev)

            issue_registration_certificate(product)

        db.session.commit()
        print("Demonstration data seeded successfully.")
        print("  Demo Manufacturer:", mfg_email, "/ DemoMfg@2026")
        print("  Demo Customer:    ", cust_email, "/ DemoCust@2026")


if __name__ == "__main__":
    seed_demonstration_data()
