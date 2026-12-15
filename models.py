from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.Enum("manufacturer", "customer", name="user_role_enum"), nullable=False, index=True)
    full_name = db.Column(db.String(150), nullable=False)
    phone = db.Column(db.String(40), nullable=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now, nullable=False)

    manufacturer_profile = db.relationship(
        "Manufacturer", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    customer_profile = db.relationship(
        "Customer", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )

    def set_password(self, raw_password: str) -> None:
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        return check_password_hash(self.password_hash, raw_password)


class Manufacturer(db.Model):
    __tablename__ = "manufacturers"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    company_name = db.Column(db.String(200), nullable=False, index=True)
    registration_number = db.Column(db.String(120), unique=True, nullable=False)
    industry = db.Column(db.String(120), nullable=False)
    website = db.Column(db.String(255), nullable=True)
    country = db.Column(db.String(100), nullable=False)
    address = db.Column(db.String(300), nullable=False)
    contact_email = db.Column(db.String(255), nullable=False)
    contact_phone = db.Column(db.String(40), nullable=False)
    verification_status = db.Column(
        db.Enum("verified", "pending", "suspended", name="manufacturer_status_enum"),
        default="verified",
        nullable=False,
    )
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now, nullable=False)

    user = db.relationship("User", back_populates="manufacturer_profile")
    products = db.relationship("Product", back_populates="manufacturer", lazy="dynamic")
    certificates = db.relationship("Certificate", back_populates="manufacturer", lazy="dynamic")


class Customer(db.Model):
    __tablename__ = "customers"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    city = db.Column(db.String(100), nullable=True)
    country = db.Column(db.String(100), nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now, nullable=False)

    user = db.relationship("User", back_populates="customer_profile")
    scan_logs = db.relationship("ScanLog", back_populates="customer", lazy="dynamic")


class Product(db.Model):
    __tablename__ = "products"

    id = db.Column(db.Integer, primary_key=True)
    manufacturer_id = db.Column(
        db.Integer, db.ForeignKey("manufacturers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_uid = db.Column(db.String(100), unique=True, nullable=False, index=True)
    product_name = db.Column(db.String(200), nullable=False, index=True)
    brand_name = db.Column(db.String(150), nullable=False)
    category = db.Column(db.String(120), nullable=False, index=True)
    model_number = db.Column(db.String(120), nullable=False)
    batch_number = db.Column(db.String(120), nullable=False, index=True)
    manufacturing_date = db.Column(db.Date, nullable=False)
    expiry_date = db.Column(db.Date, nullable=True)
    manufacturing_location = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    image_path = db.Column(db.String(300), nullable=True)
    status = db.Column(
        db.Enum("active", "recalled", "discontinued", name="product_status_enum"),
        default="active",
        nullable=False,
        index=True,
    )
    record_hash = db.Column(db.String(64), nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now, nullable=False)

    manufacturer = db.relationship("Manufacturer", back_populates="products")
    qr_codes = db.relationship("QRCode", back_populates="product", cascade="all, delete-orphan")
    journey_events = db.relationship(
        "ProductJourney",
        back_populates="product",
        order_by="ProductJourney.event_timestamp.asc(), ProductJourney.id.asc()",
        cascade="all, delete-orphan",
    )
    scan_logs = db.relationship("ScanLog", back_populates="product", lazy="dynamic")
    certificates = db.relationship("Certificate", back_populates="product", lazy="dynamic")
    suspicious_activities = db.relationship("SuspiciousActivity", back_populates="product", lazy="dynamic")
    blockchain_records = db.relationship("BlockchainRecord", back_populates="product", lazy="dynamic")

    @property
    def visible_qr(self):
        return next((q for q in self.qr_codes if q.qr_type == "visible"), None)

    @property
    def hidden_qr(self):
        return next((q for q in self.qr_codes if q.qr_type == "hidden"), None)

    def to_public_dict(self):
        return {
            "id": self.id,
            "product_uid": self.product_uid,
            "product_name": self.product_name,
            "brand_name": self.brand_name,
            "category": self.category,
            "model_number": self.model_number,
            "batch_number": self.batch_number,
            "manufacturing_date": self.manufacturing_date.isoformat() if self.manufacturing_date else None,
            "expiry_date": self.expiry_date.isoformat() if self.expiry_date else None,
            "manufacturing_location": self.manufacturing_location,
            "description": self.description,
            "image_path": self.image_path,
            "status": self.status,
            "manufacturer_name": self.manufacturer.company_name if self.manufacturer else None,
            "manufacturer_country": self.manufacturer.country if self.manufacturer else None,
            "visible_qr_reference": self.visible_qr.reference_code if self.visible_qr else None,
        }


class QRCode(db.Model):
    __tablename__ = "qr_codes"

    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True)
    qr_type = db.Column(db.Enum("visible", "hidden", name="qr_type_enum"), nullable=False)
    reference_code = db.Column(db.String(100), unique=True, nullable=False, index=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    encrypted_token = db.Column(db.Text, nullable=False)
    image_filename = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    total_scans = db.Column(db.Integer, default=0, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    __table_args__ = (db.UniqueConstraint("product_id", "qr_type", name="uq_product_qr_type"),)

    product = db.relationship("Product", back_populates="qr_codes")
    scan_logs = db.relationship("ScanLog", back_populates="qr_code", lazy="dynamic")


class ProductJourney(db.Model):
    __tablename__ = "product_journey"

    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True)
    stage = db.Column(
        db.Enum("Manufacturer", "Distributor", "Retailer", "Customer", name="journey_stage_enum"),
        nullable=False,
    )
    organization_name = db.Column(db.String(200), nullable=False)
    location = db.Column(db.String(200), nullable=False)
    event_timestamp = db.Column(db.DateTime, nullable=False, index=True)
    reference_number = db.Column(db.String(120), nullable=False)
    status = db.Column(
        db.Enum("Completed", "In Transit", "Handed Over", "Correction", name="journey_status_enum"),
        nullable=False,
    )
    notes = db.Column(db.Text, nullable=True)
    is_immutable = db.Column(db.Boolean, default=True, nullable=False)
    corrects_event_id = db.Column(db.Integer, db.ForeignKey("product_journey.id", ondelete="SET NULL"), nullable=True)
    created_by_user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    record_hash = db.Column(db.String(64), nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    product = db.relationship("Product", back_populates="journey_events")
    corrected_event = db.relationship("ProductJourney", remote_side=[id], uselist=False)

    def to_public_dict(self):
        return {
            "id": self.id,
            "stage": self.stage,
            "organization_name": self.organization_name,
            "location": self.location,
            "event_timestamp": self.event_timestamp.isoformat(),
            "reference_number": self.reference_number,
            "status": self.status,
            "notes": self.notes,
            "corrects_event_id": self.corrects_event_id,
            "record_hash": self.record_hash,
        }


class ScanLog(db.Model):
    __tablename__ = "scan_logs"

    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id", ondelete="SET NULL"), nullable=True, index=True)
    qr_code_id = db.Column(db.Integer, db.ForeignKey("qr_codes.id", ondelete="SET NULL"), nullable=True, index=True)
    customer_id = db.Column(db.Integer, db.ForeignKey("customers.id", ondelete="SET NULL"), nullable=True, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    submitted_product_uid = db.Column(db.String(100), nullable=True, index=True)
    submitted_visible_ref = db.Column(db.String(150), nullable=True)
    submitted_hidden_token_hash = db.Column(db.String(64), nullable=True)
    verification_method = db.Column(
        db.Enum("physical_dual_qr", "online_qr", "online_product_id", name="verification_method_enum"),
        nullable=False,
    )
    verification_result = db.Column(
        db.Enum("VERIFIED", "INVALID", "SUSPICIOUS", name="verification_result_enum"),
        nullable=False,
        index=True,
    )
    result_summary = db.Column(db.String(500), nullable=False)
    scan_location = db.Column(db.String(200), nullable=True)
    ip_hash = db.Column(db.String(64), nullable=True, index=True)
    session_fingerprint = db.Column(db.String(64), nullable=True, index=True)
    repeated_scan_count = db.Column(db.Integer, default=1, nullable=False)
    scanned_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)

    product = db.relationship("Product", back_populates="scan_logs")
    qr_code = db.relationship("QRCode", back_populates="scan_logs")
    customer = db.relationship("Customer", back_populates="scan_logs")


class Certificate(db.Model):
    __tablename__ = "certificates"

    id = db.Column(db.Integer, primary_key=True)
    certificate_number = db.Column(db.String(80), unique=True, nullable=False, index=True)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True)
    manufacturer_id = db.Column(
        db.Integer, db.ForeignKey("manufacturers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    certificate_type = db.Column(
        db.Enum("registration_certificate", "physical_verification_proof", name="certificate_type_enum"),
        default="registration_certificate",
        nullable=False,
    )
    visible_qr_reference = db.Column(db.String(100), nullable=False)
    blockchain_tx_hash = db.Column(db.String(100), nullable=True)
    verification_url = db.Column(db.String(300), nullable=False)
    issued_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    pdf_filename = db.Column(db.String(255), nullable=True)
    is_valid = db.Column(db.Boolean, default=True, nullable=False)
    scan_log_id = db.Column(db.Integer, db.ForeignKey("scan_logs.id", ondelete="SET NULL"), nullable=True)

    product = db.relationship("Product", back_populates="certificates")
    manufacturer = db.relationship("Manufacturer", back_populates="certificates")


class SuspiciousActivity(db.Model):
    __tablename__ = "suspicious_activities"

    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id", ondelete="SET NULL"), nullable=True, index=True)
    scan_log_id = db.Column(db.Integer, db.ForeignKey("scan_logs.id", ondelete="SET NULL"), nullable=True)
    activity_type = db.Column(
        db.Enum(
            "repeated_scan",
            "invalid_token",
            "hidden_qr_mismatch",
            "unusual_pattern",
            "concurrent_location_anomaly",
            name="suspicious_type_enum",
        ),
        nullable=False,
        index=True,
    )
    severity = db.Column(
        db.Enum("low", "medium", "high", "critical", name="suspicious_severity_enum"),
        nullable=False,
        index=True,
    )
    description = db.Column(db.Text, nullable=False)
    occurrence_count = db.Column(db.Integer, default=1, nullable=False)
    status = db.Column(
        db.Enum("open", "investigating", "resolved_benign", "confirmed_counterfeit", name="suspicious_status_enum"),
        default="open",
        nullable=False,
        index=True,
    )
    manufacturer_notes = db.Column(db.Text, nullable=True)
    detected_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now, nullable=False)

    product = db.relationship("Product", back_populates="suspicious_activities")
    scan_log = db.relationship("ScanLog")


class ProductReport(db.Model):
    __tablename__ = "product_reports"

    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id", ondelete="SET NULL"), nullable=True, index=True)
    reported_product_uid = db.Column(db.String(100), nullable=False, index=True)
    reported_product_name = db.Column(db.String(200), nullable=False)
    reporter_user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    issue_description = db.Column(db.Text, nullable=False)
    image_path = db.Column(db.String(300), nullable=True)
    contact_email = db.Column(db.String(255), nullable=False)
    contact_phone = db.Column(db.String(40), nullable=True)
    status = db.Column(
        db.Enum("submitted", "under_review", "resolved", name="report_status_enum"),
        default="submitted",
        nullable=False,
        index=True,
    )
    manufacturer_response = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now, nullable=False)

    product = db.relationship("Product")


class BlockchainRecord(db.Model):
    __tablename__ = "blockchain_records"

    id = db.Column(db.Integer, primary_key=True)
    entity_type = db.Column(
        db.Enum("product_registration", "journey_event", name="blockchain_entity_enum"),
        nullable=False,
        index=True,
    )
    entity_id = db.Column(db.Integer, nullable=False, index=True)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True)
    record_hash = db.Column(db.String(64), nullable=False, index=True)
    tx_hash = db.Column(db.String(100), unique=True, nullable=True)
    block_number = db.Column(db.Integer, nullable=True)
    contract_address = db.Column(db.String(64), nullable=True)
    network_name = db.Column(db.String(100), nullable=False, default="Hardhat Local Testnet")
    chain_id = db.Column(db.Integer, nullable=True)
    status = db.Column(
        db.Enum("confirmed", "pending", "failed", "not_anchored", name="blockchain_status_enum"),
        default="not_anchored",
        nullable=False,
        index=True,
    )
    error_message = db.Column(db.Text, nullable=True)
    anchored_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    product = db.relationship("Product", back_populates="blockchain_records")


class ContactInquiry(db.Model):
    __tablename__ = "contact_inquiries"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    email = db.Column(db.String(255), nullable=False)
    organization = db.Column(db.String(200), nullable=True)
    subject = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
