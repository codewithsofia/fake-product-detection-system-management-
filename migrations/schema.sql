-- ProductSure - MySQL Database Schema
-- Matches SQLAlchemy models in models.py (11 core tables + contact_inquiries)

CREATE DATABASE IF NOT EXISTS productsure CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE productsure;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('manufacturer', 'customer') NOT NULL,
    full_name VARCHAR(150) NOT NULL,
    phone VARCHAR(40) NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_users_role (role)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS manufacturers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL UNIQUE,
    company_name VARCHAR(200) NOT NULL,
    registration_number VARCHAR(120) NOT NULL UNIQUE,
    industry VARCHAR(120) NOT NULL,
    website VARCHAR(255) NULL,
    country VARCHAR(100) NOT NULL,
    address VARCHAR(300) NOT NULL,
    contact_email VARCHAR(255) NOT NULL,
    contact_phone VARCHAR(40) NOT NULL,
    verification_status ENUM('verified', 'pending', 'suspended') NOT NULL DEFAULT 'verified',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_manufacturers_company (company_name),
    CONSTRAINT fk_manufacturers_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS customers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL UNIQUE,
    city VARCHAR(100) NULL,
    country VARCHAR(100) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_customers_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS products (
    id INT AUTO_INCREMENT PRIMARY KEY,
    manufacturer_id INT NOT NULL,
    product_uid VARCHAR(100) NOT NULL UNIQUE,
    product_name VARCHAR(200) NOT NULL,
    brand_name VARCHAR(150) NOT NULL,
    category VARCHAR(120) NOT NULL,
    model_number VARCHAR(120) NOT NULL,
    batch_number VARCHAR(120) NOT NULL,
    manufacturing_date DATE NOT NULL,
    expiry_date DATE NULL,
    manufacturing_location VARCHAR(200) NOT NULL,
    description TEXT NOT NULL,
    image_path VARCHAR(300) NULL,
    status ENUM('active', 'recalled', 'discontinued') NOT NULL DEFAULT 'active',
    record_hash VARCHAR(64) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_products_manufacturer (manufacturer_id),
    INDEX idx_products_name (product_name),
    INDEX idx_products_category (category),
    INDEX idx_products_batch (batch_number),
    INDEX idx_products_status (status),
    INDEX idx_products_hash (record_hash),
    CONSTRAINT fk_products_manufacturer FOREIGN KEY (manufacturer_id) REFERENCES manufacturers(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS qr_codes (
    id INT AUTO_INCREMENT PRIMARY KEY,
    product_id INT NOT NULL,
    qr_type ENUM('visible', 'hidden') NOT NULL,
    reference_code VARCHAR(100) NOT NULL UNIQUE,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    encrypted_token TEXT NOT NULL,
    image_filename VARCHAR(255) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    total_scans INT NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_product_qr_type (product_id, qr_type),
    INDEX idx_qr_product (product_id),
    CONSTRAINT fk_qr_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS product_journey (
    id INT AUTO_INCREMENT PRIMARY KEY,
    product_id INT NOT NULL,
    stage ENUM('Manufacturer', 'Distributor', 'Retailer', 'Customer') NOT NULL,
    organization_name VARCHAR(200) NOT NULL,
    location VARCHAR(200) NOT NULL,
    event_timestamp DATETIME NOT NULL,
    reference_number VARCHAR(120) NOT NULL,
    status ENUM('Completed', 'In Transit', 'Handed Over', 'Correction') NOT NULL,
    notes TEXT NULL,
    is_immutable BOOLEAN NOT NULL DEFAULT TRUE,
    corrects_event_id INT NULL,
    created_by_user_id INT NOT NULL,
    record_hash VARCHAR(64) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_journey_product (product_id),
    INDEX idx_journey_timestamp (event_timestamp),
    INDEX idx_journey_hash (record_hash),
    CONSTRAINT fk_journey_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
    CONSTRAINT fk_journey_corrects FOREIGN KEY (corrects_event_id) REFERENCES product_journey(id) ON DELETE SET NULL,
    CONSTRAINT fk_journey_user FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS scan_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    product_id INT NULL,
    qr_code_id INT NULL,
    customer_id INT NULL,
    user_id INT NULL,
    submitted_product_uid VARCHAR(100) NULL,
    submitted_visible_ref VARCHAR(150) NULL,
    submitted_hidden_token_hash VARCHAR(64) NULL,
    verification_method ENUM('physical_dual_qr', 'online_qr', 'online_product_id') NOT NULL,
    verification_result ENUM('VERIFIED', 'INVALID', 'SUSPICIOUS') NOT NULL,
    result_summary VARCHAR(500) NOT NULL,
    scan_location VARCHAR(200) NULL,
    ip_hash VARCHAR(64) NULL,
    session_fingerprint VARCHAR(64) NULL,
    repeated_scan_count INT NOT NULL DEFAULT 1,
    scanned_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_scan_product (product_id),
    INDEX idx_scan_qr (qr_code_id),
    INDEX idx_scan_customer (customer_id),
    INDEX idx_scan_result (verification_result),
    INDEX idx_scan_time (scanned_at),
    CONSTRAINT fk_scan_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE SET NULL,
    CONSTRAINT fk_scan_qr FOREIGN KEY (qr_code_id) REFERENCES qr_codes(id) ON DELETE SET NULL,
    CONSTRAINT fk_scan_customer FOREIGN KEY (customer_id) REFERENCES customers(id) ON DELETE SET NULL,
    CONSTRAINT fk_scan_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS certificates (
    id INT AUTO_INCREMENT PRIMARY KEY,
    certificate_number VARCHAR(80) NOT NULL UNIQUE,
    product_id INT NOT NULL,
    manufacturer_id INT NOT NULL,
    certificate_type ENUM('registration_certificate', 'physical_verification_proof') NOT NULL DEFAULT 'registration_certificate',
    visible_qr_reference VARCHAR(100) NOT NULL,
    blockchain_tx_hash VARCHAR(100) NULL,
    verification_url VARCHAR(300) NOT NULL,
    issued_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    pdf_filename VARCHAR(255) NULL,
    is_valid BOOLEAN NOT NULL DEFAULT TRUE,
    scan_log_id INT NULL,
    INDEX idx_cert_product (product_id),
    INDEX idx_cert_manufacturer (manufacturer_id),
    CONSTRAINT fk_cert_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
    CONSTRAINT fk_cert_manufacturer FOREIGN KEY (manufacturer_id) REFERENCES manufacturers(id) ON DELETE CASCADE,
    CONSTRAINT fk_cert_scan_log FOREIGN KEY (scan_log_id) REFERENCES scan_logs(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS suspicious_activities (
    id INT AUTO_INCREMENT PRIMARY KEY,
    product_id INT NULL,
    scan_log_id INT NULL,
    activity_type ENUM('repeated_scan', 'invalid_token', 'hidden_qr_mismatch', 'unusual_pattern', 'concurrent_location_anomaly') NOT NULL,
    severity ENUM('low', 'medium', 'high', 'critical') NOT NULL,
    description TEXT NOT NULL,
    occurrence_count INT NOT NULL DEFAULT 1,
    status ENUM('open', 'investigating', 'resolved_benign', 'confirmed_counterfeit') NOT NULL DEFAULT 'open',
    manufacturer_notes TEXT NULL,
    detected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_susp_product (product_id),
    INDEX idx_susp_type (activity_type),
    INDEX idx_susp_status (status),
    CONSTRAINT fk_susp_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE SET NULL,
    CONSTRAINT fk_susp_scan FOREIGN KEY (scan_log_id) REFERENCES scan_logs(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS product_reports (
    id INT AUTO_INCREMENT PRIMARY KEY,
    product_id INT NULL,
    reported_product_uid VARCHAR(100) NOT NULL,
    reported_product_name VARCHAR(200) NOT NULL,
    reporter_user_id INT NULL,
    issue_description TEXT NOT NULL,
    image_path VARCHAR(300) NULL,
    contact_email VARCHAR(255) NOT NULL,
    contact_phone VARCHAR(40) NULL,
    status ENUM('submitted', 'under_review', 'resolved') NOT NULL DEFAULT 'submitted',
    manufacturer_response TEXT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_report_product (product_id),
    INDEX idx_report_uid (reported_product_uid),
    CONSTRAINT fk_report_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE SET NULL,
    CONSTRAINT fk_report_user FOREIGN KEY (reporter_user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS blockchain_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    entity_type ENUM('product_registration', 'journey_event') NOT NULL,
    entity_id INT NOT NULL,
    product_id INT NOT NULL,
    record_hash VARCHAR(64) NOT NULL,
    tx_hash VARCHAR(100) NULL UNIQUE,
    block_number INT NULL,
    contract_address VARCHAR(64) NULL,
    network_name VARCHAR(100) NOT NULL DEFAULT 'Hardhat Local Testnet',
    chain_id INT NULL,
    status ENUM('confirmed', 'pending', 'failed', 'not_anchored') NOT NULL DEFAULT 'not_anchored',
    error_message TEXT NULL,
    anchored_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_bc_entity (entity_type, entity_id),
    INDEX idx_bc_product (product_id),
    INDEX idx_bc_hash (record_hash),
    CONSTRAINT fk_bc_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS contact_inquiries (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(150) NOT NULL,
    email VARCHAR(255) NOT NULL,
    organization VARCHAR(200) NULL,
    subject VARCHAR(200) NOT NULL,
    message TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;
