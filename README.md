# ProductSure – Product Authentication and Verification System

ProductSure is a full-stack web application for counterfeit product detection, dual-QR physical authentication, online listing verification, supply-chain product journey tracking, PDF digital authenticity certificates, duplicate QR scan detection, and Ethereum-compatible blockchain record verification.

## Architecture & Technology Stack

- **Backend**: Python 3.12, Flask, Flask-SQLAlchemy, Flask-Migrate, Flask-WTF (CSRF)
- **Database**: MySQL / MariaDB (`PyMySQL` + `migrations/schema.sql`)
- **Frontend**: HTML5, CSS3, JavaScript, Bootstrap 5, `html5-qrcode` (live camera + image upload scanning)
- **QR & PDF**: `qrcode[pil]`, Pillow, `ReportLab`
- **Blockchain**: Solidity (`^0.8.20`), Hardhat local test network, `Web3.py` (`services/blockchain_service.py`)

## Project Structure

```text
├── app.py                  # Flask application factory & error handlers
├── config.py               # Environment-based configuration
├── models.py               # 11 core SQLAlchemy models + contact_inquiries
├── requirements.txt        # Python dependencies
├── .env.example            # Environment variable template
├── seed_demo.py            # Optional demonstration data seeder
├── routes/
│   ├── auth.py             # Common login, manufacturer/customer registration, logout
│   ├── public.py           # Home, verify hub, physical/online verify, certificates, report, contact
│   ├── manufacturer.py     # Manufacturer dashboard, products, dual QR, journey, PDFs, scan monitor
│   ├── customer.py         # Customer dashboard & saved scan history
│   └── api.py              # RESTful JSON endpoints
├── services/
│   ├── security_service.py # Hashing, Fernet QR token encryption, image validation, RBAC
│   ├── qr_service.py       # Visible & hidden QR pair generation and protected storage
│   ├── verification_service.py # Dual-QR verification & duplicate scan detection
│   ├── certificate_service.py  # ReportLab PDF digital certificate generator
│   └── blockchain_service.py   # Isolated Web3.py smart contract integration
├── blockchain/
│   ├── contracts/ProductSureRegistry.sol
│   ├── scripts/deploy.js
│   ├── hardhat.config.js
│   └── package.json
├── migrations/
│   └── schema.sql          # Complete MySQL DDL schema
├── templates/              # Jinja2 templates (public, auth, manufacturer, customer)
├── static/                 # CSS, JS, logo, local Bootstrap/html5-qrcode vendor assets
└── tests/                  # Automated end-to-end pytest suite
```

## Local Setup & Run Instructions

### 1. Database Setup (MySQL / MariaDB)

1. Start your local MySQL server (e.g., XAMPP MySQL on `127.0.0.1:3306`).
2. Create the database and schema:

```bash
mysql -u root -e "CREATE DATABASE IF NOT EXISTS productsure CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
mysql -u root productsure < migrations/schema.sql
```

3. Copy `.env.example` to `.env` and update credentials if needed.

### 2. Python Virtual Environment

```powershell
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Blockchain Test Mode Setup (Hardhat Local Network)

In a separate terminal:

```powershell
cd blockchain
npm install
npx hardhat compile
npx hardhat node
```

In another terminal, deploy `ProductSureRegistry.sol` to the local Hardhat node:

```powershell
cd blockchain
npx hardhat run scripts/deploy.js --network localhost
```

This writes the deployed contract address and ABI to `blockchain/deployment.json`.

### 4. Optional Demonstration Data

To seed clearly labeled demonstration accounts and sample products:

```powershell
.\venv\Scripts\python.exe seed_demo.py
```

Demo accounts created by `seed_demo.py`:
- **Manufacturer**: `manufacturer@demo.productsure.local` / `DemoMfg@2026`
- **Customer**: `customer@demo.productsure.local` / `DemoCust@2026`

### 5. Run the Flask Application

```powershell
.\venv\Scripts\python.exe app.py
```

Open `http://127.0.0.1:5000` in your browser.

### 6. Run Automated Tests

```powershell
.\venv\Scripts\pytest.exe -v
```
