import os
from datetime import timedelta
from urllib.parse import parse_qsl, quote_plus, urlencode, urlparse, urlunparse
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


def _resolve_ssl_ca_path(ssl_ca: str) -> str:
    """Return a filesystem path to a CA bundle, supporting inline PEM env values on serverless hosts."""
    if not ssl_ca:
        return ""
    if "BEGIN CERTIFICATE" in ssl_ca:
        tmp_dir = "/tmp/productsure" if os.environ.get("VERCEL") else os.path.join(BASE_DIR, "instance")
        os.makedirs(tmp_dir, exist_ok=True)
        pem_path = os.path.join(tmp_dir, "db_ca.pem")
        with open(pem_path, "w", encoding="utf-8") as f:
            f.write(ssl_ca.replace("\\n", "\n"))
        return pem_path
    return ssl_ca


def build_database_uri_and_options():
    """
    Build SQLAlchemy MySQL URI and PyMySQL engine options from environment variables.
    Supports SQLALCHEMY_DATABASE_URI, DATABASE_URL, MYSQL_URL, or discrete DB_* variables,
    and translates cloud MySQL TLS/SSL settings for PyMySQL.
    """
    raw_url = (
        os.environ.get("SQLALCHEMY_DATABASE_URI")
        or os.environ.get("DATABASE_URL")
        or os.environ.get("MYSQL_URL")
        or ""
    ).strip()

    ssl_requested = os.environ.get("DB_SSL", "").lower() in ("1", "true", "yes", "require", "required")
    ssl_ca = os.environ.get("DB_SSL_CA", "").strip()

    if raw_url:
        if raw_url.startswith("mysql://"):
            raw_url = "mysql+pymysql://" + raw_url[len("mysql://") :]
        elif raw_url.startswith("mysql2://"):
            raw_url = "mysql+pymysql://" + raw_url[len("mysql2://") :]

        parsed = urlparse(raw_url)
        query_params = dict(parse_qsl(parsed.query, keep_blank_values=True))

        for ssl_key in ("ssl-mode", "ssl_mode", "sslmode", "ssl"):
            if ssl_key in query_params:
                val = query_params.pop(ssl_key).lower()
                if val not in ("0", "false", "disabled", "disable"):
                    ssl_requested = True

        for ca_key in ("sslca", "ssl_ca"):
            if ca_key in query_params:
                ssl_ca = query_params.pop(ca_key) or ssl_ca
                ssl_requested = True

        if "charset" not in query_params:
            query_params["charset"] = "utf8mb4"

        uri = urlunparse(parsed._replace(query=urlencode(query_params)))
    else:
        db_host = os.environ.get("DB_HOST", "127.0.0.1")
        db_port = os.environ.get("DB_PORT", "3306")
        db_user = quote_plus(os.environ.get("DB_USER", "root"))
        db_password = quote_plus(os.environ.get("DB_PASSWORD", ""))
        db_name = os.environ.get("DB_NAME", "productsure")
        uri = f"mysql+pymysql://{db_user}:{db_password}@{db_host}:{db_port}/{db_name}?charset=utf8mb4"

    connect_args = {"connect_timeout": 10}
    resolved_ca = _resolve_ssl_ca_path(ssl_ca)
    if ssl_requested or resolved_ca:
        if resolved_ca and os.path.exists(resolved_ca):
            connect_args["ssl"] = {"ca": resolved_ca}
        else:
            try:
                import certifi

                connect_args["ssl"] = {"ca": certifi.where()}
            except ImportError:
                connect_args["ssl"] = {"check_hostname": True}

    engine_options = {
        "pool_pre_ping": True,
        "pool_recycle": 280,
        "connect_args": connect_args,
    }
    if os.environ.get("VERCEL"):
        engine_options["pool_size"] = 2
        engine_options["max_overflow"] = 3

    return uri, engine_options


_DB_URI, _DB_ENGINE_OPTIONS = build_database_uri_and_options()


class Config:
    """Base application configuration loaded from environment variables."""

    SECRET_KEY = os.environ.get("SECRET_KEY", "change-this-in-production-productsure")
    APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://127.0.0.1:5000")

    DB_HOST = os.environ.get("DB_HOST", "127.0.0.1")
    DB_PORT = os.environ.get("DB_PORT", "3306")
    DB_USER = os.environ.get("DB_USER", "root")
    DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
    DB_NAME = os.environ.get("DB_NAME", "productsure")

    SQLALCHEMY_DATABASE_URI = _DB_URI
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = _DB_ENGINE_OPTIONS

    # Session and Cookie Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get(
        "SESSION_COOKIE_SECURE",
        "true" if os.environ.get("VERCEL") else "false",
    ).lower() == "true"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    # CSRF Protection
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # File Upload Limits & Paths
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", 5 * 1024 * 1024))
    ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
    UPLOAD_FOLDER = (
        "/tmp/productsure/uploads"
        if os.environ.get("VERCEL")
        else os.path.join(BASE_DIR, os.environ.get("UPLOAD_FOLDER", "static/uploads"))
    )
    PRIVATE_STORAGE_FOLDER = (
        "/tmp/productsure/storage"
        if os.environ.get("VERCEL")
        else os.path.join(BASE_DIR, os.environ.get("PRIVATE_STORAGE_FOLDER", "instance/storage"))
    )

    # Blockchain Integration (Local Hardhat Testnet by default)
    BLOCKCHAIN_MODE = os.environ.get("BLOCKCHAIN_MODE", "hardhat_local")
    BLOCKCHAIN_NETWORK_NAME = os.environ.get("BLOCKCHAIN_NETWORK_NAME", "Hardhat Local Testnet")
    BLOCKCHAIN_RPC_URL = os.environ.get("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:8545")
    BLOCKCHAIN_CHAIN_ID = int(os.environ.get("BLOCKCHAIN_CHAIN_ID", "31337"))
    BLOCKCHAIN_PRIVATE_KEY = os.environ.get("BLOCKCHAIN_PRIVATE_KEY", "")
    BLOCKCHAIN_CONTRACT_ADDRESS = os.environ.get("BLOCKCHAIN_CONTRACT_ADDRESS", "")
    BLOCKCHAIN_DEPLOYMENT_FILE = os.path.join(
        BASE_DIR, os.environ.get("BLOCKCHAIN_DEPLOYMENT_FILE", "blockchain/deployment.json")
    )


class TestingConfig(Config):
    """Test configuration."""

    TESTING = True
    WTF_CSRF_ENABLED = True
