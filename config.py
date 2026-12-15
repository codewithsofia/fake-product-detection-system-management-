import os
from datetime import timedelta
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


class Config:
    """Base application configuration loaded from environment variables."""

    SECRET_KEY = os.environ.get("SECRET_KEY", "change-this-in-production-productsure")
    APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://127.0.0.1:5000")

    DB_HOST = os.environ.get("DB_HOST", "127.0.0.1")
    DB_PORT = os.environ.get("DB_PORT", "3306")
    DB_USER = os.environ.get("DB_USER", "root")
    DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
    DB_NAME = os.environ.get("DB_NAME", "productsure")

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "SQLALCHEMY_DATABASE_URI",
        f"mysql+pymysql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}?charset=utf8mb4",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 280,
    }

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
