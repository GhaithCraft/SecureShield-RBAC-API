import os
from datetime import timedelta
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent


class Config:
    """Application configuration.

    JWT_SECRET should be changed before deployment. The default value is only for
    local academic demonstration so the project can run immediately after cloning.
    """

    DB_PATH = os.getenv("SECURESHIELD_DB_PATH", str(BASE_DIR / "secureshield.db"))
    JWT_SECRET = os.getenv("JWT_SECRET", "change-this-development-secret-key")
    JWT_ALGORITHM = "HS256"
    JWT_EXPIRES_DELTA = timedelta(minutes=int(os.getenv("JWT_EXPIRES_MINUTES", "30")))
    SECURITY_LOG_FILE = os.getenv("SECURITY_LOG_FILE", str(BASE_DIR / "security.log"))
    JSON_SORT_KEYS = False
