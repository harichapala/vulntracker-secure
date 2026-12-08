import os
import secrets


DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./vulntracker.db")
SECRET_KEY = os.getenv("JWT_SECRET")
if not SECRET_KEY and os.getenv("APP_ENV") == "production":
    secret_file = os.getenv("JWT_SECRET_FILE")
    if secret_file:
        with open(secret_file, encoding="utf-8") as secret:
            SECRET_KEY = secret.read().strip()
if not SECRET_KEY:
    if os.getenv("APP_ENV") == "production":
        raise RuntimeError("JWT_SECRET or JWT_SECRET_FILE is required in production")
    SECRET_KEY = secrets.token_urlsafe(32)
if os.getenv("APP_ENV") == "production" and len(SECRET_KEY.encode("utf-8")) < 32:
    raise RuntimeError("The production JWT signing secret must be at least 32 bytes")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

NOTIFY_SERVICE_URL = os.getenv("NOTIFY_SERVICE_URL", "http://localhost:3001")
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "http://localhost:8000")
