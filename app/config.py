"""Runtime configuration. Secrets are supplied by the deployment environment."""
import os
from urllib.parse import urlparse

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./vulntracker.db")
SECRET_KEY = os.getenv("SECRET_KEY", "")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))
NOTIFY_SERVICE_URL = os.getenv("NOTIFY_SERVICE_URL", "http://localhost:3001")
NOTIFY_SERVICE_KEY = os.getenv("NOTIFY_SERVICE_KEY", "")
SHARE_BASE_URL = os.getenv("SHARE_BASE_URL", "http://localhost:8000").rstrip("/")
CORS_ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://localhost:8000").split(",")
    if origin.strip()
]

if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY must be set to a random value of at least 32 characters")

parsed_share_url = urlparse(SHARE_BASE_URL)
if parsed_share_url.scheme not in {"http", "https"} or not parsed_share_url.netloc:
    raise RuntimeError("SHARE_BASE_URL must be an absolute HTTP(S) URL")
if parsed_share_url.scheme != "https" and parsed_share_url.hostname not in {"localhost", "127.0.0.1"}:
    raise RuntimeError("SHARE_BASE_URL must use HTTPS outside local development")
