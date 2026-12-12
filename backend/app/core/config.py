from functools import lru_cache
from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "AegisURL Threat Intelligence Platform"
    APP_VERSION: str = "1.0.0"
    APP_ENV: str = "development"
    DEBUG: bool = False

    SECRET_KEY: str = "dev-insecure-secret-key-change-in-production-32chars"
    ENCRYPTION_KEY: str = ""
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    DATABASE_URL: str = "sqlite:///./data/aegis_url.db"
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/1"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/2"

    CORS_ORIGINS: str = "http://localhost:5173,http://localhost:5175,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:5175"
    RATE_LIMIT_REQUESTS_PER_MINUTE: int = 120
    AUTH_RATE_LIMIT_PER_MINUTE: int = 20

    BULK_MAX_ROWS: int = 5000
    UPLOAD_MAX_BYTES: int = 10 * 1024 * 1024
    FETCH_TIMEOUT_SECONDS: float = 6.0
    FETCH_MAX_BYTES: int = 524288
    FETCH_MAX_REDIRECTS: int = 5
    CACHE_TTL_SECONDS: int = 3600

    REPORTS_DIR: str = "./data/reports"
    DATA_DIR: str = "./data"

    # Optional environment-seeded vendor credentials
    VIRUSTOTAL_API_KEY: str = ""
    GOOGLE_SAFE_BROWSING_API_KEY: str = ""
    ALIENVAULT_OTX_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    IPINFO_TOKEN: str = ""
    SHODAN_API_KEY: str = ""
    WHOISXML_API_KEY: str = ""
    IBM_XFORCE_KEY: str = ""
    IBM_XFORCE_PASSWORD: str = ""
    URLHAUS_AUTH_KEY: str = ""
    IPQUALITYSCORE_API_KEY: str = ""
    SECURITYTRAILS_API_KEY: str = ""
    CRIMINALIP_API_KEY: str = ""

    @property
    def cors_origin_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    def ensure_directories(self) -> None:
        Path(self.DATA_DIR).mkdir(parents=True, exist_ok=True)
        Path(self.REPORTS_DIR).mkdir(parents=True, exist_ok=True)


@lru_cache()
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_directories()
    return settings
