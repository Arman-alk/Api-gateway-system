"""Configuration management using Pydantic Settings."""

from enum import StrEnum
from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class AppEnv(StrEnum):
    DEVELOPMENT = "development"
    TESTING = "testing"
    STAGING = "staging"
    PRODUCTION = "production"


class RateLimitFailurePolicy(StrEnum):
    FAIL_CLOSED = "FAIL_CLOSED"
    FAIL_OPEN = "FAIL_OPEN"


class Settings(BaseSettings):
    """Application settings loaded from environment variables and .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Core App
    app_name: str = "QuotaGuard"
    app_env: AppEnv = AppEnv.DEVELOPMENT
    debug: bool = False
    host: str = "0.0.0.0"
    port: int = 8000

    # Cryptographic Pepper (HMAC secret for API key hashing)
    quotaguard_key_pepper: SecretStr = Field(
        default=SecretStr("dev_pepper_do_not_use_in_prod_entropy_32chars_min_length!!"),
        min_length=32,
        description="Master HMAC pepper for hashing API keys. Must never be exposed.",
    )

    # JWT Authentication for Admins
    jwt_secret_key: SecretStr = Field(
        default=SecretStr("dev_jwt_secret_must_be_changed_in_prod_at_least_32_bytes_long!"),
        min_length=32,
        description="Secret key for signing Admin JWT tokens.",
    )
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 60

    # PostgreSQL Database
    database_url: str = "postgresql+asyncpg://postgres:postgrespassword@localhost:5432/quotaguard"
    database_pool_size: int = 20
    database_max_overflow: int = 10

    # Redis
    redis_url: str = "redis://localhost:6379/0"
    redis_pool_size: int = 20

    # Rate Limiting & Quotas
    rate_limit_failure_policy: RateLimitFailurePolicy = RateLimitFailurePolicy.FAIL_CLOSED
    rate_limit_default_grace_period_seconds: int = 86400  # 24 hours

    # Quotes Catalog
    quotes_data_source: str = "internal"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached instance of application settings."""
    return Settings()
