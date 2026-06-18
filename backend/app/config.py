"""Deploy-time settings only.

Operational policy (NVD URLs, branding, schedules, severity thresholds, etc.)
lives in the system_config table and is edited via the admin UI. Do NOT add
business config here — add it to the migration that seeds system_config.
"""
from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


# Verbatim values from .env.example and common placeholder lookalikes — booting
# with any of these means the operator copy-pasted .env.example and forgot to
# substitute. Refuse rather than ship with a known secret.
_PLACEHOLDER_SECRETS = {
    "change-me-to-a-long-random-string-min-48-chars",
    "change-me-please-this-is-not-secret-enough-yet",
    "ci-test-secret-key-for-github-actions-only-min48!!",
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", case_sensitive=False)

    database_url: str
    secret_key: str
    environment: str = "development"
    log_level: str = "INFO"
    frontend_dir: str = "/frontend"

    @field_validator("secret_key")
    @classmethod
    def _validate_secret_key(cls, v: str) -> str:
        if len(v) < 48:
            raise ValueError("SECRET_KEY must be at least 48 characters long")
        # The CI placeholder is allowed in test/CI by setting ENVIRONMENT=test;
        # production / development reject it.
        import os
        if os.environ.get("ENVIRONMENT", "").lower() in ("test", "ci"):
            return v
        if v in _PLACEHOLDER_SECRETS:
            raise ValueError(
                "SECRET_KEY matches a known placeholder value. "
                "Generate a real secret: `python -c 'import secrets; print(secrets.token_urlsafe(48))'`"
            )
        return v

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
