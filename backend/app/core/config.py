"""Application configuration loaded from environment variables and .env."""

from functools import lru_cache
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime settings for the FW2 recon backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Grad1 FW2 Recon API"
    app_version: str = "0.1.0"
    api_host: str = "127.0.0.1"
    api_port: int = 8000

    # Stored as CSV string so students can edit .env without JSON quoting.
    allowed_targets_csv: str = Field(
        default="http://127.0.0.1:8080,http://127.0.0.1:3000",
        alias="ALLOWED_TARGETS",
    )

    database_path: str = "./data/fw2_recon.db"

    crawler_max_depth: int = Field(default=2, ge=0, le=5)
    crawler_max_requests: int = Field(default=40, ge=1, le=200)
    crawler_timeout_seconds: float = Field(default=10.0, gt=0, le=60)
    crawler_rate_limit_rps: float = Field(default=4.0, gt=0, le=20)

    nmap_binary: str = "nmap"
    nmap_timeout_seconds: int = Field(default=60, ge=5, le=300)

    zap_enabled: bool = False
    zap_base_url: str = "http://127.0.0.1:8081"
    zap_api_key: str = ""
    zap_timeout_seconds: int = Field(default=60, ge=5, le=300)

    burp_enabled: bool = False
    burp_api_url: str = ""
    burp_api_key: str = ""
    burp_proxy_url: str = ""

    @field_validator("api_host")
    @classmethod
    def enforce_loopback_host(cls, value: str) -> str:
        """Prevent accidental exposure on non-loopback interfaces."""
        cleaned = value.strip().lower()
        if cleaned not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError(
                f"Refusing non-loopback API_HOST={value!r}. Use 127.0.0.1."
            )
        return cleaned

    @property
    def allowed_targets(self) -> list[str]:
        """Return normalized list of allowlisted origin URLs."""
        return [
            item.strip().rstrip("/")
            for item in self.allowed_targets_csv.split(",")
            if item.strip()
        ]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
