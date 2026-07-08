from functools import lru_cache
from pathlib import Path
import os

from pydantic import BaseModel, Field


class Settings(BaseModel):
    app_name: str = "AI Security Investigation & Governance Platform"
    environment: str = Field(default_factory=lambda: os.getenv("AISG_ENV", "local"))
    database_path: Path = Field(
        default_factory=lambda: Path(
            os.getenv(
                "AISG_DB_PATH",
                str(Path(__file__).resolve().parents[2] / "data" / "aisecgov.db"),
            )
        )
    )
    session_minutes: int = Field(default_factory=lambda: int(os.getenv("AISG_SESSION_MINUTES", "480")))
    allowed_origins: list[str] = Field(
        default_factory=lambda: [
            origin.strip()
            for origin in os.getenv(
                "AISG_ALLOWED_ORIGINS",
                "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173",
            ).split(",")
            if origin.strip()
        ]
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
