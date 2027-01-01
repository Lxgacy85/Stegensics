"""Application settings loaded from environment variables or backend/.env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    """Runtime configuration. Values are separate from source code."""

    model_config = SettingsConfigDict(
        env_prefix="STEGENSICS_",
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Stegensics"
    app_version: str = "0.3.0"
    pipeline_version: str = "0.3.0"

    data_dir: Path = PROJECT_ROOT / "data"
    max_upload_bytes: int = 50 * 1024 * 1024

    min_string_length: int = 4
    max_strings: int = 200
    max_string_length: int = 256

    entropy_block_size: int = 4096
    high_entropy_threshold: float = 7.5

    max_embedded_hits: int = 32
    max_flag_matches: int = 64

    max_image_pixels: int = 4_000_000
    max_lsb_extract_bytes: int = 65536

    @property
    def resolved_data_dir(self) -> Path:
        return self.data_dir.expanduser().resolve()

    @property
    def files_dir(self) -> Path:
        return self.resolved_data_dir / "files"

    @property
    def database_url(self) -> str:
        return f"sqlite:///{(self.resolved_data_dir / 'stegensics.db').as_posix()}"


@lru_cache
def get_settings() -> Settings:
    return Settings()
