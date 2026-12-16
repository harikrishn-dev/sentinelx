import os
from pathlib import Path
from pydantic import BaseModel, Field


class Settings(BaseModel):
    app_name: str = "SentinelX"
    app_version: str = "1.0.0"
    database_url: str = Field(default_factory=lambda: os.getenv("SENTINELX_DATABASE_URL", ""))
    base_dir: Path = Path(__file__).resolve().parents[3]
    rules_dir: Path = Path(__file__).resolve().parents[3] / "rules"
    data_dir: Path = Path(__file__).resolve().parents[3] / "data"
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8000", "*"]

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        db_path = self.base_dir / "sentinelx.db"
        return f"sqlite:///{db_path}"


settings = Settings()
