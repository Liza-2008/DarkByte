"""Central settings, read from environment / .env."""
import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


class Settings:
    database_url = os.getenv("DATABASE_URL") or f"sqlite:///{BASE_DIR / 'darkbyte.db'}"

    apktool_cmd = os.getenv("APKTOOL_CMD", "apktool")
    jadx_cmd = os.getenv("JADX_CMD", "jadx")
    adb_cmd = os.getenv("ADB_CMD", "adb")

    llm_provider = os.getenv("LLM_PROVIDER", "anthropic").lower()
    anthropic_key = os.getenv("ANTHROPIC_API_KEY", "")
    anthropic_model = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-5-5")
    gemini_key = os.getenv("GEMINI_API_KEY", "")
    gemini_model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

    sandbox_enabled = _bool("SANDBOX_ENABLED", True)
    sandbox_device = os.getenv("SANDBOX_DEVICE", "emulator-5554")
    sandbox_duration = int(os.getenv("SANDBOX_DURATION_SEC", "90"))
    sandbox_monkey_events = int(os.getenv("SANDBOX_MONKEY_EVENTS", "300"))

    embedding_backend = os.getenv("EMBEDDING_BACKEND", "hashing").lower()

    work_dir = Path(os.getenv("WORK_DIR", BASE_DIR / "work")).resolve()
    models_dir = Path(os.getenv("MODELS_DIR", BASE_DIR / "models")).resolve()
    reference_dir = Path(os.getenv("REFERENCE_DIR", BASE_DIR / "reference" / "brands")).resolve()

    max_upload_mb = int(os.getenv("MAX_UPLOAD_MB", "200"))


settings = Settings()
settings.work_dir.mkdir(parents=True, exist_ok=True)
settings.models_dir.mkdir(parents=True, exist_ok=True)
