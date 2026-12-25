import os
from dotenv import load_dotenv

load_dotenv()


def _env_bool(key: str, default: bool = False) -> bool:
    val = os.getenv(key)
    if val is None or val.strip() == "":
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _env_int(key: str, default: int) -> int:
    val = os.getenv(key)
    if val is None or val.strip() == "":
        return default
    try:
        return int(val.strip())
    except ValueError:
        return default


class Settings:
    APP_NAME = os.getenv("APP_NAME", "SentinelCM")
    APP_VERSION = os.getenv("APP_VERSION", "1.0.0")

    # Supports both MONGO_URI and legacy MONGO_URL cleanly
    MONGO_URI = (
        os.getenv("MONGO_URI")
        or os.getenv("MONGO_URL")
        or "mongodb://localhost:27017"
    )
    DATABASE_NAME = os.getenv("DATABASE_NAME", "sentinelcm")

    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "change-me-in-production")
    JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
    ACCESS_TOKEN_EXPIRE_MINUTES = _env_int("ACCESS_TOKEN_EXPIRE_MINUTES", 60)

    # Provider-agnostic SMTP (Mailpit default in Docker; swap via .env for Brevo/Mailtrap/Resend/Gmail)
    SMTP_ENABLED = _env_bool("SMTP_ENABLED", True)
    SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
    SMTP_PORT = _env_int("SMTP_PORT", 1025)
    SMTP_USER = os.getenv("SMTP_USER", "").strip()
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
    SMTP_FROM = os.getenv("SMTP_FROM", "alerts@sentinelcm.local").strip()
    SMTP_TO = [
        addr.strip()
        for addr in os.getenv("SMTP_TO", "soc-team@sentinelcm.local").split(",")
        if addr.strip()
    ]
    SMTP_STARTTLS = _env_bool("SMTP_STARTTLS", False)
    SMTP_USE_TLS = _env_bool("SMTP_USE_TLS", False)
    SMTP_TIMEOUT_SECONDS = _env_int("SMTP_TIMEOUT_SECONDS", 10)

    # Alert fatigue controls + optional ChatOps Webhook (Discord / Slack / generic JSON)
    ALERT_EMAIL_MIN_SEVERITY = os.getenv("ALERT_EMAIL_MIN_SEVERITY", "High").strip()
    ALERT_NOTIFY_COOLDOWN_SECONDS = _env_int("ALERT_NOTIFY_COOLDOWN_SECONDS", 60)
    WEBHOOK_URL = os.getenv("WEBHOOK_URL", "").strip()
    WEBHOOK_TIMEOUT_SECONDS = _env_int("WEBHOOK_TIMEOUT_SECONDS", 5)

    # Log archiving & retention (.json.gz)
    ARCHIVE_ENABLED = _env_bool("ARCHIVE_ENABLED", True)
    ARCHIVE_DIR = os.getenv("ARCHIVE_DIR", "./archives").strip()
    ARCHIVE_RETENTION_DAYS = _env_int("ARCHIVE_RETENTION_DAYS", 7)
    ARCHIVE_INTERVAL_HOURS = _env_int("ARCHIVE_INTERVAL_HOURS", 24)

    # Dynamic Threat Score window (full weight inside window, decayed afterward)
    THREAT_SCORE_WINDOW_HOURS = _env_int("THREAT_SCORE_WINDOW_HOURS", 24)

    # Optional OpenAI-compatible Incident Summarizer (OpenAI / Groq / OpenRouter / Ollama)
    AI_SUMMARY_ENABLED = _env_bool("AI_SUMMARY_ENABLED", False)
    OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
    OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").strip()
    OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip()
    AI_SUMMARY_TIMEOUT_SECONDS = _env_int("AI_SUMMARY_TIMEOUT_SECONDS", 12)


settings = Settings()