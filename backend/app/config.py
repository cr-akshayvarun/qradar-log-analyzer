import os


class Settings:
    APP_NAME: str = "AI-Powered QRadar Log Analyzer"
    ELASTICSEARCH_HOST: str = os.getenv("ELASTICSEARCH_HOST", "http://localhost:9200")
    ELASTICSEARCH_INDEX_LOGS: str = "qradar-logs"
    ELASTICSEARCH_INDEX_INCIDENTS: str = "qradar-incidents"
    ELASTICSEARCH_INDEX_ANOMALIES: str = "qradar-anomalies"
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-3.5-turbo")
    USE_LOCAL_LLM: bool = os.getenv("USE_LOCAL_LLM", "false").lower() == "true"
    LOCAL_LLM_URL: str = os.getenv("LOCAL_LLM_URL", "http://localhost:11434/api/generate")
    SECRET_KEY: str = os.getenv("SECRET_KEY", "change-me-in-production")
    MAX_LOG_SIZE_MB: int = int(os.getenv("MAX_LOG_SIZE_MB", "50"))
    ANOMALY_THRESHOLD: float = float(os.getenv("ANOMALY_THRESHOLD", "2.0"))


settings = Settings()
