from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "OpenGuard Kids Server"
    app_env: str = "development"
    database_url: str = "sqlite:///./server/data/server.db"

    # Security keys (override via .env in LAN/lab deployment)
    jwt_secret_key: str = "dev-only-jwt-secret-key-please-override-min-32-bytes"
    data_encryption_key: str = "dev-only-aes-gcm-master-key-please-override-32b"

    # Web Session & Cookie settings (F5)
    session_cookie_name: str = "session_id"
    cookie_secure: bool = False  # Set True when running behind HTTPS TLS 1.2+
    session_ttl_hours: int = 12

    # Brute-force & Password policy (F5)
    min_password_length: int = 10
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    login_ip_max_attempts: int = 10
    login_ip_window_seconds: int = 900  # 15 minutes
    trust_proxy_headers: bool = False  # Only trust X-Forwarded-For behind a reverse proxy

    # Enroll & Device token settings (4.3, F4, F5)
    enroll_code_length: int = 8
    enroll_code_ttl_minutes: int = 10
    device_token_ttl_seconds: int = 900  # 15 minutes


settings = Settings()
