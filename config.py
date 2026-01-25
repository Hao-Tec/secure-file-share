"""Configuration settings for Cipher Vault."""

import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Default insecure key for development only
DEFAULT_SECRET_KEY = "dev-fallback-key-change-in-production"


class Config:
    """Base configuration class."""

    SECRET_KEY = os.environ.get("SECRET_KEY") or DEFAULT_SECRET_KEY
    UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads")
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB max file size
    ALLOWED_EXTENSIONS = {
        # Documents
        "txt",
        "pdf",
        "doc",
        "docx",
        "odt",
        "rtf",
        "xls",
        "xlsx",
        "csv",
        "ppt",
        "pptx",
        # Code files
        "py",
        "js",
        "ts",
        "html",
        "htm",
        "css",
        "scss",
        "sass",
        "json",
        "xml",
        "yaml",
        "yml",
        "md",
        "markdown",
        "java",
        "c",
        "cpp",
        "h",
        "hpp",
        "cs",
        "go",
        "rs",
        "rb",
        "php",
        "sql",
        "sh",
        "bash",
        "ps1",
        "bat",
        "cmd",
        # Images
        "png",
        "jpg",
        "jpeg",
        "gif",
        "bmp",
        "webp",
        "svg",
        "ico",
        # Archives
        "zip",
        "rar",
        "7z",
        "tar",
        "gz",
        "bz2",
        "xz",
        # Media
        "mp3",
        "mp4",
        "mkv",
        "avi",
        "mov",
        "wmv",
        "flv",
        "webm",
        "wav",
        "flac",
        "aac",
        "ogg",
        # Other common types
        "log",
        "ini",
        "cfg",
        "conf",
        "env",
        "bak",
    }
    # Security settings
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600  # 1 hour CSRF token validity
    # Password requirements
    MIN_PASSWORD_LENGTH = 8


class DevelopmentConfig(Config):
    """Development configuration."""

    DEBUG = True


class ProductionConfig(Config):
    """Production configuration."""

    DEBUG = False
    # In production, SECRET_KEY MUST be set via environment variable

    def __init__(self):
        super().__init__()
        # Ensure a secure secret key is set in production
        if self.SECRET_KEY == DEFAULT_SECRET_KEY:
            raise ValueError(
                "CRITICAL SECURITY ERROR: You are running in production mode but "
                "SECRET_KEY is not set or is using the insecure default. "
                "Please set the SECRET_KEY environment variable to a secure random string."
            )


def get_config():
    """Return the appropriate configuration based on environment."""
    env = os.environ.get("FLASK_ENV", "development")
    if env == "production":
        return ProductionConfig()
    return DevelopmentConfig()
