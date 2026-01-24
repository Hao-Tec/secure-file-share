"""Configuration settings for Cipher Vault."""

import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()


class Config:
    """Base configuration class."""

    # SECRET_KEY is handled by subclasses to ensure security
    SECRET_KEY = None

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

    @property
    def SECRET_KEY(self):
        """Return env SECRET_KEY or a default dev key."""
        return os.environ.get("SECRET_KEY") or "dev-fallback-key-change-in-production"


class ProductionConfig(Config):
    """Production configuration."""

    DEBUG = False

    @property
    def SECRET_KEY(self):
        """Return env SECRET_KEY or raise error if missing."""
        key = os.environ.get("SECRET_KEY")
        if not key:
            raise ValueError("CRITICAL SECURITY ERROR: SECRET_KEY environment variable is not set in production deployment.")
        return key


def get_config():
    """Return the appropriate configuration based on environment."""
    env = os.environ.get("FLASK_ENV", "development")
    if env == "production":
        return ProductionConfig()
    return DevelopmentConfig()
