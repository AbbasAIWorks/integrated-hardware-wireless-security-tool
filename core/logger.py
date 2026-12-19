"""Logging setup (file + console)."""
import logging
from logging.handlers import RotatingFileHandler

from core.config import LOG_DIR

_FMT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def get_logger(name: str = "securitytool") -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    try:
        fh = RotatingFileHandler(LOG_DIR / "tool.log", maxBytes=500_000,
                                 backupCount=2, encoding="utf-8")
        fh.setFormatter(logging.Formatter(_FMT))
        logger.addHandler(fh)
    except OSError:
        pass
    sh = logging.StreamHandler()
    sh.setFormatter(logging.Formatter(_FMT))
    logger.addHandler(sh)
    return logger
