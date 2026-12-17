# =============================================================================
#   logger.py — PhantomEye v1.2
#
#   Centralised logging setup with log rotation.
#   Import `log` from this module everywhere.
#
#   Log directories and the rotating file handler are created lazily on the
#   first log write, so importing this module (e.g. for --version) has no
#   filesystem side effects and cannot crash on a read-only or locked path.
# =============================================================================

import logging
import os
import sys
from logging.handlers import RotatingFileHandler

from phantomeye.core.config import FEEDS_DIR, LOG_DIR, LOG_FILE

_fmt = logging.Formatter("[%(asctime)s] %(levelname)s — %(message)s", datefmt="%Y-%m-%d %H:%M:%S")


class _LazyRotatingFileHandler(logging.Handler):
    """Create the log directory and rotating file on first write."""

    def __init__(self) -> None:
        super().__init__()
        self._handler: RotatingFileHandler | None = None

    def _ensure_handler(self) -> RotatingFileHandler:
        if self._handler is None:
            os.makedirs(LOG_DIR, exist_ok=True)
            os.makedirs(FEEDS_DIR, exist_ok=True)
            handler = RotatingFileHandler(LOG_FILE, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8")
            handler.setFormatter(_fmt)
            self._handler = handler
        return self._handler

    def emit(self, record: logging.LogRecord) -> None:
        try:
            handler = self._ensure_handler()
        except OSError:
            return  # console handler still gets the message
        handler.emit(record)

    def close(self) -> None:
        if self._handler is not None:
            self._handler.close()
        super().close()


_console_handler = logging.StreamHandler(sys.stdout)
_console_handler.setFormatter(_fmt)

log = logging.getLogger("PhantomEye")
log.setLevel(logging.INFO)
log.addHandler(_LazyRotatingFileHandler())
log.addHandler(_console_handler)
